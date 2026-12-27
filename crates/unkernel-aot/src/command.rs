use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::child::{Child, ChildOutput, ChildStdin, Input, Source};
use crate::layer::LayerDisk;
use crate::share::{self, Share};
use crate::snapshot::{Data, Disk};
use crate::terminal::{Screen, Writer};
use crate::vsock::Stream;
use crate::{Error, Image, Layer, Machine, MachineBuilder, Network, Snapshot, cpio, host};

/// Runs one program in a machine of its own, like [`std::process::Command`].
///
/// The guest's root file system is the bundled initramfs, with busybox, or an
/// [`Image`], plus the files that you [add](Self::file). Each run boots a new
/// machine, so runs share nothing, and what they write is gone at the end, unless you give
/// them a [`layer`](Self::layer) or a [directory](Self::share_writable).
///
/// [`output`](Self::output) waits for the program to end. To talk to it while it
/// runs, use [`spawn`](Self::spawn).
#[derive(Clone)]
pub struct Command {
    program: String,
    args: Vec<String>,
    env: Vec<(String, String)>,
    cwd: String,
    user: String,
    image: Option<Image>,
    layer: Option<Layer>,
    stdin: Stdin,
    /// Its columns and rows.
    terminal: Option<(u16, u16)>,
    fixed_addresses: bool,
    files: Vec<(String, u32, Vec<u8>)>,
    shares: Vec<Shared>,
    network: Network,
    shm: bool,
    memory_mib: usize,
    cpus: usize,
    timeout: Option<Duration>,
    #[cfg(feature = "jit")]
    jit: bool,
    #[cfg(feature = "jit")]
    jit_profile: Option<crate::JitProfile>,
    max_output: usize,
    restored: Option<Snapshot>,
}

/// A directory of the host, and where the guest has it.
#[derive(Clone)]
struct Shared {
    host: PathBuf,
    guest: String,
    writable: bool,
}

impl Shared {
    fn path(&self) -> String {
        format!("/{}", self.guest.trim_matches('/'))
    }

    fn open(&self) -> Result<Share, Error> {
        if !is_below_root(&self.guest) {
            return Err(Error::Config(format!("bad path for a shared directory: {:?}", self.guest)));
        }
        Share::open(&self.host, self.path(), self.writable)
            .map_err(|e| Error::Config(format!("cannot share {}: {e}", self.host.display())))
    }
}

#[derive(Clone)]
enum Stdin {
    Null,
    Data(Vec<u8>),
    Piped,
}

/// What a [`Command`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    /// The exit code. As in a shell, it is 128 + N for a program that signal N
    /// ended, and 127 for one that does not exist.
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Output {
    pub fn success(&self) -> bool {
        self.code == 0
    }
}

/// Where the initramfs has our files. `guest/init.sh` knows it too.
const DIR: &str = "/.unkernel-aot";
const CMDLINE: &str = "console=hvc0 quiet rdinit=/.unkernel-aot/init";

/// The ports that `guest/init.sh` connects to.
const STDIN: u32 = 1;
const STDOUT: u32 = 2;
const STDERR: u32 = 3;
/// For the exit code, in decimal.
const STATUS: u32 = 4;

/// How much of the console an [`Error::Machine`] shows.
const CONSOLE_KEPT: usize = 4096;

impl Command {
    /// `program` is looked up in the guest's `PATH`.
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            env: vec![("PATH".into(), "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into())],
            cwd: "/".into(),
            user: "0".into(),
            image: None,
            layer: None,
            stdin: Stdin::Null,
            terminal: None,
            fixed_addresses: false,
            files: Vec::new(),
            shares: Vec::new(),
            network: Network::new(),
            shm: false,
            memory_mib: 256,
            cpus: 1,
            timeout: None,
            #[cfg(feature = "jit")]
            jit: false,
            #[cfg(feature = "jit")]
            jit_profile: None,
            max_output: 256 << 20,
            restored: None,
        }
    }

    /// Continues a program where [`Child::snapshot`] or [`Child::suspend`] saved it, in a
    /// machine of its own.
    ///
    /// If the saved program had an image, it needs [the same](Self::image), and if it had a
    /// [layer](Self::layer), that or a [copy](Layer::clone_to), as it was when the program was
    /// saved. It changes it, so each restored program needs a copy of its own. It
    /// needs a [network](Self::network) if it had one, which can allow something else.
    /// If its input was [piped](Self::stdin_piped) and is still open, it now comes from
    /// [`stdin`](Self::stdin) or [`stdin_piped`](Self::stdin_piped), and ends at once
    /// without them. [`timeout`](Self::timeout) counts from now on, and
    /// [`max_output`](Self::max_output) can be set.
    ///
    /// If it had directories of the host, it needs [the same](Self::share), or others with
    /// what it expects there, at the same places in the guest. See there for what follows
    /// if their files have changed.
    ///
    /// The rest is as it was. To set it is an [`Error::Config`].
    pub fn restore(snapshot: &Snapshot) -> Self {
        Self {
            memory_mib: snapshot.memory_mib(),
            cpus: snapshot.data().cpus,
            restored: Some(snapshot.clone()),
            ..Self::new("")
        }
    }

    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }

    pub fn args<S: Into<String>>(mut self, args: impl IntoIterator<Item = S>) -> Self {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    /// Sets an environment variable. The host's environment is not passed on. The
    /// guest has a `PATH`, and a `HOME` from its `/etc/passwd`, if you set none.
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        let key = key.into();
        self.env.retain(|(k, _)| *k != key);
        self.env.push((key, value.into()));
        self
    }

    /// Uses the root file system of an image. The methods of [`Image`] that make
    /// commands do this, and apply the image's configuration as well.
    pub fn image(mut self, image: Image) -> Self {
        self.image = Some(image);
        self
    }

    /// Keeps what the program changes in the root file system of its [image](Self::image) in this
    /// file, for the next command that has the same layer. If there is no such file, this makes
    /// one.
    ///
    /// ```no_run
    /// use unkernel_aot::{Image, Network};
    ///
    /// let image = Image::pull_missing("alpine:3.22")?;
    /// let install = image.command_with(["apk", "add", "curl"])?.network(Network::all());
    /// install.layer("curl.layer").output()?;
    /// let out = image.command_with(["curl", "--version"])?.layer("curl.layer").output()?;
    /// # Ok::<(), unkernel_aot::Error>(())
    /// ```
    ///
    /// All that was written is in the file once the program has ended by itself. If the machine
    /// is stopped before, by a [`timeout`](Self::timeout) or because you drop the
    /// [`Child`], or if the host crashes, the last seconds can be missing, like after a power
    /// failure.
    ///
    /// One machine at a time can use a layer: another one fails with [`Error::Config`], and so
    /// does one with another image, because the layer only has the differences.
    /// [`Layer::clone_to`] makes a copy, for another machine.
    ///
    /// To save a program with a layer, [suspend](Child::suspend) it. To
    /// [restore](Self::restore) it, give it the same layer, if nobody has used that since, or a
    /// copy from before that.
    pub fn layer(mut self, layer: impl Into<Layer>) -> Self {
        self.layer = Some(layer.into());
        self
    }

    /// Who runs the program (default: root). As in a Dockerfile, a name or a
    /// number, and perhaps a group: `nobody`, `1000:1000`. Names are looked up in
    /// the guest. Without a group, the user has all those that the guest's `/etc/group`
    /// gives it.
    pub fn user(mut self, user: impl Into<String>) -> Self {
        self.user = user.into();
        self
    }

    /// The working directory in the guest (default `/`). It is created if need
    /// be.
    pub fn current_dir(mut self, dir: impl Into<String>) -> Self {
        self.cwd = dir.into();
        self
    }

    /// What the program reads from its standard input (default: nothing).
    pub fn stdin(mut self, data: impl Into<Vec<u8>>) -> Self {
        self.stdin = Stdin::Data(data.into());
        self
    }

    /// Gives the [`Child`] of [`spawn`](Self::spawn) a `stdin` to write to.
    pub fn stdin_piped(mut self) -> Self {
        self.stdin = Stdin::Piped;
        self
    }

    /// Runs the program on a terminal of this size, like `docker run -t`, instead of with
    /// pipes. Shells then have prompts, line editing and job control, and Ctrl-C (`\x03`)
    /// interrupts programs. [`Child::resize`] changes the size.
    ///
    /// Everything that the program writes comes from [`Child::stdout`], for a terminal to
    /// show: lines end with `\r\n`. What it reads is what you type, with
    /// [`stdin_piped`](Self::stdin_piped) or [`stdin`](Self::stdin), and it does not end
    /// unless you type Ctrl-D (`\x04`). `TERM` is `xterm` if you do not [set](Self::env) it.
    ///
    /// Such a program cannot be [saved](Child::snapshot).
    pub fn terminal(mut self, cols: u16, rows: u16) -> Self {
        self.terminal = Some((cols, rows));
        self
    }

    /// Puts a file into the guest, for example a static `linux/arm64` program
    /// with mode `0o755`.
    pub fn file(mut self, path: impl Into<String>, mode: u32, data: impl Into<Vec<u8>>) -> Self {
        self.files.push((path.into(), mode, data.into()));
        self
    }

    /// Lets the program read a directory of the host, at `guest`, with everything
    /// below it. Without this and [`share_writable`](Self::share_writable), it can
    /// reach no files of the host at all.
    ///
    /// Symbolic links are followed by the guest, in its own file system. So one that
    /// leads out of the directory does not show the host's files.
    ///
    /// In the guest, all files belong to the user that runs the program, with the
    /// permissions that they have here. Changes on the host take up to a second to
    /// be seen.
    ///
    /// A [restored](Self::restore) program sees the files as they are then. Those that it
    /// had open are opened again by their names, and go on at the same offset, whatever
    /// they contain. If one was deleted or replaced before the program was saved, or is
    /// not there when it is restored, to use it is an error in the guest (`ESTALE`).
    pub fn share(self, host: impl Into<PathBuf>, guest: impl Into<String>) -> Self {
        self.add_share(host.into(), guest.into(), false)
    }

    /// Like [`share`](Self::share), but the program can also change, create and
    /// delete files there, with the rights of this process.
    ///
    /// If you restore a program more than once, all of them write to the directory that
    /// you give them. Each can have one of its own.
    ///
    /// Do not trust what it leaves: a symbolic link, for example, can point to any
    /// file of the host, for a program of the host that follows it.
    pub fn share_writable(self, host: impl Into<PathBuf>, guest: impl Into<String>) -> Self {
        self.add_share(host.into(), guest.into(), true)
    }

    fn add_share(mut self, host: PathBuf, guest: String, writable: bool) -> Self {
        self.shares.push(Shared { host, guest, writable });
        self
    }

    /// What the program can connect to, and which of its ports the host can (default:
    /// nothing).
    pub fn network(mut self, network: Network) -> Self {
        self.network = network;
        self
    }

    /// Lets the host read and write files in the program's `/dev/shm`, with
    /// [`Child::shm`] (default: no). That is the fastest way to pass much data.
    ///
    /// A restored program has this if it had it when it was saved. Files of the host's are
    /// closed then, and can be opened again.
    pub fn shm(mut self, on: bool) -> Self {
        self.shm = on;
        self
    }

    /// The machine's memory, which also holds the files that you add and that the
    /// program writes (default 256 MiB).
    pub fn memory_mib(mut self, mib: usize) -> Self {
        self.memory_mib = mib;
        self
    }

    /// How many processors the program can use (default 1, at most 16). Each is a thread
    /// of the host.
    #[cfg(feature = "smp")]
    pub fn cpus(mut self, cpus: usize) -> Self {
        self.cpus = cpus;
        self
    }

    /// Stops the machine and fails with [`Error::TimedOut`] after this long,
    /// boot included (default: never).
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Compiles guest code that runs often to code of the host (default: no). Programs
    /// that compute for more than a moment run about 1.5 to 6 times as fast. If the host
    /// forbids making code at run time, this does nothing.
    ///
    /// The code is checked like the rest: it can access the guest's memory only. But
    /// a compiler that takes input from the guest is more for a hostile guest to
    /// attack.
    #[cfg(feature = "jit")]
    pub fn jit(mut self, on: bool) -> Self {
        self.jit = on;
        self
    }

    /// Compiles sooner what ran often in other machines with this [profile](crate::JitProfile),
    /// and adds to it what does here (default: none). It makes no difference without
    /// [`jit`](Self::jit), and little without [`fixed_addresses`](Self::fixed_addresses), unless
    /// the machines are [restored](Self::restore).
    #[cfg(feature = "jit")]
    pub fn jit_profile(mut self, profile: &crate::JitProfile) -> Self {
        self.jit_profile = Some(profile.clone());
        self
    }

    /// Has programs in the guest always use the same addresses (default: no). Compiled code
    /// is for some address, so many processes of one program, as shell scripts start them,
    /// can then share it: such scripts take up to half the time, with `jit`.
    /// Others are as fast as before.
    ///
    /// Linux makes addresses random so that bugs of a program are harder to exploit. Leave that
    /// on if the program takes input that you do not trust.
    pub fn fixed_addresses(mut self, on: bool) -> Self {
        self.fixed_addresses = on;
        self
    }

    /// How much [`output`](Self::output) and [`Child::wait_with_output`] collect
    /// of each stream, before they stop the machine and fail with
    /// [`Error::TooMuchOutput`] (default 256 MiB). It bounds what a guest can make
    /// the host allocate.
    pub fn max_output(mut self, bytes: usize) -> Self {
        self.max_output = bytes;
        self
    }

    /// Boots a machine, runs the program to its end, and collects its output.
    pub fn output(&self) -> Result<Output, Error> {
        self.spawn()?.wait_with_output()
    }

    /// Boots a machine and starts the program, without waiting for either.
    pub fn spawn(&self) -> Result<Child, Error> {
        let layer = self.open_layer()?;
        let (machine, shares) = match &self.restored {
            Some(snapshot) => self.restored_machine(snapshot)?,
            None => self.new_machine()?,
        };
        let console = Arc::new(Mutex::new(Vec::new()));
        let sink = console.clone();
        let screen = self.terminal.map(|_| Arc::<Screen>::default());
        let writer = screen.clone().map(Writer);
        let mut machine = machine.network(self.network.clone()).shm(self.shm).console(move |bytes| {
            let mut kept = sink.lock().unwrap_or_else(PoisonError::into_inner);
            kept.extend_from_slice(bytes);
            let excess = kept.len().saturating_sub(CONSOLE_KEPT);
            kept.drain(..excess);
            drop(kept);
            if let Some(writer) = &writer {
                writer.write(bytes);
            }
        });
        if let Some(image) = &self.image {
            machine = machine.disk(image.disk());
        }
        if let Some(layer) = layer {
            machine = machine.layer(layer);
        }
        if let Some(timeout) = self.timeout {
            machine = machine.timeout(timeout);
        }
        #[cfg(feature = "smp")]
        {
            machine = machine.cpus(self.cpus);
        }
        #[cfg(feature = "jit")]
        {
            machine = machine.jit(self.jit);
            if let Some(profile) = &self.jit_profile {
                machine = machine.jit_profile(profile);
            }
        }
        let (mut machine, (stdin, stdout, stderr, status, servers)) = machine.spawn_with(|shared| {
            if let (Some(screen), Some((cols, rows))) = (&screen, self.terminal) {
                screen.of(shared);
                shared.resize(cols, rows);
            }
            let stdin = match &self.restored {
                Some(snapshot) => self.restored_stdin(shared, snapshot),
                None => self.new_stdin(shared),
            };
            let reader = |port| match self.restored {
                Some(_) => Stream::restored(shared, port, 0),
                None => Stream::reader(shared, port),
            };
            let saved = self.restored.as_ref().map(|snapshot| &snapshot.data().shares[..]);
            let servers = share::serve(shared, shares, saved);
            let (stdout, stderr) = match &screen {
                Some(screen) => (Source::Terminal(screen.clone()), None),
                None => (Source::Stream(reader(STDOUT)), Some(ChildOutput(Source::Stream(reader(STDERR))))),
            };
            (stdin, ChildOutput(stdout), stderr, reader(STATUS), servers)
        })?;
        machine.servers = servers?;
        Ok(Child {
            stdin,
            stdout: Some(stdout),
            stderr,
            status,
            machine,
            console,
            has_terminal: self.terminal.is_some(),
            has_layer: self.layer.is_some(),
            max_output: self.max_output,
            code: None,
        })
    }

    fn open_layer(&self) -> Result<Option<LayerDisk>, Error> {
        if let Some(snapshot) = &self.restored {
            match (snapshot.data().disks.iter().any(Disk::is_layer), &self.layer) {
                (true, None) => {
                    return Err(Error::Config(
                        "the program had a layer, and needs it again, or a copy".into(),
                    ));
                }
                (false, Some(_)) => return Err(Error::Config("the program had no layer".into())),
                _ => {}
            }
        }
        match (&self.layer, &self.image) {
            (None, _) => Ok(None),
            (Some(_), None) => Err(Error::Config("a layer is for the files of an image".into())),
            (Some(layer), Some(image)) => layer.open(image, self.restored.is_none()).map(Some),
        }
    }

    fn new_machine(&self) -> Result<(MachineBuilder, Vec<Share>), Error> {
        let mut initrd = cpio::Archive::after(unkernel_kernel::INITRD);
        for (i, (path, mode, data)) in self.files.iter().enumerate() {
            if !is_below_root(path) || path.ends_with('/') {
                return Err(Error::Config(format!("bad path for a guest file: {path:?}")));
            }
            initrd.file(&format!("{DIR}/files/{i}"), *mode, data);
        }
        let shares = self.shares.iter().map(Shared::open).collect::<Result<_, _>>()?;
        initrd.file(&format!("{DIR}/config"), 0o600, self.settings()?.as_bytes());
        initrd.file(&format!("{DIR}/prepare"), 0o600, include_bytes!("guest/prepare.sh"));
        initrd.file(&format!("{DIR}/start"), 0o600, include_bytes!("guest/start.sh"));
        initrd.file(&format!("{DIR}/init"), 0o700, include_bytes!("guest/init.sh"));
        // The kernel starts the others when it is idle for the first time. The program is not
        // to see fewer than there will be.
        let mut cmdline = CMDLINE.to_string();
        if self.cpus > 1 {
            cmdline += " kw.smp=boot";
        }
        if self.fixed_addresses {
            cmdline += " norandmaps";
        }
        let machine = Machine::builder().cmdline(cmdline).initrd(initrd.finish()).memory_mib(self.memory_mib);
        Ok((machine, shares))
    }

    fn new_stdin(&self, shared: &Arc<host::Shared>) -> Option<ChildStdin> {
        match &self.stdin {
            Stdin::Null => None,
            Stdin::Data(data) if self.terminal.is_some() => {
                shared.send(data);
                None
            }
            Stdin::Piped if self.terminal.is_some() => Some(ChildStdin(Input::Terminal(shared.clone()))),
            Stdin::Data(data) => {
                Stream::writer(shared, STDIN, Some(data.clone()));
                None
            }
            Stdin::Piped => Some(ChildStdin(Input::Stream(Stream::writer(shared, STDIN, None)))),
        }
    }

    fn restored_machine(&self, snapshot: &Snapshot) -> Result<(MachineBuilder, Vec<Share>), Error> {
        let new = Self::new("");
        if (&self.program, &self.args, &self.env, &self.cwd, &self.user)
            != (&new.program, &new.args, &new.env, &new.cwd, &new.user)
            || !self.files.is_empty()
            || self.terminal.is_some()
        {
            return Err(Error::Config(
                "a restored program can only get another input, network and shared directories".into(),
            ));
        }
        let Data { vsock, shares: saved, .. } = snapshot.data();
        let ports = [(STDOUT, 1), (STDERR, 1), (STATUS, 1), (share::PORT, saved.len() as u32)];
        if vsock.is_used() && !vsock.has_just(&ports, STDIN) {
            return Err(Error::Config("the snapshot is damaged".into()));
        }
        if !matches!(self.stdin, Stdin::Null) && !vsock.is_writable(STDIN) {
            return Err(Error::Config("the program's input had ended when it was saved".into()));
        }
        // In the order that the guest knows them in.
        let mut given: Vec<_> = self.shares.iter().collect();
        let mut shares = Vec::new();
        for saved in saved {
            let kind = if saved.writable { "writable" } else { "read-only" };
            let found = given.iter().position(|s| s.path() == saved.guest && s.writable == saved.writable);
            let Some(i) = found else {
                let why =
                    format!("the program had a {kind} directory at {}, and needs one again", saved.guest);
                return Err(Error::Config(why));
            };
            shares.push(given.remove(i).open()?);
        }
        if let Some(more) = given.first() {
            return Err(Error::Config(format!("the program had no such directory at {}", more.path())));
        }
        Ok((Machine::restore_any(snapshot, true).memory_mib(self.memory_mib), shares))
    }

    fn restored_stdin(&self, shared: &Arc<host::Shared>, snapshot: &Snapshot) -> Option<ChildStdin> {
        if !snapshot.data().vsock.is_writable(STDIN) {
            return None;
        }
        let stream = Stream::restored(shared, STDIN, 0);
        match &self.stdin {
            Stdin::Null => stream.finish(),
            Stdin::Data(data) => stream.write_last(data),
            Stdin::Piped => return Some(ChildStdin(Input::Stream(stream))),
        }
        None
    }

    /// The part of the guest's init that depends on the command: shell
    /// assignments, and a function that runs the program.
    fn settings(&self) -> Result<String, Error> {
        if self.program.is_empty() {
            return Err(Error::Config("the name of the program is empty".into()));
        }
        let mut out = String::new();
        let image = if self.image.is_some() { "1" } else { "" };
        let stdin = if let Stdin::Null = self.stdin { "" } else { "1" };
        let network = if self.network == Network::new() { "" } else { "1" };
        let shares = if self.shares.is_empty() { "" } else { "1" };
        for (name, value) in [
            ("image", image),
            ("stdin", stdin),
            ("layer", if self.layer.is_some() { "1" } else { "" }),
            ("terminal", if self.terminal.is_some() { "1" } else { "" }),
            ("network", network),
            ("shares", shares),
            ("shm", if self.shm { "1" } else { "" }),
            ("cwd", &self.cwd),
            ("user", &self.user),
        ] {
            out += &format!("{name}={}\n", quote(value)?);
        }
        out += "put_files() {\n:\n";
        for (i, (path, ..)) in self.files.iter().enumerate() {
            out += &format!("put {i} {}\n", quote(&format!("/{}", path.trim_start_matches('/')))?);
        }
        out += "}\nmount_shares() {\n:\n";
        for (i, share) in self.shares.iter().enumerate() {
            let guest = quote(&share.path())?;
            out += &format!("share {i} {guest}{}\n", if share.writable { "" } else { " ro" });
        }
        out += "}\nrun() {\nexec $box $session env -i";
        if self.terminal.is_some() && !self.env.iter().any(|(k, _)| k == "TERM") {
            out += " TERM=xterm";
        }
        if !self.env.iter().any(|(k, _)| k == "HOME") {
            out += " HOME=\"$home\"";
        }
        for (key, value) in &self.env {
            if key.is_empty() || key.contains('=') {
                return Err(Error::Config(format!("bad name of an environment variable: {key:?}")));
            }
            out += " ";
            out += &quote(&format!("{key}={value}"))?;
        }
        out += " $box nsenter -r. -w\"./$dir\" $ids --";
        for word in std::iter::once(&self.program).chain(&self.args) {
            out += " ";
            out += &quote(word)?;
        }
        out += "\n}\n";
        Ok(out)
    }
}

/// Whether a path of the guest names something other than its root.
fn is_below_root(path: &str) -> bool {
    !path.split('/').any(|c| c == "..") && path.split('/').any(|c| !matches!(c, "" | "."))
}

/// Quotes a word for the shell.
fn quote(word: &str) -> Result<String, Error> {
    if word.contains('\0') {
        return Err(Error::Config("an argument contains a NUL".into()));
    }
    Ok(format!("'{}'", word.replace('\'', r"'\''")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting() {
        assert_eq!(quote("a b").unwrap(), "'a b'");
        assert_eq!(quote("it's $x").unwrap(), r"'it'\''s $x'");
        assert!(quote("a\0b").is_err());
    }

    #[test]
    fn rejects_bad_names() {
        assert!(Command::new("").settings().is_err());
        assert!(Command::new("a").env("x=y", "z").settings().is_err());
        assert!(Command::new("a").file("/x\0", 0, "").settings().is_err());
        assert!(Command::new("a").share(".", "/x\0").settings().is_err());
        assert!(is_below_root("a") && is_below_root("/a/b/"));
        assert!(!is_below_root("") && !is_below_root("//.") && !is_below_root("/a/../b"));
    }
}
