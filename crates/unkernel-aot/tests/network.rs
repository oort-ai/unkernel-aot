//! The guest's network, against servers in this process.

mod common;

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, UdpSocket};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use common::MaybeJit;
use unkernel_aot::{Command, Error, Machine, Network, Output};

const LIMIT: Duration = Duration::from_secs(60);

fn sh(script: &str, network: Network) -> Command {
    Command::new("sh").args(["-c", script]).network(network).timeout(LIMIT).maybe_jit()
}

fn text(out: &Output) -> (i32, &str, &str) {
    (out.code, str::from_utf8(&out.stdout).unwrap(), str::from_utf8(&out.stderr).unwrap())
}

/// Serves each connection on a thread of its own, for as long as the test runs.
fn serve(f: impl Fn(TcpStream) + Send + Sync + Copy + 'static) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            std::thread::spawn(move || f(stream.unwrap()));
        }
    });
    port
}

fn host(port: u16) -> Network {
    Network::new().allow(format!("host.internal:{port}"))
}

#[test]
fn half_closed_connections() {
    // It answers when it has read everything.
    let port = serve(|mut s| {
        let mut all = String::new();
        s.read_to_string(&mut all).unwrap();
        write!(s, "{} {all}", all.len()).unwrap();
    });
    let out = sh(&format!("echo hello | nc host.internal {port}"), host(port)).output().unwrap();
    assert_eq!(text(&out), (0, "6 hello\n", ""));
}

#[test]
fn much_data_both_ways() {
    const SIZE: usize = 8 << 20;
    let port = serve(|mut s| {
        let mut sender = s.try_clone().unwrap();
        let thread = std::thread::spawn(move || {
            let data: Vec<u8> = (0..SIZE).map(|i| (i / 1000 % 251) as u8).collect();
            sender.write_all(&data).unwrap();
            sender.shutdown(Shutdown::Write).unwrap();
        });
        let mut received = Vec::new();
        s.read_to_end(&mut received).unwrap();
        thread.join().unwrap();
        assert_eq!(received.len(), SIZE);
    });
    let script = format!("head -c {SIZE} /dev/zero | nc host.internal {port}");
    let out = sh(&script, host(port)).output().unwrap();
    assert_eq!((out.code, out.stdout.len()), (0, SIZE));
    assert!(out.stdout.iter().enumerate().all(|(i, b)| *b == (i / 1000 % 251) as u8));
}

#[test]
fn many_connections() {
    let port = serve(|mut s| {
        let mut line = [0; 3];
        s.read_exact(&mut line).unwrap();
        // They are all open at the same time.
        std::thread::sleep(Duration::from_millis(300));
        s.write_all(&line).unwrap();
    });
    let script = format!(
        "for r in 1 2 3; do for i in $(seq 10 49); do (echo $i | nc host.internal {port}) & done; wait; done | sort | uniq -c | wc -l"
    );
    let out = sh(&script, host(port)).output().unwrap();
    assert_eq!(text(&out), (0, "40\n", ""));
}

#[test]
fn only_what_is_allowed() {
    let (port, other) = (serve(|mut s| s.write_all(b"yes").unwrap()), serve(|_| panic!("a connection")));
    let script = format!(
        "nc host.internal {port}; echo; \
         for a in host.internal:{other} 10.0.2.3:53 192.0.2.1; do wget -O - http://$a/ 2>&1 | tail -n 1; done; \
         nslookup example.com. > /tmp/out && exit 1; grep -c NXDOMAIN /tmp/out"
    );
    let start = Instant::now();
    let out = sh(&script, host(port)).output().unwrap();
    let (code, stdout, _) = text(&out);
    let lines: Vec<_> = stdout.lines().collect();
    assert_eq!((code, lines.len(), lines[0]), (0, 5, "yes"), "{stdout}");
    assert!(lines[1..4].iter().all(|l| l.contains("refused")), "{stdout}");
    // It is told, and does not have to wait.
    assert!(start.elapsed() < Duration::from_secs(5));

    // The host itself is not part of "all".
    let out = sh(&format!("nc 10.0.2.2 {other}; nc host.internal {other}"), Network::all()).output().unwrap();
    assert_eq!(out.code, 1);
}

#[test]
fn failures_get_through() {
    // Nobody listens, once this is dropped.
    let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let out = sh(&format!("wget -O - http://host.internal:{closed}/ 2>&1"), host(closed)).output().unwrap();
    assert!(out.code == 1 && text(&out).1.contains("refused"), "{out:?}");

    // The server hangs up while the guest sends.
    let port = serve(|mut s| s.read_exact(&mut [0; 10]).unwrap());
    let script = format!("cat /dev/zero | nc host.internal {port} > /dev/null; echo end");
    let out = sh(&script, host(port)).output().unwrap();
    assert_eq!(out.stdout, b"end\n");
}

/// The host's end is closed when the guest's is, however that ends.
#[test]
fn guest_goes_away() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let child = sh(&format!("nc host.internal {port} < /dev/zero"), host(port)).spawn().unwrap();
    let (mut stream, _) = listener.accept().unwrap();
    stream.read_exact(&mut [0; 1000]).unwrap();
    drop(child);
    stream.set_read_timeout(Some(LIMIT)).unwrap();
    match std::io::copy(&mut stream, &mut std::io::sink()) {
        Ok(_) => {}
        Err(e) => assert_eq!(e.kind(), ErrorKind::ConnectionReset),
    }
}

#[test]
fn datagrams() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut buf = [0; 2000];
        while let Ok((n, from)) = socket.recv_from(&mut buf) {
            buf[..n].reverse();
            socket.send_to(&buf[..n], from).unwrap();
        }
    });
    let script =
        format!("(printf abc; sleep 1; printf defg; sleep 1) | timeout 3 nc -u host.internal {port}");
    let out = sh(&script, host(port)).output().unwrap();
    assert_eq!(out.stdout, b"cbagfed");
}

#[test]
fn bad_configuration() {
    let error =
        Command::new("true").network(Network::new().allow("http://example.com")).output().unwrap_err();
    assert!(matches!(&error, Error::Config(why) if why.contains("http://example.com")), "{error}");
}

/// The bundled initramfs on its own, which uses DHCP.
#[test]
fn stock_machine() {
    let port = serve(|mut s| s.write_all(b"it works").unwrap());
    let (tx, console) = mpsc::channel();
    let machine = Machine::builder()
        .network(host(port))
        .timeout(LIMIT)
        .console(move |bytes| drop(tx.send(bytes.to_vec())))
        .spawn()
        .unwrap();
    machine.write(format!("/usr/lib/kw/net wait; nc host.internal {port}\n"));
    let mut seen = Vec::new();
    while !String::from_utf8_lossy(&seen).contains("it works") {
        match console.recv_timeout(LIMIT) {
            Ok(bytes) => seen.extend(bytes),
            Err(_) => panic!("{}", String::from_utf8_lossy(&seen)),
        }
    }
}
