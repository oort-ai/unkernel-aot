use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use super::{GATEWAY, HOST_NAME, is_own_net};
use crate::Error;

/// What a guest may connect to, over TCP and UDP, and which of its ports can be
/// reached from outside.
///
/// By default a guest has no network at all. Name what it needs:
///
/// ```no_run
/// # use unkernel_aot::{Command, Network};
/// let network = Network::new().allow("pypi.org:443").allow("*.pythonhosted.org");
/// Command::new("wget").arg("https://pypi.org").network(network);
/// ```
///
/// or give it everything, with [`all`](Self::all).
///
/// The host makes the guest's connections, with its own addresses, so they are
/// subject to the host's routes and firewall. The guest has only IPv4. Nobody can
/// connect to it, except to ports that you [`publish`](Self::publish).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Network {
    all: bool,
    rules: Vec<String>,
    /// Where the host listens, and the port of the guest.
    pub(super) published: Vec<(SocketAddr, u16)>,
}

impl Network {
    /// Nothing. Add to it with [`allow`](Self::allow).
    pub fn new() -> Self {
        Self::default()
    }

    /// Whatever the host can reach, its local network included. That excludes two
    /// things, which can hold what untrusted programs should not get, and which
    /// you can still [`allow`](Self::allow):
    ///
    /// - services on the host's own loopback interface;
    /// - link-local addresses (169.254.0.0/16), where clouds hand out credentials.
    pub fn all() -> Self {
        Self { all: true, ..Self::default() }
    }

    /// Allows one destination, on all ports or, with `:PORT` at the end, on one:
    ///
    /// - `example.com`, a name;
    /// - `*.example.com`, all names below that, but not itself;
    /// - `192.0.2.1` or `192.0.2.0/24`, addresses;
    /// - `host.internal`, the host's 127.0.0.1. The guest connects to that name.
    ///
    /// A name stands for the addresses that the host finds for it when the guest
    /// asks. If others share these, such as sites on the same CDN, then the guest
    /// can reach them as well. The names that are not allowed do not exist for
    /// the guest, and nobody is asked for them.
    ///
    /// If this cannot be parsed, starting the machine fails.
    pub fn allow(mut self, destination: impl Into<String>) -> Self {
        self.rules.push(destination.into());
        self
    }

    /// Lets programs on this host connect to a TCP port of the guest, at `host` on
    /// 127.0.0.1. This does not allow the guest to connect to anything.
    ///
    /// With 0 for `host`, the system chooses a free port, which
    /// [`Child::published`](crate::Child::published) tells:
    ///
    /// ```no_run
    /// # use unkernel_aot::{Image, Network};
    /// let nginx = Image::open("nginx.img")?;
    /// let server = nginx.command()?.network(Network::new().publish(0, 80)).spawn()?;
    /// println!("http://{}", server.published(80).unwrap());
    /// # Ok::<(), unkernel_aot::Error>(())
    /// ```
    ///
    /// The host listens from the start to the end of the machine. While nothing listens
    /// in the guest, connections are reset, so a client has to wait until the server is
    /// ready, or to try again. The server has to listen on all addresses of the guest,
    /// not on its 127.0.0.1.
    ///
    /// If the host's port is taken, starting the machine fails.
    pub fn publish(self, host: u16, guest: u16) -> Self {
        self.publish_on((Ipv4Addr::LOCALHOST, host), guest)
    }

    /// Like [`publish`](Self::publish), on another address of the host. **Who can reach
    /// that address can connect to the guest.** `([0, 0, 0, 0], 8080)` is port 8080 on
    /// all networks that the host has.
    ///
    /// The guest sees the client's address, or 10.0.2.2 if the client is on this host or
    /// has only IPv6.
    pub fn publish_on(mut self, host: impl Into<SocketAddr>, guest: u16) -> Self {
        self.published.push((host.into(), guest));
        self
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Target {
    /// The host's loopback interface.
    Host,
    Name(String),
    /// With the leading dot.
    Suffix(String),
    Net {
        base: u32,
        mask: u32,
    },
}

#[derive(Debug, PartialEq, Eq)]
struct Rule {
    target: Target,
    port: Option<u16>,
}

impl Rule {
    fn parse(text: &str) -> Result<Self, String> {
        let (target, port) = match text.rsplit_once(':') {
            Some((target, _)) if target.contains(':') => return Err("IPv6 is not supported".into()),
            Some((target, port)) => match port.parse() {
                Ok(port) if port > 0 => (target, Some(port)),
                _ => return Err("the port is not a number".into()),
            },
            None => (text, None),
        };
        Ok(Self { target: Target::parse(target)?, port })
    }

    fn has_port(&self, port: u16) -> bool {
        self.port.is_none_or(|p| p == port)
    }
}

impl Target {
    fn parse(text: &str) -> Result<Self, String> {
        let (address, bits) = match text.split_once('/') {
            Some((address, bits)) => (address, bits.parse().ok().filter(|b| *b <= 32)),
            None => (text, Some(32)),
        };
        if let Ok(address) = address.parse::<Ipv4Addr>() {
            let bits: u32 = bits.ok_or("the length of the prefix is not a number up to 32")?;
            if address.is_loopback() {
                return Err(format!("the guest reaches the host as {HOST_NAME}"));
            }
            let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
            return Ok(Self::Net { base: address.to_bits() & mask, mask });
        }
        let name = normalize(text);
        let (below, base) = match name.strip_prefix("*.") {
            Some(base) => (true, base),
            None => (false, &*name),
        };
        if !is_name(base) {
            return Err("this is neither a name nor an address".into());
        }
        // The last label of a name is never a number: that is a mistyped address.
        if base.rsplit('.').next().is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit())) {
            return Err("this is not a valid address".into());
        }
        match (below, base) {
            (false, HOST_NAME) => Ok(Self::Host),
            (_, "localhost") => Err(format!("the guest reaches the host as {HOST_NAME}")),
            (true, _) => Ok(Self::Suffix(format!(".{base}"))),
            (false, _) => Ok(Self::Name(name)),
        }
    }
}

fn normalize(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}

fn is_name(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// What to do with a name that the guest asks for.
#[derive(Debug, PartialEq, Eq)]
pub enum Name {
    Unknown,
    Host,
    /// Look this up.
    Allowed(String),
}

/// How many addresses are remembered for names. A guest can choose the names, if
/// a whole domain is allowed.
const MAX_RESOLVED: usize = 1 << 14;

/// The parsed form of [`Network`], and what the guest has looked up.
pub struct Policy {
    all: bool,
    rules: Vec<Rule>,
    /// By address, the rules for the names that had it.
    resolved: BTreeMap<Ipv4Addr, Vec<usize>>,
}

impl Policy {
    /// `None` if nothing is allowed, and no port is published.
    pub fn new(network: &Network) -> Result<Option<Self>, Error> {
        let rules = network.rules.iter().map(|text| {
            Rule::parse(text)
                .map_err(|why| Error::Config(format!("bad destination for the network, {text:?}: {why}")))
        });
        let rules = rules.collect::<Result<Vec<_>, _>>()?;
        let some = network.all || !rules.is_empty() || !network.published.is_empty();
        Ok(some.then(|| Self { all: network.all, rules, resolved: BTreeMap::new() }))
    }

    fn rules_for<'a>(&'a self, name: &'a str) -> impl Iterator<Item = usize> + 'a {
        let matches = move |rule: &Rule| match &rule.target {
            Target::Name(n) => n == name,
            Target::Suffix(s) => name.ends_with(s.as_str()),
            Target::Host | Target::Net { .. } => false,
        };
        self.rules.iter().enumerate().filter(move |(_, r)| matches(r)).map(|(i, _)| i)
    }

    pub fn name(&self, name: &str) -> Name {
        let name = normalize(name);
        if name == HOST_NAME {
            let allowed = self.rules.iter().any(|r| r.target == Target::Host);
            return if allowed { Name::Host } else { Name::Unknown };
        }
        // An address is not a name, but the host's resolver would take it.
        let valid = is_name(&name) && name.parse::<Ipv4Addr>().is_err();
        if valid && (self.all || self.rules_for(&name).next().is_some()) {
            Name::Allowed(name)
        } else {
            Name::Unknown
        }
    }

    /// Remembers what an allowed name stands for.
    pub fn resolved(&mut self, name: &str, addresses: &[Ipv4Addr]) {
        let rules: Vec<usize> = self.rules_for(name).collect();
        for address in addresses {
            if self.resolved.len() >= MAX_RESOLVED && !self.resolved.contains_key(address) {
                return;
            }
            let known = self.resolved.entry(*address).or_default();
            known.extend(rules.iter().filter(|r| !known.contains(r)).collect::<Vec<_>>());
        }
    }

    /// Where the host has to connect to for the guest, if it may.
    pub fn destination(&self, to: SocketAddrV4) -> Option<SocketAddrV4> {
        let (address, port) = (*to.ip(), to.port());
        let mut rules = self.rules.iter().filter(|r| r.has_port(port));
        if port == 0 {
            return None;
        }
        if address == GATEWAY {
            let allowed = rules.any(|r| r.target == Target::Host);
            return allowed.then_some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        }
        // 0.0.0.0 is the host itself, on some systems.
        let first = address.octets()[0];
        if is_own_net(address) || first == 0 || first == 127 || first >= 224 {
            return None;
        }
        let bits = address.to_bits();
        if rules.any(|r| matches!(r.target, Target::Net { base, mask } if bits & mask == base)) {
            return Some(to);
        }
        // Not because of a name: whoever owns that decides on its address.
        if address.is_link_local() {
            return None;
        }
        let resolved =
            || self.resolved.get(&address).is_some_and(|r| r.iter().any(|i| self.rules[*i].has_port(port)));
        (self.all || resolved()).then_some(to)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(network: Network) -> Policy {
        Policy::new(&network).unwrap().unwrap()
    }

    fn reaches(policy: &Policy, to: &str) -> bool {
        policy.destination(to.parse().unwrap()).is_some()
    }

    #[test]
    fn addresses() {
        let p = policy(Network::new().allow("192.0.2.0/24").allow("198.51.100.7:53"));
        assert!(reaches(&p, "192.0.2.255:1") && !reaches(&p, "192.0.3.0:1"));
        assert!(reaches(&p, "198.51.100.7:53"));
        assert!(!reaches(&p, "198.51.100.7:54") && !reaches(&p, "198.51.100.8:53"));
        assert!(Policy::new(&Network::new()).unwrap().is_none());
    }

    #[test]
    fn names_stand_for_their_addresses() {
        let mut p = policy(Network::new().allow("a.example:443").allow("*.B.example"));
        assert_eq!(p.name("A.example."), Name::Allowed("a.example".into()));
        assert_eq!(p.name("x.y.b.example"), Name::Allowed("x.y.b.example".into()));
        for other in
            ["example", "b.example", "xb.example", "x.a.example", "", ".", "host.internal", "a..b.example"]
        {
            assert_eq!(p.name(other), Name::Unknown, "{other}");
        }
        assert!(!reaches(&p, "192.0.2.1:443"));
        let addresses = ["192.0.2.1", "169.254.169.254", "127.0.0.1"].map(|a| a.parse().unwrap());
        p.resolved("a.example", &addresses);
        assert!(reaches(&p, "192.0.2.1:443") && !reaches(&p, "192.0.2.1:80"));
        assert!(!reaches(&p, "169.254.169.254:443") && !reaches(&p, "127.0.0.1:443"));
        // Two names, one address.
        p.resolved("x.b.example", &addresses[..1]);
        assert!(reaches(&p, "192.0.2.1:80"));
    }

    #[test]
    fn all_has_exceptions() {
        let p = policy(Network::all());
        assert_eq!(p.name("any.example"), Name::Allowed("any.example".into()));
        assert_eq!(p.name("1.2.3.4"), Name::Unknown);
        assert!(reaches(&p, "1.1.1.1:53") && reaches(&p, "192.168.1.1:80"));
        for not in [
            "10.0.2.2:80",
            "10.0.2.9:80",
            "127.0.0.1:80",
            "0.0.0.0:80",
            "255.255.255.255:80",
            "169.254.169.254:80",
            "1.1.1.1:0",
        ] {
            assert!(!reaches(&p, not), "{not}");
        }
        let p = policy(Network::all().allow("169.254.169.254:80").allow("host.internal:81"));
        assert!(reaches(&p, "169.254.169.254:80") && !reaches(&p, "169.254.169.254:81"));
        assert_eq!(p.destination("10.0.2.2:81".parse().unwrap()), Some("127.0.0.1:81".parse().unwrap()));
        assert!(!reaches(&p, "10.0.2.2:80"));
        assert_eq!(p.name("host.internal"), Name::Host);
    }

    #[test]
    fn rejects_bad_destinations() {
        for bad in [
            "",
            "*",
            "*.",
            "a..b",
            "a b",
            "http://a.example",
            "a.example:",
            "a.example:0",
            "a.example:65536",
            "::1",
            "[::1]:80",
            "1.2.3",
            "1.2.3.4/33",
            "1.2.3.4/x",
            "a.example/8",
            "localhost",
            "127.0.0.1:80",
            "a.*.example",
        ] {
            assert!(Policy::new(&Network::all().allow(bad)).is_err(), "{bad}");
        }
        assert!(Policy::new(&Network::new().allow("0.0.0.0/0")).is_ok());
    }
}
