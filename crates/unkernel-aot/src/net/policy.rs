use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};

use super::{GATEWAY, HOST_NAME, is_own_net};
use crate::Error;

/// What a guest may connect to, over TCP and UDP, or ping, and which of its ports can be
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
/// subject to the host's routes and firewall. Nobody can connect to it, except to ports that
/// you [`publish`](Self::publish).
///
/// The guest's kernel has only IPv4. It can still connect to names that only have IPv6
/// addresses, if the host can: it gets an address of 240.0.0.0/5 for them, which nobody has.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Network {
    all: bool,
    rules: Vec<String>,
    /// Where the host listens, and the port of the guest.
    pub(super) published: Vec<(SocketAddr, u16)>,
    pub(super) published_udp: Vec<(SocketAddr, u16)>,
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
    /// - link-local addresses (169.254.0.0/16), and their like for IPv6, where clouds hand out
    ///   credentials.
    pub fn all() -> Self {
        Self { all: true, ..Self::default() }
    }

    /// Allows one destination, on all ports and for pings, or with `:PORT` at the end, on
    /// one port:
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

    /// Like [`publish`](Self::publish), for a UDP port.
    /// [`Child::published_udp`](crate::Child::published_udp) tells which one the system chose.
    ///
    /// The guest can answer a client for a minute after its last datagram. If nothing listens
    /// in the guest, clients do not hear of it.
    pub fn publish_udp(self, host: u16, guest: u16) -> Self {
        self.publish_udp_on((Ipv4Addr::LOCALHOST, host), guest)
    }

    /// Like [`publish_on`](Self::publish_on), for a UDP port. **Who can reach that address can
    /// send to the guest.**
    pub fn publish_udp_on(mut self, host: impl Into<SocketAddr>, guest: u16) -> Self {
        self.published_udp.push((host.into(), guest));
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
            Some((target, _)) if target.contains(':') => {
                return Err("the guest has no IPv6, but can reach names with it".into());
            }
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
    /// The IPv6 addresses that the guest knows by one that we made up.
    stand_ins: BTreeMap<Ipv4Addr, Ipv6Addr>,
}

impl Policy {
    /// `None` if nothing is allowed, and no port is published.
    pub fn new(network: &Network) -> Result<Option<Self>, Error> {
        let rules = network.rules.iter().map(|text| {
            Rule::parse(text)
                .map_err(|why| Error::Config(format!("bad destination for the network, {text:?}: {why}")))
        });
        let rules = rules.collect::<Result<Vec<_>, _>>()?;
        let is_published = !network.published.is_empty() || !network.published_udp.is_empty();
        let some = network.all || !rules.is_empty() || is_published;
        Ok(some.then(|| Self {
            all: network.all,
            rules,
            resolved: BTreeMap::new(),
            stand_ins: BTreeMap::new(),
        }))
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

    /// Remembers what an allowed name stands for. Returns the addresses for the guest: only if
    /// there are none of IPv4, it gets some for those of IPv6.
    pub fn resolved(&mut self, name: &str, addresses: &[IpAddr]) -> Vec<Ipv4Addr> {
        let v4 = addresses.iter().filter_map(|a| if let IpAddr::V4(a) = a { Some(*a) } else { None });
        let mut out: Vec<_> = v4.collect();
        if out.is_empty() {
            for address in addresses {
                if let IpAddr::V6(address) = address
                    && is_for_guests(*address)
                {
                    out.extend(self.stand_in(*address));
                }
            }
        }
        let rules: Vec<usize> = self.rules_for(name).collect();
        for address in &out {
            if self.resolved.len() >= MAX_RESOLVED && !self.resolved.contains_key(address) {
                break;
            }
            let known = self.resolved.entry(*address).or_default();
            known.extend(rules.iter().filter(|r| !known.contains(r)).collect::<Vec<_>>());
        }
        out
    }

    /// An address for this one, if there are not too many. It depends on that alone, almost
    /// always, so that a guest that is restored from a snapshot can only know the right one.
    pub(super) fn stand_in(&mut self, address: Ipv6Addr) -> Option<Ipv4Addr> {
        // The finalizer of MurmurHash3, for each half.
        let mix = |mut x: u64| {
            x = (x ^ x >> 33).wrapping_mul(0xff51_afd7_ed55_8ccd);
            x = (x ^ x >> 33).wrapping_mul(0xc4ce_b9fe_1a85_ec53);
            x ^ x >> 33
        };
        let bits = address.to_bits();
        let start = mix(mix((bits >> 64) as u64) ^ bits as u64) as u32;
        for i in 0..64 {
            let candidate = Ipv4Addr::from_bits(STAND_INS | start.wrapping_add(i) & !STAND_INS_MASK);
            match self.stand_ins.get(&candidate) {
                Some(known) if *known == address => return Some(candidate),
                Some(_) => {}
                None if self.stand_ins.len() >= MAX_RESOLVED => return None,
                None => {
                    self.stand_ins.insert(candidate, address);
                    return Some(candidate);
                }
            }
        }
        None
    }

    /// Where the host has to connect to for the guest, if it may.
    pub fn destination(&self, to: SocketAddrV4) -> Option<SocketAddr> {
        let port = to.port();
        if port == 0 {
            return None;
        }
        self.address(*to.ip(), Some(port)).map(|address| SocketAddr::new(address, port))
    }

    /// Whom the host has to ping for the guest, if it may. A rule for one port does not
    /// allow that.
    pub fn ping(&self, to: Ipv4Addr) -> Option<IpAddr> {
        self.address(to, None)
    }

    fn address(&self, address: Ipv4Addr, port: Option<u16>) -> Option<IpAddr> {
        let has_port = |r: &Rule| match port {
            Some(port) => r.has_port(port),
            None => r.port.is_none(),
        };
        let mut rules = self.rules.iter().filter(|r| has_port(r));
        if address == GATEWAY {
            let allowed = rules.any(|r| r.target == Target::Host);
            return allowed.then_some(Ipv4Addr::LOCALHOST.into());
        }
        let resolved =
            || self.resolved.get(&address).is_some_and(|r| r.iter().any(|i| has_port(&self.rules[*i])));
        if let Some(known) = self.stand_ins.get(&address) {
            return (self.all || resolved()).then_some((*known).into());
        }
        // 0.0.0.0 is the host itself, on some systems.
        let first = address.octets()[0];
        if is_own_net(address) || first == 0 || first == 127 || first >= 224 {
            return None;
        }
        let bits = address.to_bits();
        if rules.any(|r| matches!(r.target, Target::Net { base, mask } if bits & mask == base)) {
            return Some(address.into());
        }
        // Not because of a name: whoever owns that decides on its address.
        if address.is_link_local() {
            return None;
        }
        (self.all || resolved()).then_some(address.into())
    }
}

/// Addresses that are reserved, and which no host has.
const STAND_INS: u32 = 240 << 24;
const STAND_INS_MASK: u32 = 0xf800_0000;

/// Whether a name can lead a guest there: not to the host itself, or to where only the host
/// should go.
fn is_for_guests(address: Ipv6Addr) -> bool {
    let segments = address.segments();
    match segments {
        // How to reach IPv4 through a translator.
        [0x64, 0xff9b, 0, 0, 0, 0, high, low] => {
            let v4 = Ipv4Addr::from_bits(u32::from(high) << 16 | u32::from(low));
            let first = v4.octets()[0];
            !v4.is_link_local() && !matches!(first, 0 | 127 | 224..)
        }
        // Where Amazon's and Google's clouds hand out credentials.
        [0xfd00, 0xec2, ..] | [0xfd20, 0xce, ..] => false,
        // Global addresses, and those of local networks.
        [first, ..] => first >> 13 == 1 || first >> 9 == 0xfc >> 1,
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
        assert_eq!(p.resolved("a.example", &addresses), addresses);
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
    fn names_with_ipv6() {
        let mut p = policy(Network::new().allow("a.example:443").allow("b.example"));
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let (one, two) = (ip("2001:db8::1"), ip("fd12::2"));
        let guest = p.resolved("a.example", &[one, two]);
        assert!(guest.len() == 2 && guest.iter().all(|a| (240..248).contains(&a.octets()[0])), "{guest:?}");
        for (known, real) in guest.iter().zip([one, two]) {
            let to = |port| p.destination(SocketAddrV4::new(*known, port));
            assert_eq!((to(443), to(80)), (Some(SocketAddr::new(real, 443)), None));
            assert_eq!(p.ping(*known), None);
        }
        // The same ones each time, in another machine as well.
        assert_eq!(p.resolved("b.example", &[two]), guest[1..]);
        assert_eq!(p.ping(guest[1]), Some(two));
        assert_eq!(policy(Network::all()).resolved("c.example", &[two, one]), [guest[1], guest[0]]);
        // Others lead nowhere, also with everything allowed.
        let mut all = policy(Network::all());
        assert!(!reaches(&all, &format!("{}:443", guest[0])));
        // IPv4 is enough.
        let v4 = Ipv4Addr::new(192, 0, 2, 1);
        assert_eq!(p.resolved("a.example", &[one, v4.into()]), [v4]);

        for not in [
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "::127.0.0.1",
            "fe80::1",
            "ff02::1",
            "fec0::1",
            "fd00:ec2::254",
            "fd20:ce::254",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b::7f00:1",
        ] {
            assert!(all.resolved("c.example", &[ip(not)]).is_empty(), "{not}");
        }
        assert_eq!(all.resolved("c.example", &[ip("64:ff9b::102:304")]).len(), 1);
    }

    #[test]
    fn stand_ins_are_limited() {
        let mut p = policy(Network::all());
        let address = |i| Ipv6Addr::from_bits((0x2001 << 112) + i);
        let known: std::collections::BTreeSet<_> =
            (0..MAX_RESOLVED as u128).map(|i| p.stand_in(address(i)).unwrap()).collect();
        assert_eq!(known.len(), MAX_RESOLVED);
        assert_eq!(p.stand_in(address(1 << 20)), None);
        assert!(p.stand_in(address(5)).is_some());
    }

    #[test]
    fn pings() {
        let p = policy(Network::new().allow("192.0.2.0/24").allow("198.51.100.7:53"));
        let ping = |p: &Policy, to: &str| p.ping(to.parse().unwrap());
        assert!(ping(&p, "192.0.2.9").is_some() && ping(&p, "198.51.100.7").is_none());
        let p = policy(Network::all());
        assert!(ping(&p, "1.1.1.1").is_some());
        assert!(
            ["169.254.169.254", "127.0.0.1", "10.0.2.9", "255.255.255.255"]
                .iter()
                .all(|a| ping(&p, a).is_none())
        );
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
