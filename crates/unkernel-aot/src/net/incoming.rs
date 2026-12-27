//! Ports of the host that lead to the guest.

use std::net::{IpAddr, SocketAddr, SocketAddrV4};

use mio::net::{TcpListener, TcpStream, UdpSocket};

use super::{GATEWAY, is_own_net};
use crate::{Error, Network};

/// A socket of the host that listens for the guest, of either kind.
pub struct Published<S = TcpListener> {
    pub socket: S,
    pub address: SocketAddr,
    pub guest_port: u16,
}

impl Published {
    /// Takes the ports of the host.
    pub fn listen(network: &Network) -> Result<Vec<Self>, Error> {
        take(&network.published, |address| TcpListener::bind(address).and_then(|s| Ok((s.local_addr()?, s))))
    }
}

impl Published<UdpSocket> {
    pub fn listen_udp(network: &Network) -> Result<Vec<Self>, Error> {
        take(&network.published_udp, |address| {
            UdpSocket::bind(address).and_then(|s| Ok((s.local_addr()?, s)))
        })
    }
}

fn take<S>(
    ports: &[(SocketAddr, u16)],
    listen: impl Fn(SocketAddr) -> std::io::Result<(SocketAddr, S)>,
) -> Result<Vec<Published<S>>, Error> {
    let take = |&(address, guest_port): &(SocketAddr, u16)| {
        if guest_port == 0 {
            return Err(Error::Config("port 0 of the guest cannot be published".into()));
        }
        match listen(address) {
            Ok((address, socket)) => Ok(Published { socket, address, guest_port }),
            Err(e) => {
                let why = format!("cannot listen on {address}: {e}");
                Err(Error::Io(std::io::Error::new(e.kind(), why)))
            }
        }
    };
    ports.iter().map(take).collect()
}

/// Who the guest sees for a client. That is the client itself, if the guest's answer
/// gets back to us, and the gateway otherwise, with any port.
pub fn seen_as(client: SocketAddr) -> SocketAddrV4 {
    let any_port = SocketAddrV4::new(GATEWAY, 0);
    let IpAddr::V4(ip) = client.ip().to_canonical() else { return any_port };
    let first = ip.octets()[0];
    if is_own_net(ip) || first == 0 || first == 127 || first >= 224 {
        return any_port;
    }
    SocketAddrV4::new(ip, client.port())
}

/// Makes the host's side see that a connection broke, and did not just end, when the
/// stream is dropped.
pub fn reset_on_drop(stream: &TcpStream) {
    let _ = socket2::SockRef::from(stream).set_linger(Some(std::time::Duration::ZERO));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clients() {
        let seen = |client: &str| seen_as(client.parse().unwrap()).to_string();
        assert_eq!(seen("192.0.2.1:5000"), "192.0.2.1:5000");
        assert_eq!(seen("[::ffff:192.0.2.1]:5000"), "192.0.2.1:5000");
        for other in ["127.0.0.1:1", "10.0.2.15:1", "10.0.2.2:1", "[::1]:1", "[2001:db8::1]:1", "0.0.0.0:1"] {
            assert_eq!(seen(other), "10.0.2.2:0", "{other}");
        }
    }

    #[test]
    fn ports_of_the_host() {
        let first = Published::listen(&Network::new().publish(0, 80)).unwrap();
        let address = first[0].address;
        assert!(address.ip().is_loopback() && address.port() != 0);
        let error = Published::listen(&Network::new().publish(address.port(), 81)).err().unwrap();
        assert!(matches!(&error, Error::Io(e) if e.kind() == std::io::ErrorKind::AddrInUse), "{error}");
        assert!(error.to_string().contains(&address.to_string()), "{error}");
        assert!(matches!(Published::listen(&Network::new().publish(0, 0)), Err(Error::Config(_))));
    }
}
