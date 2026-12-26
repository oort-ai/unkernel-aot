//! The thread that relays between the guest's packets and the host's sockets.
//!
//! smoltcp ends the guest's TCP connections, whatever their destination is. The
//! guest gets its SYN answered when the host has connected, so that it sees the
//! failures as well. UDP and what else a network has is simple enough to do here.

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

use mio::net::{TcpStream, UdpSocket};
use mio::{Events, Interest, Poll, Token, Waker};
use smoltcp::iface::{self, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, Checksum, DeviceCapabilities, Medium};
use smoltcp::socket::tcp::{self, State};
use smoltcp::time;
use smoltcp::wire::{HardwareAddress, IpCidr, IpProtocol, Ipv4Packet, TcpPacket, UdpPacket};

use super::dns::{MAX_ANSWERS, Query};
use super::policy::{Name, Policy};
use super::{DNS, GATEWAY, GATEWAY_MAC, GUEST, GUEST_MAC, Link, MAX_QUEUED, NETMASK};
use crate::host::{IRQ_NET, Shared};

/// Ours; the guest's can be lower. Larger packets are faster, and up to this, the
/// guest's kernel can keep one in a buffer of 16 KiB.
const MTU: usize = 15000;
const ETHERNET: usize = 14;

/// What a connection holds, in each direction.
const BUFFER: usize = 128 << 10;

/// They take the host's memory, and file descriptors, of which a process may have
/// as few as 256.
const MAX_TCP: usize = 128;
const MAX_UDP: usize = 32;
const MAX_LOOKUPS: usize = 16;

/// UDP has no connections, so this is when one ends.
const UDP_IDLE: Duration = Duration::from_secs(60);

const WAKE: Token = Token(0);

type Resolved = (String, Vec<Ipv4Addr>);

/// Starts the network, for the machine that `shared` makes of the link.
pub fn start(policy: Policy, shared: impl FnOnce(Link) -> Arc<Shared>) -> std::io::Result<Arc<Shared>> {
    let stack = new_stack(policy, shared)?;
    let shared = stack.shared.clone();
    std::thread::Builder::new().name("unkernel-net".into()).spawn(move || stack.run())?;
    Ok(shared)
}

fn new_stack(policy: Policy, shared: impl FnOnce(Link) -> Arc<Shared>) -> std::io::Result<Stack> {
    let poll = Poll::new()?;
    let shared = shared(Link::new(Waker::new(poll.registry(), WAKE)?));
    let mut wire = Wire::default();
    let mut config = iface::Config::new(HardwareAddress::Ip);
    config.random_seed = getrandom::u64().map_err(std::io::Error::from)?;
    let mut iface = Interface::new(config, &mut wire, time::Instant::ZERO);
    iface.update_ip_addrs(|a| a.push(IpCidr::new(GATEWAY.into(), 24)).expect("there is room for one"));
    // It takes packets for any address that it has a route to by way of itself.
    iface.set_any_ip(true);
    iface.routes_mut().add_default_ipv4_route(GATEWAY).expect("there is room for one");
    let (lookup_done, lookups_done) = mpsc::channel();
    Ok(Stack {
        shared,
        policy,
        poll,
        epoch: Instant::now(),
        iface,
        sockets: SocketSet::new(Vec::new()),
        wire,
        next_token: 1,
        tcp: HashMap::new(),
        udp: HashMap::new(),
        lookups: HashMap::new(),
        lookup_done,
        lookups_done,
    })
}

/// The guest's port, and where it wants to go.
type Flow = (u16, SocketAddrV4);

struct Tcp {
    token: Token,
    stream: TcpStream,
    handle: SocketHandle,
    connected: bool,
    /// Whether to try, until the host's socket would block.
    readable: bool,
    writable: bool,
    /// The host's socket has no more, or will not take more.
    read_all: bool,
    wrote_all: bool,
    failed: bool,
}

struct Udp {
    token: Token,
    socket: UdpSocket,
    readable: bool,
    used: Instant,
}

struct Stack {
    shared: Arc<Shared>,
    policy: Policy,
    poll: Poll,
    epoch: Instant,
    iface: Interface,
    sockets: SocketSet<'static>,
    wire: Wire,
    next_token: usize,
    tcp: HashMap<Flow, Tcp>,
    udp: HashMap<Flow, Udp>,
    /// Those who wait for a name: their port and query.
    lookups: HashMap<String, Vec<(u16, Query)>>,
    lookup_done: Sender<Resolved>,
    lookups_done: Receiver<Resolved>,
}

impl Stack {
    fn run(mut self) {
        let mut events = Events::with_capacity(256);
        let mut timeout = None;
        loop {
            match self.poll.poll(&mut events, timeout) {
                Err(e) if e.kind() != ErrorKind::Interrupted => return,
                // The events are those of the last time.
                Err(_) => events.clear(),
                Ok(()) => {}
            }
            self.mark(&events);
            let Some(frames) = self.link().take() else { return };
            while let Ok((name, addresses)) = self.lookups_done.try_recv() {
                self.finish_lookup(&name, &addresses);
            }
            for frame in frames {
                self.frame(frame);
            }
            self.relay_udp();
            self.relay_tcp();
            timeout = self.timeout();
        }
    }

    fn link(&self) -> &Link {
        self.shared.net.as_ref().expect("the network was started with a link")
    }

    fn now(&self) -> time::Instant {
        time::Instant::from_micros(self.epoch.elapsed().as_micros() as i64)
    }

    fn timeout(&mut self) -> Option<Duration> {
        let now = self.now();
        // If the guest has no room, it says when it does.
        let tcp = (self.wire.room > 0).then(|| self.iface.poll_delay(now, &self.sockets)).flatten();
        let udp = (!self.udp.is_empty()).then_some(UDP_IDLE / 4);
        tcp.map(Duration::from).into_iter().chain(udp).min()
    }

    /// Notes which of the host's sockets are ready.
    fn mark(&mut self, events: &Events) {
        for event in events.iter().filter(|e| e.token() != WAKE) {
            let readable = event.is_readable() || event.is_read_closed() || event.is_error();
            let writable = event.is_writable() || event.is_write_closed() || event.is_error();
            if let Some(c) = self.tcp.values_mut().find(|c| c.token == event.token()) {
                c.readable |= readable;
                c.writable |= writable;
            } else if let Some(c) = self.udp.values_mut().find(|c| c.token == event.token()) {
                c.readable |= readable;
            }
        }
    }

    /// Hands frames over to the guest, and finds out how many more it can have.
    fn flush(&mut self) {
        let sent = !self.wire.sent.is_empty();
        let queued = {
            let mut queues = self.shared.net.as_ref().expect("see `link`").lock();
            queues.to_guest.extend(self.wire.sent.drain(..));
            queues.full = queues.to_guest.len() >= MAX_QUEUED;
            queues.to_guest.len()
        };
        self.wire.room = MAX_QUEUED.saturating_sub(queued);
        if sent {
            self.shared.raise(IRQ_NET);
        }
    }

    fn token(&mut self) -> Token {
        self.next_token += 1;
        Token(self.next_token)
    }

    /// A frame from the guest. What is not understood is dropped.
    fn frame(&mut self, mut frame: Vec<u8>) {
        match frame.get(12..ETHERNET) {
            Some([8, 6]) => self.wire.sent.extend(arp_reply(&frame[ETHERNET..])),
            Some([8, 0]) => {
                frame.drain(..ETHERNET);
                self.packet(frame);
            }
            _ => {}
        }
    }

    fn packet(&mut self, bytes: Vec<u8>) {
        let Ok(ip) = Ipv4Packet::new_checked(&bytes[..]) else { return };
        if ip.more_frags() || ip.frag_offset() != 0 {
            return;
        }
        let protocol = ip.next_header();
        if protocol == IpProtocol::Udp {
            let Ok(udp) = UdpPacket::new_checked(ip.payload()) else { return };
            let to = SocketAddrV4::new(ip.dst_addr(), udp.dst_port());
            if to.port() == DHCP_SERVER {
                self.wire.sent.extend(dhcp_reply(udp.payload()));
            } else if ip.src_addr() == GUEST {
                self.datagram((udp.src_port(), to), udp.payload());
            }
        } else if protocol == IpProtocol::Tcp && ip.src_addr() == GUEST {
            let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else { return };
            let flow = (tcp.src_port(), SocketAddrV4::new(ip.dst_addr(), tcp.dst_port()));
            if tcp.syn() && !tcp.ack() && !self.tcp.contains_key(&flow) {
                self.connect(flow);
            }
            // Those without a connection are answered with a reset.
            self.wire.received = Some(bytes);
            self.poll_iface();
        }
    }

    fn poll_iface(&mut self) {
        let now = self.now();
        self.iface.poll(now, &mut self.wire, &mut self.sockets);
    }

    /// Starts a connection, if it is allowed, for a SYN that comes next.
    fn connect(&mut self, flow: Flow) {
        let (_, to) = flow;
        let Some(destination) = self.policy.destination(to) else { return };
        if self.tcp.len() >= MAX_TCP {
            return;
        }
        let Ok(mut stream) = TcpStream::connect(SocketAddr::V4(destination)) else { return };
        let token = self.token();
        if self.poll.registry().register(&mut stream, token, Interest::READABLE | Interest::WRITABLE).is_err()
        {
            return;
        }
        let buffer = || tcp::SocketBuffer::new(vec![0; BUFFER]);
        let mut socket = tcp::Socket::new(buffer(), buffer());
        socket.set_nagle_enabled(false);
        socket.set_ack_delay(None);
        socket.pause_synack(true);
        socket.listen((*to.ip(), to.port())).expect("the port is not 0, and the socket is new");
        let connection = Tcp {
            token,
            stream,
            handle: self.sockets.add(socket),
            connected: false,
            readable: false,
            writable: false,
            read_all: false,
            wrote_all: false,
            failed: false,
        };
        self.tcp.insert(flow, connection);
    }

    fn relay_tcp(&mut self) {
        loop {
            self.flush();
            self.poll_iface();
            let mut progress = false;
            for c in self.tcp.values_mut() {
                progress |= c.relay(self.sockets.get_mut(c.handle));
            }
            if !progress {
                break;
            }
        }
        let (sockets, registry) = (&mut self.sockets, self.poll.registry());
        self.tcp.retain(|_, c| {
            let keep = !c.is_over(sockets.get(c.handle));
            if !keep {
                sockets.remove(c.handle);
                let _ = registry.deregister(&mut c.stream);
            }
            keep
        });
        self.flush();
    }

    fn datagram(&mut self, flow: Flow, data: &[u8]) {
        let (port, to) = flow;
        if to == SocketAddrV4::new(DNS, 53) {
            if let Some(query) = Query::parse(data) {
                self.query(port, query);
            }
            return;
        }
        if !self.udp.contains_key(&flow) {
            let Some(destination) = self.policy.destination(to) else { return };
            if self.udp.len() >= MAX_UDP {
                let oldest = self.udp.iter().min_by_key(|(_, u)| u.used).map(|(flow, _)| *flow);
                self.udp.remove(&oldest.expect("there are some"));
            }
            let token = self.token();
            let Ok(socket) = self.open_udp(destination, token) else { return };
            self.udp.insert(flow, Udp { token, socket, readable: false, used: Instant::now() });
        }
        let udp = self.udp.get_mut(&flow).expect("it was just added");
        udp.used = Instant::now();
        // Like any datagram, it may get lost.
        let _ = udp.socket.send(data);
    }

    fn open_udp(&self, to: SocketAddrV4, token: Token) -> std::io::Result<UdpSocket> {
        // For the loopback interface, so that nobody else can reach it.
        let from = if to.ip().is_loopback() { Ipv4Addr::LOCALHOST } else { Ipv4Addr::UNSPECIFIED };
        let mut socket = UdpSocket::bind(SocketAddr::V4(SocketAddrV4::new(from, 0)))?;
        // It then receives only from there.
        socket.connect(SocketAddr::V4(to))?;
        self.poll.registry().register(&mut socket, token, Interest::READABLE)?;
        Ok(socket)
    }

    fn relay_udp(&mut self) {
        if self.udp.is_empty() {
            return;
        }
        let mut buf = [0; 1 << 16];
        for ((port, from), udp) in &mut self.udp {
            // Datagrams can come faster than the guest takes them. The host's
            // socket then drops them.
            while udp.readable && self.wire.sent.len() < self.wire.room {
                match udp.socket.recv(&mut buf) {
                    Ok(n) => {
                        udp.used = Instant::now();
                        self.wire.sent.extend(udp_frame(*from, *port, &buf[..n]));
                    }
                    // Nobody was there, for a datagram before.
                    Err(e)
                        if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset) => {}
                    Err(_) => udp.readable = false,
                }
            }
        }
        self.udp.retain(|_, u| u.used.elapsed() < UDP_IDLE);
    }

    fn query(&mut self, port: u16, query: Query) {
        let host = [GATEWAY];
        let answer = match self.policy.name(&query.name) {
            Name::Unknown => query.answer(None),
            _ if !query.for_address => query.answer(Some(&[])),
            Name::Host => query.answer(Some(&host)),
            Name::Allowed(name) => {
                if let Some(waiting) = self.lookups.get_mut(&name) {
                    if waiting.len() < MAX_LOOKUPS {
                        waiting.push((port, query));
                    }
                } else if self.lookups.len() < MAX_LOOKUPS && self.look_up(name.clone()) {
                    self.lookups.insert(name, vec![(port, query)]);
                }
                return;
            }
        };
        self.wire.sent.extend(udp_frame(SocketAddrV4::new(DNS, 53), port, &answer));
    }

    /// The host's resolver blocks, so it gets a thread.
    fn look_up(&self, name: String) -> bool {
        let (done, shared) = (self.lookup_done.clone(), self.shared.clone());
        let thread = std::thread::Builder::new().name("unkernel-dns".into()).spawn(move || {
            let mut addresses = Vec::new();
            for address in (&*name, 0).to_socket_addrs().into_iter().flatten() {
                if let SocketAddr::V4(v4) = address
                    && !addresses.contains(v4.ip())
                    && addresses.len() < MAX_ANSWERS
                {
                    addresses.push(*v4.ip());
                }
            }
            let _ = done.send((name, addresses));
            shared.net.as_ref().expect("see `link`").wake();
        });
        thread.is_ok()
    }

    fn finish_lookup(&mut self, name: &str, addresses: &[Ipv4Addr]) {
        self.policy.resolved(name, addresses);
        let answer = (!addresses.is_empty()).then_some(addresses);
        for (port, query) in self.lookups.remove(name).into_iter().flatten() {
            self.wire.sent.extend(udp_frame(SocketAddrV4::new(DNS, 53), port, &query.answer(answer)));
        }
    }
}

impl Link {
    /// The frames from the guest, or `None` if the machine has ended.
    fn take(&self) -> Option<Vec<Vec<u8>>> {
        let mut queues = self.lock();
        (!queues.down).then(|| std::mem::take(&mut queues.to_host))
    }
}

impl Tcp {
    /// Moves what can be moved. Returns whether there was anything.
    fn relay(&mut self, socket: &mut tcp::Socket) -> bool {
        if self.failed || !self.connected && !self.finish_connecting(socket) {
            return false;
        }
        let mut progress = false;
        while self.writable && socket.can_recv() && !self.failed {
            let written = socket.recv(|data| match self.stream.write(data) {
                Ok(n) => (n, Ok(n)),
                Err(e) => (0, Err(e)),
            });
            match written.expect("it can receive") {
                Ok(n) if n > 0 => progress = true,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => self.writable = false,
                _ => self.fail(socket),
            }
        }
        while self.readable && !self.read_all && socket.can_send() && !self.failed {
            let read = socket.send(|room| match self.stream.read(room) {
                Ok(n) => (n, Ok(n)),
                Err(e) => (0, Err(e)),
            });
            match read.expect("it can send") {
                Ok(n) => {
                    progress = true;
                    if n == 0 {
                        self.read_all = true;
                        socket.close();
                    }
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => self.readable = false,
                Err(_) => self.fail(socket),
            }
        }
        let guest_done =
            matches!(socket.state(), State::CloseWait | State::LastAck | State::Closing | State::TimeWait);
        if guest_done && !socket.can_recv() && !self.wrote_all {
            self.wrote_all = true;
            let _ = self.stream.shutdown(std::net::Shutdown::Write);
        }
        progress | self.failed
    }

    fn finish_connecting(&mut self, socket: &mut tcp::Socket) -> bool {
        if !std::mem::take(&mut self.writable) {
            return false;
        }
        match (self.stream.take_error(), self.stream.peer_addr()) {
            (Ok(None), Ok(_)) => {
                let _ = self.stream.set_nodelay(true);
                socket.pause_synack(false);
                (self.connected, self.readable, self.writable) = (true, true, true);
            }
            // Not yet.
            (Ok(None), Err(e)) if e.kind() == ErrorKind::NotConnected => return false,
            _ => self.fail(socket),
        }
        // Either way, there is something to tell the guest.
        true
    }

    /// Resets the guest's connection.
    fn fail(&mut self, socket: &mut tcp::Socket) {
        self.failed = true;
        socket.abort();
    }

    fn is_over(&self, socket: &tcp::Socket) -> bool {
        let over = match socket.state() {
            // The guest has given up, before the connection was there.
            State::Listen => true,
            // The guest knows of its end.
            State::Closed => socket.remote_endpoint().is_none(),
            State::TimeWait => true,
            _ => false,
        };
        over && (self.failed || !self.connected || !socket.can_recv())
    }
}

/// The stack's end of the cable. It carries IP packets for smoltcp.
#[derive(Default)]
struct Wire {
    received: Option<Vec<u8>>,
    /// Frames for the guest, and how many there may be.
    sent: Vec<Vec<u8>>,
    room: usize,
}

struct Incoming(Vec<u8>);
struct Outgoing<'a>(&'a mut Vec<Vec<u8>>);

impl phy::RxToken for Incoming {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for Outgoing<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = ethernet(0x0800, len);
        frame.resize(ETHERNET + len, 0);
        let result = f(&mut frame[ETHERNET..]);
        self.0.push(frame);
        result
    }
}

impl phy::Device for Wire {
    type RxToken<'a> = Incoming;
    type TxToken<'a> = Outgoing<'a>;

    fn receive(&mut self, _: time::Instant) -> Option<(Incoming, Outgoing<'_>)> {
        let packet = self.received.take()?;
        Some((Incoming(packet), Outgoing(&mut self.sent)))
    }

    fn transmit(&mut self, _: time::Instant) -> Option<Outgoing<'_>> {
        (self.sent.len() < self.room).then_some(Outgoing(&mut self.sent))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = MTU;
        // Nothing gets damaged on the way. The guest's driver knows that too, but
        // its kernel still checks the IP header.
        capabilities.checksum.ipv4 = Checksum::Tx;
        capabilities.checksum.tcp = Checksum::None;
        capabilities
    }
}

/// The header of a frame for the guest.
fn ethernet(kind: u16, len: usize) -> Vec<u8> {
    let mut frame = Vec::with_capacity(ETHERNET + len);
    frame.extend_from_slice(&GUEST_MAC);
    frame.extend_from_slice(&GATEWAY_MAC);
    frame.extend_from_slice(&kind.to_be_bytes());
    frame
}

/// `None` if it does not fit into a frame.
fn udp_frame(from: SocketAddrV4, to_port: u16, data: &[u8]) -> Option<Vec<u8>> {
    let len = 28 + data.len();
    if len > MTU {
        return None;
    }
    let mut frame = ethernet(0x0800, len);
    let be = |n: usize| (n as u16).to_be_bytes();
    // Version, no options; not to be fragmented; a TTL of 64; UDP.
    let [l0, l1] = be(len);
    let mut ip = [0x45, 0, l0, l1, 0, 0, 0x40, 0, 64, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    ip[12..16].copy_from_slice(&from.ip().octets());
    ip[16..].copy_from_slice(&GUEST.octets());
    let sum: u32 = ip.chunks(2).map(|b| u32::from(b[0]) << 8 | u32::from(b[1])).sum();
    let sum = !((sum & 0xffff) + (sum >> 16)) as u16;
    ip[10..12].copy_from_slice(&sum.to_be_bytes());
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&from.port().to_be_bytes());
    frame.extend_from_slice(&to_port.to_be_bytes());
    frame.extend_from_slice(&be(8 + data.len()));
    // No checksum, which is allowed.
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(data);
    Some(frame)
}

fn arp_reply(request: &[u8]) -> Option<Vec<u8>> {
    // Ethernet and IPv4, a request, for one of our addresses.
    let target: [u8; 4] = request.get(24..28)?.try_into().unwrap();
    if request[..8] != [0, 1, 8, 0, 6, 4, 0, 1] || ![GATEWAY, DNS].contains(&target.into()) {
        return None;
    }
    let mut reply = ethernet(0x0806, 28);
    reply.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
    reply.extend_from_slice(&GATEWAY_MAC);
    reply.extend_from_slice(&target);
    reply.extend_from_slice(&request[8..18]);
    Some(reply)
}

const DHCP_SERVER: u16 = 67;
const DHCP_CLIENT: u16 = 68;

/// Gives the guest its address, if it asks. `Command` knows it already.
fn dhcp_reply(request: &[u8]) -> Option<Vec<u8>> {
    const OPTIONS: usize = 240;
    if *request.first()? != 1 || request.get(OPTIONS - 4..OPTIONS)? != [99, 130, 83, 99] {
        return None;
    }
    let mut options = &request[OPTIONS..];
    let kind = loop {
        match options {
            [0, rest @ ..] => options = rest,
            [53, 1, kind, ..] => break *kind,
            [_, len, rest @ ..] => options = rest.get(*len as usize..)?,
            _ => return None,
        }
    };
    // Discover is answered by an offer, and a request by an acknowledgement.
    let kind = match kind {
        1 => 2,
        3 => 5,
        _ => return None,
    };
    let mut reply = request[..OPTIONS].to_vec();
    reply[0] = 2;
    reply[16..20].copy_from_slice(&GUEST.octets());
    reply[20..24].copy_from_slice(&GATEWAY.octets());
    reply[44..OPTIONS - 4].fill(0);
    reply.extend_from_slice(&[53, 1, kind]);
    for (option, address) in [(54, GATEWAY), (1, NETMASK), (3, GATEWAY), (6, DNS)] {
        reply.extend_from_slice(&[option, 4]);
        reply.extend_from_slice(&address.octets());
    }
    // The lease does not end.
    reply.extend_from_slice(&[51, 4, 255, 255, 255, 255, 255]);
    udp_frame(SocketAddrV4::new(GATEWAY, DHCP_SERVER), DHCP_CLIENT, &reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Network;

    fn stack(network: &Network) -> Stack {
        let policy = Policy::new(network).unwrap().unwrap();
        new_stack(policy, |link| Arc::new(Shared::new(None, Some(link)))).unwrap()
    }

    /// What the guest gets for a frame.
    fn answers(stack: &mut Stack, frame: &[u8]) -> Vec<Vec<u8>> {
        stack.frame(frame.to_vec());
        stack.relay_udp();
        stack.relay_tcp();
        std::iter::from_fn(|| stack.link().receive()).collect()
    }

    /// Turns one of our frames around, so that it comes from the guest.
    fn from_guest(to: SocketAddrV4, from_port: u16, data: &[u8]) -> Vec<u8> {
        let mut frame = udp_frame(to, 0, data).unwrap();
        frame[26..30].copy_from_slice(&GUEST.octets());
        frame[30..34].copy_from_slice(&to.ip().octets());
        frame[34..36].copy_from_slice(&from_port.to_be_bytes());
        frame[36..38].copy_from_slice(&to.port().to_be_bytes());
        frame
    }

    fn syn(to: SocketAddrV4) -> Vec<u8> {
        let mut frame = from_guest(to, 1000, &[0; 12]);
        frame[23] = 6;
        // The ports; a sequence number; no acknowledgement; SYN; a window.
        frame[38..54].copy_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 2, 1, 0, 0, 0, 0, 0]);
        frame
    }

    fn arp(target: Ipv4Addr) -> Vec<u8> {
        let mut frame = ethernet(0x0806, 28);
        frame.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
        frame.extend_from_slice(&GUEST_MAC);
        frame.extend_from_slice(&GUEST.octets());
        frame.extend_from_slice(&[0; 6]);
        frame.extend_from_slice(&target.octets());
        frame
    }

    fn dhcp_discover() -> Vec<u8> {
        let mut message = vec![0; 236];
        message[..3].copy_from_slice(&[1, 1, 6]);
        message.extend_from_slice(&[99, 130, 83, 99, 53, 1, 1, 255]);
        from_guest(SocketAddrV4::new(Ipv4Addr::BROADCAST, DHCP_SERVER), DHCP_CLIENT, &message)
    }

    #[test]
    fn answers_to_the_guest() {
        let mut stack = stack(&Network::new().allow("192.0.2.1:1"));
        let reply = answers(&mut stack, &arp(GATEWAY));
        assert_eq!((reply.len(), &reply[0][20..22], &reply[0][22..28]), (1, &[0, 2][..], &GATEWAY_MAC[..]));
        assert!(answers(&mut stack, &arp(GUEST)).is_empty());

        let offer = answers(&mut stack, &dhcp_discover());
        assert_eq!((offer.len(), &offer[0][58..62]), (1, &GUEST.octets()[..]));

        // Refused at once: a reset that acknowledges the SYN.
        let reset = answers(&mut stack, &syn("192.0.2.1:2".parse().unwrap()));
        assert_eq!((reset.len(), &reset[0][42..46], reset[0][47]), (1, &[0, 0, 0, 2][..], 0x14));
        assert!(stack.tcp.is_empty());
    }

    /// The guest can send anything.
    #[test]
    fn survives_nonsense() {
        // Nothing listens on this port, and nothing is sent elsewhere.
        let mut stack = stack(&Network::new().allow("host.internal:1"));
        let to = SocketAddrV4::new(GATEWAY, 1);
        let query = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x04host\x08internal\0\0\x01\0\x01";
        let dns = from_guest(SocketAddrV4::new(DNS, 53), 1000, query);
        let valid = [arp(DNS), dhcp_discover(), syn(to), from_guest(to, 1000, b"x"), dns];
        // xorshift
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut random = |below: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % below as u64) as usize
        };
        for _ in 0..30_000 {
            let mut frame = valid[random(valid.len())].clone();
            for _ in 0..random(4) {
                let at = random(frame.len());
                frame[at] = random(256) as u8;
            }
            if random(4) == 0 {
                frame.truncate(random(frame.len()));
            }
            answers(&mut stack, &frame);
            assert!(stack.tcp.len() <= MAX_TCP && stack.udp.len() <= MAX_UDP);
        }
        assert_eq!(answers(&mut stack, &arp(DNS)).len(), 1);
    }
}
