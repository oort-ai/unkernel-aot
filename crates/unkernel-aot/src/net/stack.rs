//! The thread that relays between the guest's packets and the host's sockets.
//!
//! lightstack ends the guest's TCP connections, whatever their destination is, and
//! hands out its datagrams. The guest gets its SYN answered when the host has
//! connected, so that it sees the failures as well. For published ports, it is the other
//! way round, but the host's system has answered the client before we know of it. ARP and
//! DHCP are done here.

use std::collections::HashMap;
use std::io::{Error, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use lightstack::wire::IpPacket;
use lightstack::{Accept, Config, Datagram, Endpoint, Event, Reject, TcpHandle, TcpState};
use mio::net::{TcpListener, TcpStream, UdpSocket};
use mio::{Events, Interest, Poll, Token, Waker};

use super::dns::{MAX_ANSWERS, Query};
use super::incoming::{Published, reset_on_drop, seen_as};
use super::policy::{Name, Policy};
use super::{DNS, Flow, GATEWAY, GATEWAY_MAC, GUEST, GUEST_MAC, Link, MAX_QUEUED, NETMASK};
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
/// How many of these others may start. The guest needs some for itself.
const MAX_INCOMING: usize = if cfg!(test) { 4 } else { 96 };
const MAX_UDP: usize = 32;
const MAX_LOOKUPS: usize = 16;

/// UDP has no connections, so this is when one ends.
const UDP_IDLE: Duration = Duration::from_secs(60);

/// How long clients wait for a guest that has not sent anything. It would drop what it
/// gets before its network is up, and hear of them again after a second only. But it
/// does not have to say when that is.
const QUIET: Duration = Duration::from_secs(1);

/// When to accept again, if that is not possible now.
const ACCEPT_AGAIN: Duration = Duration::from_millis(200);

const WAKE: Token = Token(0);

type Resolved = (String, Vec<Ipv4Addr>);

/// Starts the network, for the machine that `shared` makes of the link. The guest may
/// believe that it has the connections `old`, and learns that it does not; if this is
/// `None`, it has not booted yet. The thread ends after the machine, and lets go of the
/// host's ports.
pub fn start(
    policy: Policy,
    published: Vec<Published>,
    old: Option<&[Flow]>,
    shared: impl FnOnce(Link) -> Arc<Shared>,
) -> std::io::Result<(Arc<Shared>, JoinHandle<()>)> {
    let mut stack = new_stack(policy, published, shared)?;
    stack.quiet = old.is_none();
    stack.frames = old.into_iter().flatten().flat_map(probes).collect();
    // The rest does not matter: these connections end when they send something.
    stack.frames.truncate(MAX_QUEUED);
    stack.flush();
    let shared = stack.shared.clone();
    let thread = std::thread::Builder::new().name("unkernel-net".into()).spawn(move || stack.run())?;
    Ok((shared, thread))
}

fn new_stack(
    policy: Policy,
    published: Vec<Published>,
    shared: impl FnOnce(Link) -> Arc<Shared>,
) -> std::io::Result<Stack> {
    let poll = Poll::new()?;
    let shared = shared(Link::new(Waker::new(poll.registry(), WAKE)?));
    let config = Config {
        addresses: vec![GATEWAY.into(), DNS.into()],
        any_ip: true,
        mtu: MTU,
        headroom: ETHERNET,
        // Nothing gets damaged on the way. The guest's driver knows that too.
        transport_checksums: false,
        delayed_ack: Duration::ZERO,
        // More than we take, for those that are about to end.
        max_connections: 2 * MAX_TCP,
        max_pending_connections: MAX_TCP,
        queue_packets: MAX_QUEUED,
        send_buffer: BUFFER,
        receive_buffer: BUFFER,
        max_receive_buffer: BUFFER,
        memory_limit: 64 << 20,
        forward_udp: true,
        // We do not send pings, so an answer in the name of others would be a lie.
        forward_ping: true,
        ..Config::default()
    };
    let mut ip = lightstack::Stack::new(config, Instant::now()).map_err(Error::other)?;
    ip.listen(Endpoint::Any, Accept::Deferred).map_err(Error::other)?;
    let (lookup_done, lookups_done) = mpsc::channel();
    let mut listeners = Vec::new();
    for (i, Published { mut socket, guest_port, .. }) in published.into_iter().enumerate() {
        let token = Token(1 + i);
        poll.registry().register(&mut socket, token, Interest::READABLE)?;
        listeners.push(Listener { token, socket, guest_port, readable: false });
    }
    Ok(Stack {
        shared,
        policy,
        poll,
        ip,
        frames: Vec::new(),
        room: MAX_QUEUED,
        next_token: 1 + listeners.len(),
        listeners,
        quiet: true,
        first_client: None,
        tcp: HashMap::new(),
        tokens: HashMap::new(),
        active: Vec::new(),
        udp: HashMap::new(),
        lookups: HashMap::new(),
        lookup_done,
        lookups_done,
    })
}

/// A port of the host that leads to the guest.
struct Listener {
    token: Token,
    socket: TcpListener,
    guest_port: u16,
    /// Whether there may be connections to accept.
    readable: bool,
}

struct Tcp {
    stream: TcpStream,
    handle: TcpHandle,
    flow: Flow,
    /// Whether it was started from outside, and not by the guest.
    incoming: bool,
    /// Whether both ends are.
    connected: bool,
    /// Whether to try, until the host's socket would block.
    readable: bool,
    writable: bool,
    /// The host's socket has no more, or the guest.
    read_all: bool,
    wrote_all: bool,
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
    ip: lightstack::Stack,
    /// Frames for the guest, and how many there may be.
    frames: Vec<Vec<u8>>,
    room: usize,
    next_token: usize,
    listeners: Vec<Listener>,
    /// Whether the guest has not sent anything yet, and since when a client waits.
    quiet: bool,
    first_client: Option<Instant>,
    tcp: HashMap<Token, Tcp>,
    tokens: HashMap<TcpHandle, Token>,
    /// The connections that something has happened to.
    active: Vec<Token>,
    udp: HashMap<Flow, Udp>,
    /// Those who wait for a name: their port and query.
    lookups: HashMap<String, Vec<(u16, Query)>>,
    lookup_done: Sender<Resolved>,
    lookups_done: Receiver<Resolved>,
}

impl Stack {
    fn run(mut self) {
        let mut events = Events::with_capacity(256);
        loop {
            let udp = (!self.udp.is_empty()).then_some(UDP_IDLE / 4);
            let waiting = self.has_room() && self.listeners.iter().any(|l| l.readable);
            let again = waiting.then_some(ACCEPT_AGAIN);
            let timeout = self.ip.poll_delay(Instant::now()).into_iter().chain(udp).chain(again).min();
            match self.poll.poll(&mut events, timeout) {
                Err(e) if e.kind() != ErrorKind::Interrupted => return,
                // The events are those of the last time.
                Err(_) => events.clear(),
                Ok(()) => {}
            }
            self.mark(&events);
            let (frames, down) = self.link().take();
            if down {
                self.listeners.clear();
            }
            let now = Instant::now();
            for frame in &frames {
                self.frame(frame, now);
            }
            while let Ok((name, addresses)) = self.lookups_done.try_recv() {
                self.finish_lookup(&name, &addresses, now);
            }
            self.relay(now);
            if down {
                // The guest's last words were among the frames.
                return self.tcp.values().for_each(Tcp::reset_if_cut_off);
            }
        }
    }

    fn link(&self) -> &Link {
        self.shared.net.as_ref().expect("the network was started with a link")
    }

    /// Notes which of the host's sockets are ready.
    fn mark(&mut self, events: &Events) {
        for event in events.iter().filter(|e| e.token() != WAKE) {
            let readable = event.is_readable() || event.is_read_closed() || event.is_error();
            let writable = event.is_writable() || event.is_write_closed() || event.is_error();
            if let Some(c) = self.tcp.get_mut(&event.token()) {
                c.readable |= readable;
                c.writable |= writable;
                self.active.push(event.token());
            } else if let Some(c) = self.udp.values_mut().find(|c| c.token == event.token()) {
                c.readable |= readable;
            } else if let Some(l) = self.listeners.iter_mut().find(|l| l.token == event.token()) {
                l.readable = true;
            }
        }
    }

    /// Does everything that can be done now.
    fn relay(&mut self, now: Instant) {
        self.ip.poll_timers(now);
        self.flush();
        // What is relayed can lead to more events, and what is sent makes room.
        loop {
            self.accept(now);
            self.handle_events(now);
            self.relay_udp(now);
            if !self.transmit(now) && self.active.is_empty() {
                break;
            }
            self.active.sort_unstable();
            self.active.dedup();
            for token in std::mem::take(&mut self.active) {
                self.relay_tcp(token, now);
            }
        }
        self.udp.retain(|_, u| now.saturating_duration_since(u.used) < UDP_IDLE);
    }

    fn handle_events(&mut self, now: Instant) {
        while let Some(event) = self.ip.poll_event() {
            match event {
                Event::Incoming(handle) => self.connect(handle, now),
                Event::Connected(handle)
                | Event::Readable(handle)
                | Event::Writable(handle)
                | Event::Closed(handle) => self.active.extend(self.tokens.get(&handle)),
                _ => {}
            }
        }
        while let Some(datagram) = self.ip.poll_datagram() {
            self.datagram(&datagram, now);
        }
        while self.ip.poll_ping().is_some() {}
    }

    /// Takes packets for the guest from the stack, as long as there is room for them.
    /// Returns whether there were any.
    fn transmit(&mut self, now: Instant) -> bool {
        while self.frames.len() < self.room {
            let Some(mut packet) = self.ip.poll_transmit(now) else { break };
            packet.with_headroom()[..ETHERNET].copy_from_slice(&ethernet(0x0800));
            self.frames.push(packet.into_vec());
        }
        let any = !self.frames.is_empty();
        self.flush();
        any
    }

    /// Hands frames over to the guest, and finds out how many more it can have.
    fn flush(&mut self) {
        let sent = !self.frames.is_empty();
        let queued = {
            let mut queues = self.shared.net.as_ref().expect("see `link`").lock();
            queues.to_guest.extend(self.frames.drain(..));
            queues.full = queues.to_guest.len() >= MAX_QUEUED;
            queues.to_guest.len()
        };
        self.room = MAX_QUEUED.saturating_sub(queued);
        if sent {
            self.shared.raise(IRQ_NET);
        }
    }

    fn token(&mut self) -> Token {
        self.next_token += 1;
        Token(self.next_token)
    }

    /// A frame from the guest. What is not understood is dropped.
    fn frame(&mut self, frame: &[u8], now: Instant) {
        self.quiet = false;
        let Some((header, packet)) = frame.split_at_checked(ETHERNET) else { return };
        match header[12..] {
            [8, 6] => self.frames.extend(arp_reply(packet)),
            [8, 0] => {
                let Ok(ip) = IpPacket::parse(packet) else { return };
                if let Some(request) = dhcp_request(&ip) {
                    if let Some(reply) = dhcp_reply(request) {
                        self.send_udp(SocketAddrV4::new(GATEWAY, DHCP_SERVER), DHCP_CLIENT, &reply, now);
                    }
                } else if ip.src == GUEST {
                    let _ = self.ip.receive(now, packet);
                }
            }
            _ => {}
        }
    }

    /// Like any datagram, it may get lost.
    fn send_udp(&mut self, from: SocketAddrV4, port: u16, data: &[u8], now: Instant) {
        let _ = self.ip.send_udp(now, from.into(), SocketAddrV4::new(GUEST, port).into(), data);
    }

    /// Starts a connection, if it is allowed. The guest waits.
    fn connect(&mut self, handle: TcpHandle, now: Instant) {
        let token = self.token();
        let Ok(tcp) = self.ip.tcp(now, handle) else { return };
        let (from, Some(to)) = (tcp.remote_addr(), v4(tcp.local_addr())) else { return };
        let allowed = if self.tcp.len() < MAX_TCP { self.policy.destination(to) } else { None };
        let stream = allowed.ok_or(ErrorKind::PermissionDenied.into()).and_then(|to| {
            let mut stream = TcpStream::connect(SocketAddr::V4(to))?;
            let interest = Interest::READABLE | Interest::WRITABLE;
            self.poll.registry().register(&mut stream, token, interest)?;
            Ok(stream)
        });
        match stream {
            Ok(stream) => {
                self.tokens.insert(handle, token);
                self.link().lock().connections.insert((from.port(), to));
                self.tcp.insert(token, Tcp::new(stream, handle, (from.port(), to), false));
            }
            Err(e) => drop(tcp.reject(refusal(&e))),
        }
    }

    fn has_room(&self) -> bool {
        self.tcp.len() < MAX_TCP && self.tcp.values().filter(|c| c.incoming).count() < MAX_INCOMING
    }

    /// Takes connections to published ports. Those beyond the limits wait in the host's
    /// system, which has a limit as well.
    fn accept(&mut self, now: Instant) {
        if self.quiet && self.listeners.iter().any(|l| l.readable) {
            let since = *self.first_client.get_or_insert(now);
            if now.saturating_duration_since(since) < QUIET {
                return;
            }
        }
        for i in 0..self.listeners.len() {
            while self.listeners[i].readable && self.has_room() {
                let Listener { socket, guest_port, readable, .. } = &mut self.listeners[i];
                match socket.accept() {
                    Ok((stream, client)) => {
                        let port = *guest_port;
                        self.connect_to_guest(stream, client, port, now);
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => *readable = false,
                    // The client has gone away.
                    Err(e)
                        if matches!(
                            e.kind(),
                            ErrorKind::Interrupted
                                | ErrorKind::ConnectionAborted
                                | ErrorKind::ConnectionReset
                        ) => {}
                    // Such as too many files. `run` tries again later.
                    Err(_) => break,
                }
            }
        }
    }

    /// The client is connected already, and hears of a failure by a reset.
    fn connect_to_guest(&mut self, mut stream: TcpStream, client: SocketAddr, port: u16, now: Instant) {
        let token = self.token();
        let interest = Interest::READABLE | Interest::WRITABLE;
        let registered = self.poll.registry().register(&mut stream, token, interest);
        let _ = stream.set_nodelay(true);
        let (from, to) = (seen_as(client), SocketAddr::V4(SocketAddrV4::new(GUEST, port)));
        let any_port = SocketAddrV4::new(*from.ip(), 0);
        // The same client can have come by two ports of the host.
        let handle = (self.ip.connect(now, Some(from.into()), to))
            .or_else(|_| self.ip.connect(now, Some(any_port.into()), to));
        let Ok(handle) = handle else { return reset_on_drop(&stream) };
        let Ok(tcp) = self.ip.tcp(now, handle) else { unreachable!("it was just made") };
        let (Ok(()), Some(from)) = (registered, v4(tcp.local_addr())) else {
            tcp.abort();
            return reset_on_drop(&stream);
        };
        self.tokens.insert(handle, token);
        self.link().lock().connections.insert((port, from));
        self.tcp.insert(token, Tcp::new(stream, handle, (port, from), true));
    }

    /// Moves what can be moved, and ends the connection if it is over.
    fn relay_tcp(&mut self, token: Token, now: Instant) {
        let Some(c) = self.tcp.get_mut(&token) else { return };
        let Ok(tcp) = self.ip.tcp(now, c.handle) else { unreachable!("we did not end it") };
        let result = c.relay(tcp);
        if matches!(result, Ok(true)) {
            return;
        }
        let mut c = self.tcp.remove(&token).expect("it was just there");
        self.tokens.remove(&c.handle);
        self.link().lock().connections.remove(&c.flow);
        let _ = self.poll.registry().deregister(&mut c.stream);
        let Ok(tcp) = self.ip.tcp(now, c.handle) else { unreachable!("we did not end it") };
        match result {
            Ok(_) => tcp.close(),
            Err(e) if tcp.state() == TcpState::Pending => drop(tcp.reject(refusal(&e))),
            Err(_) => {
                tcp.abort();
                c.reset_if_cut_off();
            }
        }
    }

    fn datagram(&mut self, datagram: &Datagram, now: Instant) {
        let Some(to) = v4(datagram.dst) else { return };
        let flow = (datagram.src.port(), to);
        if to == SocketAddrV4::new(DNS, 53) {
            if let Some(query) = Query::parse(&datagram.payload) {
                self.query(flow.0, query, now);
            }
            return;
        }
        if !self.udp.contains_key(&flow) {
            let Some(destination) = self.policy.destination(to) else {
                return self.ip.reject_datagram(now, datagram);
            };
            if self.udp.len() >= MAX_UDP {
                let oldest = self.udp.iter().min_by_key(|(_, u)| u.used).map(|(flow, _)| *flow);
                self.udp.remove(&oldest.expect("there are some"));
            }
            let token = self.token();
            let Ok(socket) = self.open_udp(destination, token) else { return };
            self.udp.insert(flow, Udp { token, socket, readable: false, used: now });
        }
        let udp = self.udp.get_mut(&flow).expect("it was just added");
        udp.used = now;
        // Like any datagram, it may get lost.
        let _ = udp.socket.send(&datagram.payload);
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

    fn relay_udp(&mut self, now: Instant) {
        if self.udp.values().all(|u| !u.readable) {
            return;
        }
        let mut buf = [0; 1 << 16];
        let mut udp = std::mem::take(&mut self.udp);
        for ((port, from), udp) in &mut udp {
            // Datagrams can come faster than the guest takes them. The host's
            // socket then drops them.
            while udp.readable && self.room > 0 {
                match udp.socket.recv(&mut buf) {
                    Ok(n) => {
                        udp.used = now;
                        self.send_udp(*from, *port, &buf[..n], now);
                        self.transmit(now);
                    }
                    // Nobody was there, for a datagram before.
                    Err(e)
                        if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset) => {}
                    Err(_) => udp.readable = false,
                }
            }
        }
        self.udp = udp;
    }

    fn query(&mut self, port: u16, query: Query, now: Instant) {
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
        self.send_udp(SocketAddrV4::new(DNS, 53), port, &answer, now);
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

    fn finish_lookup(&mut self, name: &str, addresses: &[Ipv4Addr], now: Instant) {
        self.policy.resolved(name, addresses);
        let answer = (!addresses.is_empty()).then_some(addresses);
        for (port, query) in self.lookups.remove(name).into_iter().flatten() {
            self.send_udp(SocketAddrV4::new(DNS, 53), port, &query.answer(answer), now);
        }
    }
}

impl Link {
    /// The frames from the guest, and whether the machine has ended.
    fn take(&self) -> (Vec<Vec<u8>>, bool) {
        let mut queues = self.lock();
        (std::mem::take(&mut queues.to_host), queues.down)
    }
}

impl Tcp {
    fn new(stream: TcpStream, handle: TcpHandle, flow: Flow, incoming: bool) -> Self {
        Self {
            stream,
            handle,
            flow,
            incoming,
            connected: false,
            readable: false,
            writable: false,
            read_all: false,
            wrote_all: false,
        }
    }

    /// Unless the guest has sent all it wanted to, the host's side must not take what it
    /// got for everything.
    fn reset_if_cut_off(&self) {
        // On macOS, a reset can get lost if the other side was slow to read, probably
        // because its number is outside of the window. That side would wait forever, so
        // the connection just ends there.
        let may_get_lost = cfg!(target_vendor = "apple") && self.connected;
        if !self.wrote_all && !may_get_lost {
            reset_on_drop(&self.stream);
        }
    }

    /// Moves what can be moved. Returns whether the connection goes on, or why it
    /// broke.
    fn relay(&mut self, mut tcp: lightstack::Tcp) -> std::io::Result<bool> {
        if !self.connected {
            // The guest may have given up.
            if let Some(e) = tcp.error() {
                return Err(e.into());
            }
            if self.incoming {
                if matches!(tcp.state(), TcpState::SynSent | TcpState::SynReceived) {
                    return Ok(true);
                }
            } else {
                if !self.is_connected()? {
                    return Ok(true);
                }
                let _ = self.stream.set_nodelay(true);
                tcp.confirm()?;
            }
            (self.connected, self.readable, self.writable) = (true, true, true);
        }
        while self.writable && !self.wrote_all {
            let written = tcp.recv_with(|data| match data {
                [] => (0, Ok(0)),
                _ => count(self.stream.write(data)),
            });
            match written {
                Ok(Ok(0)) => {
                    self.wrote_all = true;
                    let _ = self.stream.shutdown(std::net::Shutdown::Write);
                }
                Ok(Ok(_)) => {}
                Ok(Err(e)) if e.kind() == ErrorKind::Interrupted => {}
                Ok(Err(e)) if e.kind() == ErrorKind::WouldBlock => self.writable = false,
                Ok(Err(e)) => return Err(e),
                Err(lightstack::Error::WouldBlock) => break,
                Err(e) => return Err(e.into()),
            }
        }
        while self.readable && !self.read_all {
            match tcp.send_with(BUFFER, |room| count(self.stream.read(room))) {
                Ok(Ok(0)) => {
                    self.read_all = true;
                    tcp.shutdown_write();
                }
                Ok(Ok(_)) => {}
                Ok(Err(e)) if e.kind() == ErrorKind::Interrupted => {}
                Ok(Err(e)) if e.kind() == ErrorKind::WouldBlock => self.readable = false,
                Ok(Err(e)) => return Err(e),
                Err(lightstack::Error::WouldBlock) => break,
                Err(e) => return Err(e.into()),
            }
        }
        if let Some(e) = tcp.error() {
            return Err(e.into());
        }
        Ok(!(self.read_all && self.wrote_all))
    }

    fn is_connected(&mut self) -> std::io::Result<bool> {
        if !self.writable {
            return Ok(false);
        }
        if let Some(e) = self.stream.take_error()? {
            return Err(e);
        }
        match self.stream.peer_addr() {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == ErrorKind::NotConnected => {
                self.writable = false;
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }
}

/// How much was read or written, for the stack, and the result.
fn count(result: std::io::Result<usize>) -> (usize, std::io::Result<usize>) {
    (*result.as_ref().unwrap_or(&0), result)
}

/// Tells the guest why there is no connection, as well as TCP can.
fn refusal(e: &Error) -> Reject {
    match e.kind() {
        ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable | ErrorKind::TimedOut => {
            Reject::Unreachable
        }
        _ => Reject::Reset,
    }
}

fn v4(address: SocketAddr) -> Option<SocketAddrV4> {
    match address {
        SocketAddr::V4(address) => Some(address),
        SocketAddr::V6(_) => None,
    }
}

/// The header of a frame for the guest.
fn ethernet(kind: u16) -> [u8; ETHERNET] {
    let mut header = [0; ETHERNET];
    header[..6].copy_from_slice(&GUEST_MAC);
    header[6..12].copy_from_slice(&GATEWAY_MAC);
    header[12..].copy_from_slice(&kind.to_be_bytes());
    header
}

/// Two TCP segments that do not fit into the guest's connection, if it has one: their
/// sequence numbers are too far apart for both to be what it expects. It answers with
/// the numbers that it does expect. lightstack does not know the connection, and
/// resets it with these.
fn probes((port, remote): &Flow) -> [Vec<u8>; 2] {
    const ACK: u8 = 0x10;
    const TCP: u8 = 6;
    [0, 1u32 << 31].map(|sequence| {
        // Version, no options; not to be fragmented; a TTL of 64.
        let mut ip = [0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, TCP, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        ip[12..16].copy_from_slice(&remote.ip().octets());
        ip[16..].copy_from_slice(&GUEST.octets());
        let sum = lightstack::wire::checksum(&ip);
        ip[10..12].copy_from_slice(&sum.to_be_bytes());
        let mut tcp = [0; 20];
        tcp[..2].copy_from_slice(&remote.port().to_be_bytes());
        tcp[2..4].copy_from_slice(&port.to_be_bytes());
        tcp[4..8].copy_from_slice(&sequence.to_be_bytes());
        (tcp[12], tcp[13]) = (5 << 4, ACK);
        [&ethernet(0x0800)[..], &ip, &tcp].concat()
    })
}

fn arp_reply(request: &[u8]) -> Option<Vec<u8>> {
    // Ethernet and IPv4, a request, for one of our addresses.
    let target: [u8; 4] = request.get(24..28)?.try_into().unwrap();
    if request[..8] != [0, 1, 8, 0, 6, 4, 0, 1] || ![GATEWAY, DNS].contains(&target.into()) {
        return None;
    }
    let mut reply = ethernet(0x0806).to_vec();
    reply.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
    reply.extend_from_slice(&GATEWAY_MAC);
    reply.extend_from_slice(&target);
    reply.extend_from_slice(&request[8..18]);
    Some(reply)
}

const DHCP_SERVER: u16 = 67;
const DHCP_CLIENT: u16 = 68;

/// The message for a DHCP server, if it is one. The guest has no address yet, and
/// sends it to everybody, so the stack would not take it.
fn dhcp_request<'a>(ip: &IpPacket<'a>) -> Option<&'a [u8]> {
    const UDP: u8 = 17;
    let is_dhcp = ip.protocol == UDP
        && ip.fragment.is_none()
        && ip.payload.get(2..4).is_some_and(|port| *port == DHCP_SERVER.to_be_bytes());
    if is_dhcp { ip.payload.get(8..) } else { None }
}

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
    Some(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Network;

    fn stack(network: &Network) -> Stack {
        let policy = Policy::new(network).unwrap().unwrap();
        new_stack(policy, Published::listen(network).unwrap(), |link| {
            Arc::new(Shared::new(None, Arc::default(), Some(link)))
        })
        .unwrap()
    }

    /// What the guest gets for a frame.
    fn answers(stack: &mut Stack, frame: &[u8]) -> Vec<Vec<u8>> {
        let now = Instant::now();
        stack.frame(frame, now);
        stack.relay(now);
        std::iter::from_fn(|| stack.link().receive()).collect()
    }

    fn from_guest(to: SocketAddrV4, from_port: u16, data: &[u8]) -> Vec<u8> {
        let be = |n: usize| (n as u16).to_be_bytes();
        // Version, no options; not to be fragmented; a TTL of 64; UDP.
        let [l0, l1] = be(28 + data.len());
        let mut ip = [0x45, 0, l0, l1, 0, 0, 0x40, 0, 64, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        ip[12..16].copy_from_slice(&GUEST.octets());
        ip[16..].copy_from_slice(&to.ip().octets());
        let mut frame = ethernet(0x0800).to_vec();
        frame.extend_from_slice(&ip);
        for field in [be(from_port.into()), be(to.port().into()), be(8 + data.len()), [0, 0]] {
            frame.extend_from_slice(&field);
        }
        frame.extend_from_slice(data);
        fill_checksum(&mut frame);
        frame
    }

    /// The one of the IP header, if there is one.
    fn fill_checksum(frame: &mut [u8]) {
        if let Some(ip) = frame.get_mut(ETHERNET..ETHERNET + 20) {
            ip[10..12].fill(0);
            let sum = lightstack::wire::checksum(ip);
            ip[10..12].copy_from_slice(&sum.to_be_bytes());
        }
    }

    fn syn(to: SocketAddrV4) -> Vec<u8> {
        let mut frame = from_guest(to, 1000, &[0; 12]);
        frame[23] = 6;
        // The ports; a sequence number; no acknowledgement; SYN; a window.
        frame[38..54].copy_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 2, 1, 0, 0, 0, 0, 0]);
        fill_checksum(&mut frame);
        frame
    }

    fn arp(target: Ipv4Addr) -> Vec<u8> {
        let mut frame = ethernet(0x0806).to_vec();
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

        // A ping, to us and to somebody else.
        let ping = |to| {
            let mut frame = from_guest(SocketAddrV4::new(to, 0), 0x800, &[]);
            frame[23] = 1;
            let sum = lightstack::wire::checksum(&frame[34..]);
            frame[36..38].copy_from_slice(&sum.to_be_bytes());
            fill_checksum(&mut frame);
            frame
        };
        assert_eq!(answers(&mut stack, &ping(GATEWAY)).len(), 1);
        assert!(answers(&mut stack, &ping([192, 0, 2, 1].into())).is_empty());
    }

    #[test]
    fn large_datagrams_come_in_fragments() {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let mut stack = stack(&Network::new().allow(format!("host.internal:{port}")));
        assert!(answers(&mut stack, &from_guest(SocketAddrV4::new(GATEWAY, port), 1000, b"x")).is_empty());
        let (n, from) = server.recv_from(&mut [0; 9]).unwrap();
        // macOS sends no more than this by default.
        server.send_to(&[1; 9000], from).unwrap();
        server.send_to(&[1; 9000], from).unwrap();
        assert_eq!(n, 1);
        let mut frames = Vec::new();
        let mut events = Events::with_capacity(8);
        while frames.len() < 2 {
            stack.poll.poll(&mut events, Some(Duration::from_secs(10))).unwrap();
            assert!(!events.is_empty(), "the answer did not come");
            stack.mark(&events);
            stack.relay(Instant::now());
            frames.extend(std::iter::from_fn(|| stack.link().receive()));
        }
        assert!(frames.iter().all(|f| f.len() == ETHERNET + 28 + 9000));

        let now = Instant::now();
        stack.send_udp(SocketAddrV4::new(GATEWAY, port), 1000, &[1; 40_000], now);
        stack.relay(now);
        let sizes: Vec<_> = std::iter::from_fn(|| stack.link().receive()).map(|f| f.len()).collect();
        assert!(sizes.len() == 3 && sizes.iter().all(|n| *n <= ETHERNET + MTU), "{sizes:?}");
    }

    /// The answer that nothing listens on a port, for the frame with a SYN to it.
    fn refuse(syn: &[u8]) -> Vec<u8> {
        assert_eq!((syn[23], syn[47]), (6, 2), "a SYN");
        let field = |at: usize| u16::from_be_bytes([syn[at], syn[at + 1]]);
        let client = Ipv4Addr::from_bits(u32::from_be_bytes(syn[26..30].try_into().unwrap()));
        let next = u32::from_be_bytes(syn[38..42].try_into().unwrap()).wrapping_add(1);
        let mut frame = from_guest(SocketAddrV4::new(client, field(34)), field(36), &[0; 12]);
        frame[23] = 6;
        frame[38..42].fill(0);
        frame[42..46].copy_from_slice(&next.to_be_bytes());
        // RST and ACK.
        frame[46..54].copy_from_slice(&[0x50, 0x14, 0, 0, 0, 0, 0, 0]);
        fill_checksum(&mut frame);
        frame
    }

    /// Clients beyond the limit wait until there is room.
    #[test]
    fn clients_take_turns() {
        let mut stack = stack(&Network::new().publish(0, 80));
        let address = stack.listeners[0].socket.local_addr().unwrap();
        let mut clients: Vec<_> =
            (0..MAX_INCOMING + 2).map(|_| std::net::TcpStream::connect(address).unwrap()).collect();
        let mut events = Events::with_capacity(8);
        let mut wait_for = |stack: &mut Stack, count| {
            let mut syns = Vec::new();
            while syns.len() < count {
                stack.poll.poll(&mut events, Some(Duration::from_secs(10))).unwrap();
                assert!(!events.is_empty(), "there were only {} connections", syns.len());
                stack.mark(&events);
                stack.relay(Instant::now());
                syns.extend(std::iter::from_fn(|| stack.link().receive()));
            }
            assert_eq!((syns.len(), stack.tcp.len()), (count, count));
            syns
        };
        // The guest is up.
        assert!(answers(&mut stack, &arp(GUEST)).is_empty());
        let first = wait_for(&mut stack, MAX_INCOMING);
        // As each of them is refused, the next one comes.
        let next =
            [answers(&mut stack, &refuse(&first[0])), answers(&mut stack, &refuse(&first[1]))].concat();
        assert_eq!((next.len(), stack.tcp.len()), (2, MAX_INCOMING));
        for syn in first[2..].iter().chain(&next) {
            assert!(answers(&mut stack, &refuse(syn)).is_empty());
        }
        assert!(stack.tcp.is_empty() && stack.link().connections().is_empty());
        for client in &mut clients {
            assert_eq!(client.read(&mut [0]).unwrap_err().kind(), ErrorKind::ConnectionReset);
        }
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
            // Most would not get far otherwise.
            if frame.get(12) == Some(&8) && frame.get(13) == Some(&0) && random(4) > 0 {
                fill_checksum(&mut frame);
            }
            answers(&mut stack, &frame);
            assert!(stack.tcp.len() <= MAX_TCP && stack.udp.len() <= MAX_UDP);
        }
        assert_eq!(answers(&mut stack, &arp(DNS)).len(), 1);
    }
}
