//! The thread that relays between the guest's packets and the host's sockets.
//!
//! lightstack ends the guest's TCP connections, whatever their destination is, and
//! hands out its datagrams. The guest gets its SYN answered when the host has
//! connected, so that it sees the failures as well. For published ports, it is the other
//! way round, but the host's system has answered the client before we know of it. ARP and
//! DHCP are done here.

use std::collections::HashMap;
use std::io::{Error, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, ToSocketAddrs};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use lightstack::wire::IpPacket;
use lightstack::{Accept, Config, Datagram, Endpoint, Event, Ping, PingReply, Reject, TcpHandle, TcpState};
use mio::net::{TcpListener, TcpStream, UdpSocket};
use mio::{Events, Interest, Poll, Token, Waker};

use super::dns::{MAX_ANSWERS, Query};
use super::incoming::{Published, reset_on_drop, seen_as};
use super::ping::{Answer, ping};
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
const MAX_PINGS: usize = 16;
/// Of published UDP ports. They share a socket.
const MAX_CLIENTS: usize = if cfg!(test) { 4 } else { 256 };

/// UDP has no connections, so this is when one ends.
const UDP_IDLE: Duration = Duration::from_secs(60);

/// How long clients wait for a guest that has not sent anything. It would drop what it
/// gets before its network is up, and hear of them again after a second only. But it
/// does not have to say when that is.
const QUIET: Duration = Duration::from_secs(1);

/// When to accept again, if that is not possible now.
const ACCEPT_AGAIN: Duration = Duration::from_millis(200);

const WAKE: Token = Token(0);

type Resolved = (String, Vec<IpAddr>);

/// Starts the network, for the machine that `shared` makes of the link. The guest may
/// believe that it has the connections `old`, and learns that it does not; if this is
/// `None`, it has not booted yet. The thread ends after the machine, and lets go of the
/// host's ports.
pub fn start(
    policy: Policy,
    published: Vec<Published>,
    published_udp: Vec<Published<UdpSocket>>,
    old: Option<&[Flow]>,
    shared: impl FnOnce(Link) -> Arc<Shared>,
) -> std::io::Result<(Arc<Shared>, JoinHandle<()>)> {
    let mut stack = new_stack(policy, published, published_udp, shared)?;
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
    published_udp: Vec<Published<UdpSocket>>,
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
        // An answer in the name of others would be a lie.
        forward_ping: true,
        ..Config::default()
    };
    let mut ip = lightstack::Stack::new(config, Instant::now()).map_err(Error::other)?;
    ip.listen(Endpoint::Any, Accept::Deferred).map_err(Error::other)?;
    let (lookup_done, lookups_done) = mpsc::channel();
    let (ping_done, pings_done) = mpsc::channel();
    let mut listeners = Vec::new();
    for (i, Published { mut socket, guest_port, .. }) in published.into_iter().enumerate() {
        let token = Token(1 + i);
        poll.registry().register(&mut socket, token, Interest::READABLE)?;
        listeners.push(Listener { token, socket, guest_port, readable: false });
    }
    let mut udp_listeners = Vec::new();
    for (i, Published { mut socket, guest_port, .. }) in published_udp.into_iter().enumerate() {
        let token = Token(1 + listeners.len() + i);
        poll.registry().register(&mut socket, token, Interest::READABLE)?;
        udp_listeners.push(Listener { token, socket, guest_port, readable: false });
    }
    Ok(Stack {
        shared,
        policy,
        poll,
        ip,
        frames: Vec::new(),
        room: MAX_QUEUED,
        next_token: 1 + listeners.len() + udp_listeners.len(),
        listeners,
        udp_listeners,
        quiet: true,
        first_client: None,
        tcp: HashMap::new(),
        tokens: HashMap::new(),
        active: Vec::new(),
        udp: HashMap::new(),
        clients: HashMap::new(),
        lookups: HashMap::new(),
        lookup_done,
        lookups_done,
        pings: 0,
        ping_done,
        pings_done,
    })
}

/// A port of the host that leads to the guest.
struct Listener<S = TcpListener> {
    token: Token,
    socket: S,
    guest_port: u16,
    /// Whether there may be connections to accept, or datagrams.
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

/// Who has sent something to a published UDP port.
struct Client {
    /// Which of the `udp_listeners`.
    listener: usize,
    address: SocketAddr,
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
    udp_listeners: Vec<Listener<UdpSocket>>,
    /// Whether the guest has not sent anything yet, and since when a client waits.
    quiet: bool,
    first_client: Option<Instant>,
    tcp: HashMap<Token, Tcp>,
    tokens: HashMap<TcpHandle, Token>,
    /// The connections that something has happened to.
    active: Vec<Token>,
    udp: HashMap<Flow, Udp>,
    /// By the guest's port, and whom the guest sees.
    clients: HashMap<Flow, Client>,
    /// Those who wait for a name: their port and query.
    lookups: HashMap<String, Vec<(u16, Query)>>,
    lookup_done: Sender<Resolved>,
    lookups_done: Receiver<Resolved>,
    /// How many wait for an answer.
    pings: usize,
    ping_done: Sender<(Ping, Answer)>,
    pings_done: Receiver<(Ping, Answer)>,
}

impl Stack {
    fn run(mut self) {
        let mut events = Events::with_capacity(256);
        loop {
            let udp = (!self.udp.is_empty() || !self.clients.is_empty()).then_some(UDP_IDLE / 4);
            let waiting = self.has_room() && self.listeners.iter().any(|l| l.readable)
                || self.quiet && self.udp_listeners.iter().any(|l| l.readable);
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
                // These are still needed for answers.
                self.udp_listeners.iter_mut().for_each(|l| l.readable = false);
            }
            let now = Instant::now();
            for frame in &frames {
                self.frame(frame, now);
            }
            while let Ok((name, addresses)) = self.lookups_done.try_recv() {
                self.finish_lookup(&name, &addresses, now);
            }
            while let Ok((ping, answer)) = self.pings_done.try_recv() {
                self.finish_ping(&ping, answer, now);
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
            } else if let Some(l) = self.udp_listeners.iter_mut().find(|l| l.token == event.token()) {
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
            self.take_datagrams(now);
            if !self.transmit(now) && self.active.is_empty() {
                break;
            }
            self.active.sort_unstable();
            self.active.dedup();
            for token in std::mem::take(&mut self.active) {
                self.relay_tcp(token, now);
            }
        }
        let is_used = |used| now.saturating_duration_since(used) < UDP_IDLE;
        self.udp.retain(|_, u| is_used(u.used));
        self.clients.retain(|_, c| is_used(c.used));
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
        while let Some(ping) = self.ip.poll_ping() {
            self.ping(ping, now);
        }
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
            let mut stream = TcpStream::connect(to)?;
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

    /// Whether a client, which there is, has to wait for the guest.
    fn must_wait(&mut self, now: Instant) -> bool {
        self.quiet && now.saturating_duration_since(*self.first_client.get_or_insert(now)) < QUIET
    }

    /// Takes connections to published ports. Those beyond the limits wait in the host's
    /// system, which has a limit as well.
    fn accept(&mut self, now: Instant) {
        if self.listeners.iter().all(|l| !l.readable) || self.must_wait(now) {
            return;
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
        if let Some(client) = self.clients.get_mut(&flow) {
            client.used = now;
            let socket = &self.udp_listeners[client.listener].socket;
            let _ = socket.send_to(&datagram.payload, client.address);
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

    fn open_udp(&self, to: SocketAddr, token: Token) -> std::io::Result<UdpSocket> {
        let from: IpAddr = match to {
            // For the loopback interface, so that nobody else can reach it.
            SocketAddr::V4(to) if to.ip().is_loopback() => Ipv4Addr::LOCALHOST.into(),
            SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
            SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
        };
        let mut socket = UdpSocket::bind(SocketAddr::new(from, 0))?;
        // It then receives only from there.
        socket.connect(to)?;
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

    /// Takes datagrams to published ports. Those that there is no room for wait in the
    /// host's sockets, which then drop them.
    fn take_datagrams(&mut self, now: Instant) {
        if self.udp_listeners.iter().all(|l| !l.readable) || self.must_wait(now) {
            return;
        }
        let mut buf = [0; 1 << 16];
        for i in 0..self.udp_listeners.len() {
            while self.udp_listeners[i].readable && self.room > 0 {
                let Listener { socket, guest_port, readable, .. } = &mut self.udp_listeners[i];
                match socket.recv_from(&mut buf) {
                    Ok((n, client)) => {
                        let port = *guest_port;
                        if let Some(from) = self.client(i, client, now) {
                            self.send_udp(from, port, &buf[..n], now);
                            self.transmit(now);
                        }
                    }
                    // A client that we answered is gone. Windows says so.
                    Err(e)
                        if matches!(
                            e.kind(),
                            ErrorKind::Interrupted
                                | ErrorKind::ConnectionRefused
                                | ErrorKind::ConnectionReset
                        ) => {}
                    Err(_) => *readable = false,
                }
            }
        }
    }

    /// Whom the guest sees for a client of a published UDP port: always the same, until
    /// that has been idle for long.
    fn client(&mut self, listener: usize, address: SocketAddr, now: Instant) -> Option<SocketAddrV4> {
        let known = self.clients.iter_mut().find(|(_, c)| c.listener == listener && c.address == address);
        if let Some((flow, client)) = known {
            client.used = now;
            return Some(flow.1);
        }
        if self.clients.len() >= MAX_CLIENTS {
            let oldest = self.clients.iter().min_by_key(|(_, c)| c.used).map(|(flow, _)| *flow);
            self.clients.remove(&oldest.expect("there are some"));
        }
        let port = self.udp_listeners[listener].guest_port;
        let ip = *seen_as(address).ip();
        // Its own port, if nobody else has that.
        let flow =
            (0..=u16::MAX).map(|i| (port, SocketAddrV4::new(ip, address.port().wrapping_add(i)))).find(
                |flow| flow.1.port() != 0 && !self.clients.contains_key(flow) && !self.udp.contains_key(flow),
            )?;
        self.clients.insert(flow, Client { listener, address, used: now });
        Some(flow.1)
    }

    /// The host sends one for the guest, if it may. That blocks, so it gets a thread.
    fn ping(&mut self, request: Ping, now: Instant) {
        let IpAddr::V4(to) = request.dst() else { return };
        let Some(to) = self.policy.ping(to) else {
            let _ = self.ip.reply_ping(now, &request, PingReply::Unreachable);
            return;
        };
        if self.pings >= MAX_PINGS {
            return;
        }
        let (done, shared) = (self.ping_done.clone(), self.shared.clone());
        let thread = std::thread::Builder::new().name("unkernel-ping".into()).spawn(move || {
            let answer = ping(to, request.sequence(), request.payload());
            let _ = done.send((request, answer));
            shared.net.as_ref().expect("see `link`").wake();
        });
        self.pings += usize::from(thread.is_ok());
    }

    fn finish_ping(&mut self, request: &Ping, answer: Answer, now: Instant) {
        self.pings -= 1;
        let reply = match answer {
            Answer::Echo => PingReply::Echo,
            Answer::Unreachable => PingReply::Unreachable,
            Answer::Nothing => return,
        };
        let _ = self.ip.reply_ping(now, request, reply);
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
            let mut addresses: Vec<IpAddr> = Vec::new();
            for address in (&*name, 0).to_socket_addrs().into_iter().flatten().map(|a| a.ip()) {
                let of_its_kind = addresses.iter().filter(|a| a.is_ipv4() == address.is_ipv4()).count();
                if of_its_kind < MAX_ANSWERS && !addresses.contains(&address) {
                    addresses.push(address);
                }
            }
            let _ = done.send((name, addresses));
            shared.net.as_ref().expect("see `link`").wake();
        });
        thread.is_ok()
    }

    fn finish_lookup(&mut self, name: &str, addresses: &[IpAddr], now: Instant) {
        let addresses = self.policy.resolved(name, addresses);
        let answer = (!addresses.is_empty()).then_some(&*addresses);
        for (port, query) in self.lookups.remove(name).into_iter().flatten() {
            self.send_udp(SocketAddrV4::new(DNS, 53), port, &query.answer(answer), now);
        }
    }
}

impl Link {
    /// The frames from the guest, and whether the machine has ended.
    pub(super) fn take(&self) -> (Vec<Vec<u8>>, bool) {
        let mut queues = self.lock();
        queues.bytes_to_host = 0;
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
        let (tcp, udp) = (Published::listen(network).unwrap(), Published::listen_udp(network).unwrap());
        new_stack(policy, tcp, udp, |link| Arc::new(Shared::new(None, Arc::default(), Some(link)))).unwrap()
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

        // A ping, to us and to somebody else, for whom only a port is allowed.
        let echo = answers(&mut stack, &ping_to(GATEWAY));
        assert_eq!((echo.len(), echo[0][34]), (1, 0));
        let unreachable = answers(&mut stack, &ping_to([192, 0, 2, 1].into()));
        assert_eq!((unreachable.len(), unreachable[0][34]), (1, 3));
        assert_eq!(stack.pings, 0);
    }

    fn ping_to(to: Ipv4Addr) -> Vec<u8> {
        let mut frame = from_guest(SocketAddrV4::new(to, 0), 0x800, &[]);
        frame[23] = 1;
        let sum = lightstack::wire::checksum(&frame[34..]);
        frame[36..38].copy_from_slice(&sum.to_be_bytes());
        fill_checksum(&mut frame);
        frame
    }

    /// The host's system decides on the answers, but there are not too many threads.
    #[test]
    fn pings_are_limited() {
        let mut stack = stack(&Network::new().allow("192.0.2.1"));
        for _ in 0..2 * MAX_PINGS {
            stack.frame(&ping_to([192, 0, 2, 1].into()), Instant::now());
            stack.handle_events(Instant::now());
        }
        assert_eq!(stack.pings, MAX_PINGS);
        for _ in 0..MAX_PINGS {
            let (ping, answer) = stack.pings_done.recv_timeout(Duration::from_secs(20)).unwrap();
            stack.finish_ping(&ping, answer, Instant::now());
        }
        assert_eq!(stack.pings, 0);
    }

    /// The guest gets to IPv6 by addresses that we make up.
    #[test]
    fn hosts_with_ipv6() {
        // Not all machines have it.
        let Ok(server) = std::net::TcpListener::bind("[::1]:0") else { return };
        let datagrams = std::net::UdpSocket::bind("[::1]:0").unwrap();
        let mut stack = stack(&Network::all());
        // No name leads to this one.
        let known = stack.policy.stand_in(Ipv6Addr::LOCALHOST).unwrap();
        let mut events = Events::with_capacity(8);
        let mut wait = |stack: &mut Stack| {
            loop {
                stack.poll.poll(&mut events, Some(Duration::from_secs(10))).unwrap();
                assert!(!events.is_empty(), "nothing came");
                stack.mark(&events);
                stack.relay(Instant::now());
                if let Some(frame) = stack.link().receive() {
                    assert_eq!(frame[26..30], known.octets());
                    return frame;
                }
            }
        };
        let to = SocketAddrV4::new(known, datagrams.local_addr().unwrap().port());
        assert!(answers(&mut stack, &from_guest(to, 1000, b"x")).is_empty());
        let (_, from) = datagrams.recv_from(&mut [0; 9]).unwrap();
        datagrams.send_to(b"yes", from).unwrap();
        assert_eq!(wait(&mut stack)[42..], *b"yes");

        let to = SocketAddrV4::new(known, server.local_addr().unwrap().port());
        let reply = answers(&mut stack, &syn(to)).pop().unwrap_or_else(|| wait(&mut stack));
        assert_eq!((reply[23], reply[47]), (6, 0x12), "a SYN and an ACK");
        server.accept().unwrap();
    }

    /// Each client of a published UDP port gets its own answers.
    #[test]
    fn clients_of_udp() {
        let mut stack = stack(&Network::new().publish_udp(0, 53).publish_udp(0, 53));
        let ports: Vec<_> = stack.udp_listeners.iter().map(|l| l.socket.local_addr().unwrap()).collect();
        // The guest is up.
        assert!(answers(&mut stack, &arp(GUEST)).is_empty());
        let mut events = Events::with_capacity(8);
        let mut send = |stack: &mut Stack, client: &std::net::UdpSocket, port: usize, data: &[u8]| {
            client.send_to(data, ports[port]).unwrap();
            loop {
                stack.poll.poll(&mut events, Some(Duration::from_secs(10))).unwrap();
                assert!(!events.is_empty(), "nothing came");
                stack.mark(&events);
                stack.relay(Instant::now());
                if let Some(frame) = stack.link().receive() {
                    assert!(stack.link().receive().is_none());
                    assert_eq!((&frame[36..38], &frame[42..]), (&[0, 53][..], data));
                    let ip: [u8; 4] = frame[26..30].try_into().unwrap();
                    return SocketAddrV4::new(ip.into(), u16::from_be_bytes([frame[34], frame[35]]));
                }
            }
        };
        let client = || {
            let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            client.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            client
        };
        let received = |client: &std::net::UdpSocket| {
            let mut buf = [0; 100];
            let (n, from) = client.recv_from(&mut buf).unwrap();
            (buf[..n].to_vec(), from)
        };
        let clients = [client(), client()];
        let own_port = |i: usize| clients[i].local_addr().unwrap().port();
        let one = send(&mut stack, &clients[0], 0, b"1");
        assert_eq!(one, SocketAddrV4::new(GATEWAY, own_port(0)));
        // It is another one, by the other port of the host.
        let again = send(&mut stack, &clients[0], 1, b"2");
        assert!(again != one && *again.ip() == GATEWAY);
        let two = send(&mut stack, &clients[1], 0, b"3");
        assert_eq!(send(&mut stack, &clients[0], 0, b"4"), one);
        for (to, data) in [(two, b"to 2"), (again, b"to 1"), (one, b"to 1")] {
            assert!(answers(&mut stack, &from_guest(to, 53, data)).is_empty());
        }
        assert_eq!(received(&clients[1]), (b"to 2".to_vec(), ports[0]));
        assert_eq!(received(&clients[0]), (b"to 1".to_vec(), ports[1]));
        assert_eq!(received(&clients[0]), (b"to 1".to_vec(), ports[0]));
        // From another port, the guest cannot send there.
        let refused = answers(&mut stack, &from_guest(one, 54, b"x"));
        assert_eq!((refused.len(), refused[0][34], refused[0][35]), (1, 3, 3));

        // The oldest ones make room.
        let more: Vec<_> = (0..MAX_CLIENTS).map(|_| client()).collect();
        for client in &more {
            send(&mut stack, client, 0, b"x");
        }
        assert_eq!(stack.clients.len(), MAX_CLIENTS);
        assert_eq!(answers(&mut stack, &from_guest(two, 53, b"x")).len(), 1);
        stack.relay(Instant::now() + UDP_IDLE);
        assert!(stack.clients.is_empty());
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
