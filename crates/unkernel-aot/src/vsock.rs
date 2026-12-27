//! Streams between the host and programs in the guest, over virtio's socket
//! protocol (`AF_VSOCK`).
//!
//! The guest connects to ports of the host. Each of our ports takes as many
//! connections as it has slots, each once. The two ends of one are the machine's
//! thread, which carries packets, and a [`Stream`], for any other thread.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use crate::Error;
use crate::host::{IRQ_VSOCK, Shared};
use crate::snapshot::{Decoder, Encoder};

pub const HEADER: usize = 44;
const HOST_CID: u64 = 2;
const TYPE_STREAM: u16 = 1;

const OP_REQUEST: u16 = 1;
const OP_RESPONSE: u16 = 2;
const OP_RST: u16 = 3;
const OP_SHUTDOWN: u16 = 4;
const OP_RW: u16 = 5;
const OP_CREDIT_UPDATE: u16 = 6;
const OP_CREDIT_REQUEST: u16 = 7;

/// Flags of `OP_SHUTDOWN`: the sender will not receive, or not send, any more.
const SHUT_RECEIVE: u32 = 1;
const SHUT_SEND: u32 = 2;

/// What one stream holds in each direction. The guest is told, and waits.
pub const BUFFER: u32 = 256 << 10;

/// Packets that may wait for the guest before it has to stop sending, and before it gets no
/// more data. The guest decides how large they are, and how many it has room for: without
/// this limit, each byte for it could become a packet at once.
const MAX_QUEUED: usize = 1024;

#[derive(Default)]
pub struct Vsock {
    state: Mutex<State>,
    changed: Condvar,
}

#[derive(Clone, Default)]
pub struct State {
    /// By number and slot.
    ports: BTreeMap<(u32, u32), Port>,
    to_guest: VecDeque<Vec<u8>>,
    max_payload: u32,
    /// The guest was told to wait, and wants an interrupt when it can go on.
    throttled: bool,
    /// There may be data for which there was no room in `to_guest`.
    waiting: bool,
    /// The machine has ended.
    down: bool,
}

/// A slot of a port, and its connection. Counters are of bytes, and wrap.
#[derive(Clone, Default)]
struct Port {
    /// The guest's address, once it has connected.
    peer: Option<(u64, u32)>,
    /// The guest has sent something after that. Until then, it may have given up: a
    /// snapshot interrupts programs that are connecting, and they try again.
    confirmed: bool,
    /// What was sent until then.
    unconfirmed: Vec<u8>,
    closed: bool,
    /// The host only reads. Its side then stays open until the guest is done.
    read_only: bool,

    received: VecDeque<u8>,
    received_all: bool,
    /// Bytes that the reader has taken, now and when the guest was last told.
    taken: u32,
    announced: u32,

    to_send: VecDeque<u8>,
    sent_all: bool,
    sent: u32,
    /// The guest's buffer, and how much it has taken from it.
    peer_buffer: u32,
    peer_taken: u32,
    credit_requested: bool,
    /// The guest does not want more.
    broken: bool,
    shut: u32,
}

struct Header {
    src: (u64, u32),
    dst: (u64, u32),
    len: u32,
    kind: u16,
    op: u16,
    flags: u32,
    buffer: u32,
    taken: u32,
}

impl Header {
    fn parse(b: &[u8; HEADER]) -> Self {
        let u16 = |i: usize| u16::from_le_bytes(b[i..i + 2].try_into().unwrap());
        let u32 = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        let u64 = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        Self {
            src: (u64(0), u32(16)),
            dst: (u64(8), u32(20)),
            len: u32(24),
            kind: u16(28),
            op: u16(30),
            flags: u32(32),
            buffer: u32(36),
            taken: u32(40),
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER + self.len as usize);
        out.extend_from_slice(&self.src.0.to_le_bytes());
        out.extend_from_slice(&self.dst.0.to_le_bytes());
        out.extend_from_slice(&self.src.1.to_le_bytes());
        out.extend_from_slice(&self.dst.1.to_le_bytes());
        out.extend_from_slice(&self.len.to_le_bytes());
        out.extend_from_slice(&self.kind.to_le_bytes());
        out.extend_from_slice(&self.op.to_le_bytes());
        for v in [self.flags, self.buffer, self.taken] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
    }
}

/// The driver's side, for the machine's thread.
impl Vsock {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the machine has the device at all, which it only does if there is
    /// a port to connect to.
    pub fn start(&self, max_packet: u32) -> bool {
        let mut state = self.lock();
        state.max_payload = max_packet.saturating_sub(HEADER as u32).min(64 << 10);
        !state.ports.is_empty() && state.max_payload > 0
    }

    /// Takes a packet from the guest. `false` if it has to try again later.
    /// Sets `raise` if there is something to receive.
    pub fn send(&self, header: &[u8; HEADER], data: &[u8], raise: &mut bool) -> bool {
        let mut state = self.lock();
        if state.to_guest.len() >= MAX_QUEUED {
            state.throttled = true;
            return false;
        }
        state.handle(&Header::parse(header), data);
        *raise = !state.to_guest.is_empty();
        drop(state);
        self.changed.notify_all();
        true
    }

    /// The size of the next packet for the guest, or 0.
    pub fn next_len(&self) -> usize {
        self.lock().to_guest.front().map_or(0, Vec::len)
    }

    /// The next packet for the guest. Sets `raise` if the guest can send again, or if there
    /// are new packets.
    pub fn receive(&self, raise: &mut bool) -> Option<Vec<u8>> {
        let mut state = self.lock();
        let packet = state.to_guest.pop_front();
        if state.throttled && state.to_guest.len() < MAX_QUEUED / 2 {
            state.throttled = false;
            *raise = true;
        }
        if state.waiting && state.to_guest.len() < MAX_QUEUED / 2 {
            *raise |= state.advance_all();
            // That made room for those who write.
            self.changed.notify_all();
        }
        packet
    }

    /// What there is of connections now, for a snapshot.
    pub fn save(&self) -> State {
        self.lock().clone()
    }

    pub fn restore(&self, saved: &State) {
        *self.lock() = saved.clone();
    }

    /// Whether the guest's port is connected to one of ours.
    pub fn is_connected(&self, guest_port: u32, number: u32) -> bool {
        let state = self.lock();
        let mut slots = state.ports.range((number, 0)..=(number, u32::MAX));
        slots.any(|(_, p)| p.is_open() && p.peer.is_some_and(|(_, port)| port == guest_port))
    }

    /// The machine has ended, so nothing more will come.
    pub fn shut_down(&self) {
        self.lock().down = true;
        self.changed.notify_all();
    }
}

impl State {
    /// Sends what there was no room for. Returns whether there was any.
    fn advance_all(&mut self) -> bool {
        let Self { ports, to_guest, max_payload, waiting, .. } = self;
        let before = to_guest.len();
        *waiting = false;
        for ((number, _), port) in ports {
            *waiting |= port.advance(*number, *max_payload, to_guest);
        }
        to_guest.len() > before
    }

    /// Whether there is any port.
    pub fn is_used(&self) -> bool {
        !self.ports.is_empty()
    }

    /// Whether there is the first slot of a port, which more can be written to.
    pub fn is_writable(&self, number: u32) -> bool {
        self.ports.get(&(number, 0)).is_some_and(|p| !p.sent_all)
    }

    /// Whether there are these ports, each with so many slots, and no others but the
    /// first slot of `optional`.
    pub fn has_just(&self, ports: &[(u32, u32)], optional: u32) -> bool {
        let count = ports.iter().map(|(_, slots)| *slots as usize).sum::<usize>();
        let rest = self.ports.len() - usize::from(self.ports.contains_key(&(optional, 0)));
        rest == count && ports.iter().all(|(n, slots)| (0..*slots).all(|i| self.ports.contains_key(&(*n, i))))
    }

    pub fn encode(&self, w: &mut Encoder) {
        w.u32(self.max_payload);
        w.bool(self.throttled);
        w.u32(self.to_guest.len() as u32);
        for packet in &self.to_guest {
            w.bytes(packet);
        }
        w.u32(self.ports.len() as u32);
        for ((number, slot), port) in &self.ports {
            w.u32(*number);
            w.u32(*slot);
            port.encode(w);
        }
    }

    pub fn decode<R: io::Read>(r: &mut Decoder<R>) -> Result<Self, Error> {
        let max_payload = r.u32()?;
        let throttled = r.bool()?;
        // More than this machine would queue: a packet can lead to several.
        let to_guest = (0..r.count(1 << 16)?).map(|_| r.bytes()).collect::<Result<_, _>>()?;
        let ports = (0..r.count(1 << 16)?)
            .map(|_| Ok(((r.u32()?, r.u32()?), Port::decode(r)?)))
            .collect::<Result<_, Error>>()?;
        // It is not saved, but does no harm if it is wrong.
        Ok(Self { ports, to_guest, max_payload, throttled, waiting: true, down: false })
    }

    fn handle(&mut self, h: &Header, data: &[u8]) {
        if h.dst.0 != HOST_CID || h.len as usize != data.len() {
            return;
        }
        let Self { ports, to_guest, waiting, .. } = self;
        let slots = (h.dst.1, 0)..=(h.dst.1, u32::MAX);
        let find = |peer| ports.range(slots.clone()).find(|(_, p)| !p.closed && p.peer == peer);
        let abandoned = || ports.range(slots.clone()).find(|(_, p)| p.is_open() && !p.confirmed);
        let known =
            find(Some(h.src)).or_else(|| find(None).or_else(abandoned).filter(|_| h.op == OP_REQUEST));
        let key = known.map(|(key, _)| *key).filter(|_| h.kind == TYPE_STREAM);
        let Some(port) = key.and_then(|key| ports.get_mut(&key)) else {
            if h.op != OP_RST {
                let (src, dst) = (h.dst, h.src);
                let reset =
                    Header { src, dst, len: 0, kind: h.kind, op: OP_RST, flags: 0, buffer: 0, taken: 0 };
                to_guest.push_back(reset.encode());
            }
            return;
        };
        if h.buffer != port.peer_buffer || h.taken != port.peer_taken {
            (port.peer_buffer, port.peer_taken) = (h.buffer, h.taken);
            port.credit_requested = false;
        }
        let number = h.dst.1;
        if h.op == OP_REQUEST && port.peer != Some(h.src) || h.op == OP_RST && !port.confirmed {
            port.start_over();
        }
        port.confirmed |= !matches!(h.op, OP_REQUEST | OP_RST);
        if port.confirmed {
            port.unconfirmed = Vec::new();
        }
        match h.op {
            OP_RST if port.peer.is_none() => {}
            OP_REQUEST if port.peer.is_none() => {
                port.peer = Some(h.src);
                (port.peer_buffer, port.peer_taken) = (h.buffer, h.taken);
                port.packet(number, OP_RESPONSE, 0, &[], to_guest);
            }
            OP_RW if !port.received_all && port.received.len() + data.len() <= BUFFER as usize => {
                port.received.extend(data);
            }
            OP_SHUTDOWN => {
                port.received_all |= h.flags & SHUT_SEND != 0;
                port.broken |= h.flags & SHUT_RECEIVE != 0;
                if port.received_all && port.broken {
                    port.reset(number, to_guest);
                }
            }
            OP_RST => port.closed = true,
            OP_CREDIT_REQUEST => port.packet(number, OP_CREDIT_UPDATE, 0, &[], to_guest),
            OP_CREDIT_UPDATE => {}
            _ => port.reset(number, to_guest),
        }
        *waiting |= port.advance(number, self.max_payload, to_guest);
    }
}

impl Port {
    fn encode(&self, w: &mut Encoder) {
        let (cid, port) = self.peer.unwrap_or_default();
        w.bool(self.peer.is_some());
        w.u64(cid);
        w.u32(port);
        for flag in self.flags() {
            w.bool(flag);
        }
        for number in self.numbers() {
            w.u32(number);
        }
        for data in [&self.received, &self.to_send] {
            w.bytes(&data.iter().copied().collect::<Vec<_>>());
        }
        w.bytes(&self.unconfirmed);
    }

    fn decode<R: io::Read>(r: &mut Decoder<R>) -> Result<Self, Error> {
        let has_peer = r.bool()?;
        let peer = (r.u64()?, r.u32()?);
        let mut port = Self { peer: has_peer.then_some(peer), ..Self::default() };
        let Self { confirmed, closed, read_only, received_all, sent_all, credit_requested, broken, .. } =
            &mut port;
        for flag in [confirmed, closed, read_only, received_all, sent_all, credit_requested, broken] {
            *flag = r.bool()?;
        }
        let Self { taken, announced, sent, peer_buffer, peer_taken, shut, .. } = &mut port;
        for number in [taken, announced, sent, peer_buffer, peer_taken, shut] {
            *number = r.u32()?;
        }
        port.received = r.bytes()?.into();
        port.to_send = r.bytes()?.into();
        port.unconfirmed = r.bytes()?;
        // What `Stream` writes at once may be more, but then nothing follows.
        let limit = BUFFER as usize;
        if port.received.len() > limit || port.to_send.len() > limit && !port.sent_all {
            return Err(Error::Config("the snapshot is damaged".into()));
        }
        Ok(port)
    }

    /// In the order in which they are saved.
    fn flags(&self) -> [bool; 7] {
        [
            self.confirmed,
            self.closed,
            self.read_only,
            self.received_all,
            self.sent_all,
            self.credit_requested,
            self.broken,
        ]
    }

    fn numbers(&self) -> [u32; 6] {
        [self.taken, self.announced, self.sent, self.peer_buffer, self.peer_taken, self.shut]
    }

    fn is_open(&self) -> bool {
        self.peer.is_some() && !self.closed
    }

    fn packet(&mut self, number: u32, op: u16, flags: u32, data: &[u8], out: &mut VecDeque<Vec<u8>>) {
        let Some(dst) = self.peer else { return };
        self.announced = self.taken;
        let header = Header {
            src: (HOST_CID, number),
            dst,
            len: data.len() as u32,
            kind: TYPE_STREAM,
            op,
            flags,
            buffer: BUFFER,
            taken: self.taken,
        };
        let mut packet = header.encode();
        packet.extend_from_slice(data);
        out.push_back(packet);
    }

    /// Forgets a connection that the guest has not used.
    fn start_over(&mut self) {
        self.peer = None;
        let sent = std::mem::take(&mut self.unconfirmed);
        for byte in sent.into_iter().rev() {
            self.to_send.push_front(byte);
        }
        (self.sent, self.shut, self.credit_requested) = (0, 0, false);
    }

    fn reset(&mut self, number: u32, out: &mut VecDeque<Vec<u8>>) {
        self.packet(number, OP_RST, 0, &[], out);
        self.closed = true;
    }

    /// Sends what can be sent now. Returns whether there is more, for which `out` has no room.
    fn advance(&mut self, number: u32, max_payload: u32, out: &mut VecDeque<Vec<u8>>) -> bool {
        if !self.is_open() {
            return false;
        }
        while !self.to_send.is_empty() && !self.broken {
            if out.len() >= MAX_QUEUED {
                return true;
            }
            let credit = self.peer_buffer.saturating_sub(self.sent.wrapping_sub(self.peer_taken));
            let n = credit.min(max_payload).min(self.to_send.len() as u32);
            if n == 0 {
                if !self.credit_requested {
                    self.credit_requested = true;
                    self.packet(number, OP_CREDIT_REQUEST, 0, &[], out);
                }
                break;
            }
            let data: Vec<u8> = self.to_send.drain(..n as usize).collect();
            self.packet(number, OP_RW, 0, &data, out);
            if !self.confirmed {
                self.unconfirmed.extend_from_slice(&data);
            }
            self.sent = self.sent.wrapping_add(n);
        }
        let sent_all = self.broken || self.sent_all && self.to_send.is_empty();
        let shut = match (self.received_all, sent_all) {
            (true, true) => SHUT_RECEIVE | SHUT_SEND,
            (false, true) if !self.read_only => SHUT_SEND,
            _ => 0,
        };
        if shut & !self.shut != 0 {
            self.shut |= shut;
            self.packet(number, OP_SHUTDOWN, self.shut, &[], out);
        }
        false
    }
}

/// The host's end of a connection. It can be used before the guest connects.
pub struct Stream {
    shared: Arc<Shared>,
    /// Its number and slot.
    port: (u32, u32),
}

impl Stream {
    /// Opens a port for reading only.
    pub fn reader(shared: &Arc<Shared>, port: u32) -> Self {
        Self::new(shared, (port, 0), Port { read_only: true, sent_all: true, ..Port::default() })
    }

    /// Opens a port for writing. If there is `data`, that is all, and otherwise
    /// [`write`](Self::write) follows.
    pub fn writer(shared: &Arc<Shared>, port: u32, data: Option<Vec<u8>>) -> Self {
        let sent_all = data.is_some();
        Self::new(
            shared,
            (port, 0),
            Port { to_send: data.unwrap_or_default().into(), sent_all, ..Port::default() },
        )
    }

    /// Opens a slot of a port for reading and writing.
    pub fn both(shared: &Arc<Shared>, port: u32, slot: u32) -> Self {
        Self::new(shared, (port, slot), Port::default())
    }

    /// Takes a slot of a port that was restored.
    pub fn restored(shared: &Arc<Shared>, port: u32, slot: u32) -> Self {
        Self { shared: shared.clone(), port: (port, slot) }
    }

    /// Writes all of it, without waiting for room, and then nothing more.
    pub fn write_last(&self, data: &[u8]) {
        let mut state = self.shared.vsock.lock();
        self.with(&mut state, |port, _| {
            port.to_send.extend(data);
            port.sent_all = true;
        });
    }

    fn new(shared: &Arc<Shared>, key: (u32, u32), port: Port) -> Self {
        shared.vsock.lock().ports.insert(key, port);
        Self { shared: shared.clone(), port: key }
    }

    /// Changes the port, and lets the guest know of what follows from that.
    fn with<T>(&self, state: &mut State, f: impl FnOnce(&mut Port, &mut VecDeque<Vec<u8>>) -> T) -> T {
        let State { ports, to_guest, max_payload, waiting, .. } = state;
        let port = ports.get_mut(&self.port).expect("ports are not removed");
        let before = to_guest.len();
        let result = f(port, to_guest);
        *waiting |= port.advance(self.port.0, *max_payload, to_guest);
        if to_guest.len() > before {
            // Takes another lock, which nobody holds while waiting for ours.
            self.shared.raise(IRQ_VSOCK);
        }
        result
    }

    fn wait<'a>(&self, state: MutexGuard<'a, State>) -> MutexGuard<'a, State> {
        self.shared.vsock.changed.wait(state).unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits for data, and takes all that there is and fits. Returns 0 when the guest has
    /// sent everything, or has ended.
    pub fn read(&self, buf: &mut [u8]) -> usize {
        if buf.is_empty() {
            return 0;
        }
        let mut state = self.shared.vsock.lock();
        loop {
            let down = state.down;
            let port = &state.ports[&self.port];
            if !port.received.is_empty() {
                break;
            }
            if port.received_all || port.closed || down {
                return 0;
            }
            state = self.wait(state);
        }
        self.with(&mut state, |port, out| {
            // It can be in two pieces.
            let mut n = 0;
            while n < buf.len() && !port.received.is_empty() {
                n += io::Read::read(&mut port.received, &mut buf[n..]).expect("reading memory");
            }
            port.taken = port.taken.wrapping_add(n as u32);
            if port.is_open() && port.taken.wrapping_sub(port.announced) >= BUFFER / 2 {
                port.packet(self.port.0, OP_CREDIT_UPDATE, 0, &[], out);
            }
            n
        })
    }

    /// Waits until the guest has sent a whole message, and there is room for an answer
    /// of `max` bytes: then [`write`](Self::write) takes it at once. Returns its size,
    /// with which messages start. If that is more than `max`, it does not wait for the
    /// rest. `max` is at most half of the buffer, which is what the guest can always send.
    ///
    /// This takes nothing, so what waits here is saved with the stream.
    pub fn wait_for_message(&self, max: u32) -> Option<u32> {
        debug_assert!(max <= BUFFER / 2);
        let mut state = self.shared.vsock.lock();
        loop {
            let port = &state.ports[&self.port];
            if port.closed || port.broken || state.down {
                return None;
            }
            let there = port.received.len();
            let size = (there >= 4).then(|| u32::from_le_bytes(std::array::from_fn(|i| port.received[i])));
            match size {
                Some(size) if size > max => return Some(size),
                Some(size) if there >= size as usize => {
                    if port.to_send.len() + max as usize <= BUFFER as usize {
                        return Some(size);
                    }
                }
                _ if port.received_all => return None,
                _ => {}
            }
            state = self.wait(state);
        }
    }

    /// Waits for room in the buffer, not for the guest to read.
    pub fn write(&self, data: &[u8]) -> io::Result<usize> {
        let mut state = self.shared.vsock.lock();
        loop {
            let port = &state.ports[&self.port];
            if port.broken || port.closed || port.sent_all || state.down {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let room = BUFFER as usize - port.to_send.len();
            if room > 0 || data.is_empty() {
                let n = room.min(data.len());
                self.with(&mut state, |port, _| port.to_send.extend(&data[..n]));
                return Ok(n);
            }
            state = self.wait(state);
        }
    }

    /// Nothing more will be written.
    pub fn finish(&self) {
        let mut state = self.shared.vsock.lock();
        self.with(&mut state, |port, _| port.sent_all = true);
    }

    /// Ends the connection, or refuses it if the guest has not connected yet.
    pub fn reset(&self) {
        let mut state = self.shared.vsock.lock();
        self.with(&mut state, |port, out| {
            if !port.closed {
                port.reset(self.port.0, out);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GUEST: (u64, u32) = (3, 1000);

    fn packet(op: u16, flags: u32, len: usize, credit: (u32, u32)) -> [u8; HEADER] {
        let (buffer, taken) = credit;
        let len = len as u32;
        let h = Header { src: GUEST, dst: (HOST_CID, 1), len, kind: TYPE_STREAM, op, flags, buffer, taken };
        h.encode().try_into().unwrap()
    }

    fn send(shared: &Shared, op: u16, flags: u32, data: &[u8], credit: (u32, u32)) {
        assert!(shared.vsock.send(&packet(op, flags, data.len(), credit), data, &mut false));
    }

    /// The operations, flags and data that wait for the guest.
    fn received(shared: &Shared) -> Vec<(u16, u32, Vec<u8>)> {
        std::iter::from_fn(|| shared.vsock.receive(&mut false))
            .map(|p| {
                let h = Header::parse(p[..HEADER].try_into().unwrap());
                (h.op, h.flags, p[HEADER..].to_vec())
            })
            .collect()
    }

    fn started() -> Arc<Shared> {
        let shared = Arc::new(Shared::default());
        assert!(!shared.vsock.start(100));
        shared.vsock.lock().max_payload = 4;
        shared
    }

    #[test]
    fn waits_for_whole_messages() {
        let shared = started();
        let stream = Stream::both(&shared, 1, 0);
        std::thread::scope(|s| {
            let waiting = s.spawn(|| stream.wait_for_message(100));
            send(&shared, OP_REQUEST, 0, &[], (10, 0));
            for part in [&b"\x06\0"[..], b"\0\0", b"a"] {
                send(&shared, OP_RW, 0, part, (10, 0));
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
            assert!(!waiting.is_finished());
            send(&shared, OP_RW, 0, b"b\xff\xff\0\0", (10, 0));
            assert_eq!(waiting.join().unwrap(), Some(6));
            assert_eq!(stream.read(&mut [0; 6]), 6);
            // Too long, so whoever asks has to give up.
            assert_eq!(stream.wait_for_message(100), Some(0xffff));
            assert_eq!(stream.read(&mut [0; 9]), 4);

            // No room for an answer, until the guest reads. It has taken 10 already.
            stream.write(&vec![0; BUFFER as usize]).unwrap();
            send(&shared, OP_RW, 0, b"\x04\0\0\0", (10, 0));
            let waiting = s.spawn(|| stream.wait_for_message(100));
            std::thread::sleep(std::time::Duration::from_millis(20));
            assert!(!waiting.is_finished());
            send(&shared, OP_CREDIT_UPDATE, 0, &[], (200, 10));
            assert_eq!(waiting.join().unwrap(), Some(4));
        });
        assert_eq!(stream.read(&mut [0; 9]), 4);
        // A message that will not be complete.
        send(&shared, OP_RW, 0, b"\x09\0\0\0", (200, 10));
        send(&shared, OP_SHUTDOWN, SHUT_SEND, &[], (200, 10));
        assert_eq!(stream.wait_for_message(100), None);
    }

    /// A snapshot can interrupt a program while it connects. It then tries again.
    #[test]
    fn abandoned_connections_can_be_replaced() {
        const OTHER: (u64, u32) = (GUEST.0, GUEST.1 + 1);
        let from = |src, op, len| -> [u8; HEADER] {
            let (kind, buffer) = (TYPE_STREAM, 5);
            let dst = (HOST_CID, 1);
            Header { src, dst, len, kind, op, flags: 0, buffer, taken: 0 }.encode().try_into().unwrap()
        };
        let data = |shared: &Shared| -> Vec<u8> {
            received(shared).into_iter().filter(|(op, ..)| *op == OP_RW).flat_map(|(.., data)| data).collect()
        };
        // Whether we hear of the end of the first one before the second one starts.
        for reset_first in [true, false] {
            let shared = started();
            Stream::writer(&shared, 1, Some(b"0123456789".to_vec()));
            assert!(shared.vsock.send(&from(GUEST, OP_REQUEST, 0), &[], &mut false));
            assert_eq!(data(&shared), b"01234");
            if reset_first {
                assert!(shared.vsock.send(&from(GUEST, OP_RST, 0), &[], &mut false));
                assert_eq!(data(&shared), b"");
            }
            // Also in a copy.
            let saved = shared.vsock.save();
            shared.vsock.restore(&saved);
            assert!(shared.vsock.send(&from(OTHER, OP_REQUEST, 0), &[], &mut false));
            assert_eq!(data(&shared), b"01234");
            if !reset_first {
                assert!(shared.vsock.send(&from(GUEST, OP_RST, 0), &[], &mut false));
            }
            // From here on, it is that one, and nobody else.
            assert!(shared.vsock.send(&from(OTHER, OP_CREDIT_UPDATE, 0), &[], &mut false));
            assert!(shared.vsock.send(&from(GUEST, OP_REQUEST, 0), &[], &mut false));
            assert_eq!(received(&shared).last().unwrap().0, OP_RST);
            assert!(shared.vsock.send(&from(OTHER, OP_RST, 0), &[], &mut false));
            assert!(shared.vsock.lock().ports[&(1, 0)].closed);
        }
    }

    #[test]
    fn reads_to_the_end() {
        let shared = started();
        let stream = Stream::reader(&shared, 1);
        send(&shared, OP_REQUEST, 0, &[], (10, 0));
        assert_eq!(received(&shared), [(OP_RESPONSE, 0, vec![])]);
        send(&shared, OP_RW, 0, b"hello", (10, 0));
        send(&shared, OP_SHUTDOWN, SHUT_SEND, &[], (10, 0));
        assert_eq!(received(&shared), [(OP_SHUTDOWN, 3, vec![])]);
        send(&shared, OP_RST, 0, &[], (10, 0));
        let mut buf = [0; 3];
        assert_eq!((stream.read(&mut buf), &buf), (3, b"hel"));
        assert_eq!((stream.read(&mut buf), stream.read(&mut buf)), (2, 0));
        // The port is used up.
        send(&shared, OP_REQUEST, 0, &[], (10, 0));
        assert_eq!(received(&shared), [(OP_RST, 0, vec![])]);
    }

    #[test]
    fn writes_within_the_credit() {
        let shared = started();
        let stream = Stream::writer(&shared, 1, None);
        assert_eq!(stream.write(b"0123456789").unwrap(), 10);
        send(&shared, OP_REQUEST, 0, &[], (6, 0));
        let ops = received(&shared);
        assert_eq!(ops[1..3], [(OP_RW, 0, b"0123".to_vec()), (OP_RW, 0, b"45".to_vec())]);
        assert_eq!(ops[3..], [(OP_CREDIT_REQUEST, 0, vec![])]);
        stream.finish();
        assert!(stream.write(b"x").is_err());
        assert_eq!(received(&shared), []);
        send(&shared, OP_CREDIT_UPDATE, 0, &[], (6, 6));
        assert_eq!(received(&shared), [(OP_RW, 0, b"6789".to_vec()), (OP_SHUTDOWN, SHUT_SEND, vec![])]);
    }

    #[test]
    fn limits_what_the_guest_sends() {
        let shared = started();
        let stream = Stream::reader(&shared, 1);
        send(&shared, OP_REQUEST, 0, &[], (10, 0));
        send(&shared, OP_RW, 0, &vec![1; BUFFER as usize], (10, 0));
        let mut buf = vec![0; BUFFER as usize / 2];
        received(&shared);
        assert_eq!(stream.read(&mut buf), buf.len());
        assert_eq!(received(&shared), [(OP_CREDIT_UPDATE, 0, vec![])]);
        // More than there is room for.
        send(&shared, OP_RW, 0, &vec![1; BUFFER as usize], (10, 0));
        assert_eq!(received(&shared), [(OP_RST, 0, vec![])]);
        // Answers that the guest does not fetch.
        let junk = packet(OP_RW, 0, 0, (0, 0));
        let sent = (0..10_000).take_while(|_| shared.vsock.send(&junk, &[], &mut false)).count();
        assert_eq!(sent, MAX_QUEUED);
        let mut raise = false;
        while !raise {
            shared.vsock.receive(&mut raise).unwrap();
        }
    }

    /// The guest can say that it takes packets of any size, and as many as there are.
    #[test]
    fn limits_what_waits_for_the_guest() {
        let shared = started();
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        Stream::writer(&shared, 1, Some(data.clone()));
        shared.vsock.lock().max_payload = 1;
        let mut got = Vec::new();
        for turn in 0u32.. {
            // One that starts over does not get more than others.
            if turn < 5 {
                got.clear();
                let mut request = packet(OP_REQUEST, 0, 0, (u32::MAX, 0));
                request[16] = turn as u8;
                // The guest does not have to look at the packets for the last one.
                shared.vsock.lock().to_guest.clear();
                assert!(shared.vsock.send(&request, &[], &mut false));
            }
            assert!(shared.vsock.lock().to_guest.len() <= MAX_QUEUED + 1);
            let mut raise = false;
            let Some(packet) = shared.vsock.receive(&mut raise) else { break };
            let header = Header::parse(packet[..HEADER].try_into().unwrap());
            if header.op == OP_RW {
                got.extend_from_slice(&packet[HEADER..]);
            } else if header.op == OP_SHUTDOWN {
                assert_eq!(shared.vsock.next_len(), 0);
                break;
            }
        }
        assert!(got == data, "{}", got.len());
    }

    /// The guest only takes packets, and says nothing. That makes room as well.
    #[test]
    fn writers_go_on_when_the_guest_receives() {
        let shared = started();
        let stream = Stream::writer(&shared, 1, None);
        shared.vsock.lock().max_payload = 16;
        assert!(shared.vsock.send(&packet(OP_REQUEST, 0, 0, (u32::MAX, 0)), &[], &mut false));
        const ALL: usize = 2 * BUFFER as usize;
        let mut got = 0;
        std::thread::scope(|s| {
            s.spawn(|| {
                let mut left = ALL;
                while left > 0 {
                    left -= stream.write(&vec![7; left]).unwrap();
                }
            });
            let started = std::time::Instant::now();
            while got < ALL {
                match shared.vsock.receive(&mut false) {
                    Some(packet) => got += packet.len() - HEADER,
                    None => std::thread::yield_now(),
                }
                if started.elapsed().as_secs() > 20 {
                    // Lets the other thread end.
                    shared.vsock.shut_down();
                    break;
                }
            }
        });
        assert_eq!(got, ALL);
    }

    #[test]
    fn a_port_with_slots() {
        let shared = started();
        let streams = [0, 1].map(|slot| Stream::both(&shared, 1, slot));
        let from = |src: u32, op, data: &[u8]| {
            let mut header = packet(op, 0, data.len(), (10, 0));
            header[16..20].copy_from_slice(&src.to_le_bytes());
            assert!(shared.vsock.send(&header, data, &mut false));
            received(&shared).iter().map(|(op, ..)| *op).collect::<Vec<_>>()
        };
        assert_eq!(from(7, OP_RW, b"x"), [OP_RST]);
        assert_eq!(from(7, OP_REQUEST, b""), [OP_RESPONSE]);
        assert_eq!(from(8, OP_REQUEST, b""), [OP_RESPONSE]);
        assert_eq!((from(8, OP_RW, b"8"), from(7, OP_RW, b"7")), (vec![], vec![]));
        assert_eq!(from(9, OP_REQUEST, b""), [OP_RST]);
        let read = |stream: &Stream| {
            let mut buf = [0];
            stream.read(&mut buf);
            buf[0]
        };
        assert_eq!(streams.each_ref().map(read), *b"78");
        // A slot is used once.
        streams[0].reset();
        received(&shared);
        assert_eq!(from(9, OP_REQUEST, b""), [OP_RST]);
    }

    #[test]
    fn a_dropped_reader_breaks_the_connection() {
        let shared = started();
        let stream = Stream::reader(&shared, 1);
        send(&shared, OP_REQUEST, 0, &[], (10, 0));
        received(&shared);
        stream.reset();
        assert_eq!(received(&shared), [(OP_RST, 0, vec![])]);
        shared.vsock.shut_down();
        assert_eq!(stream.read(&mut [0]), 0);
    }
}
