//! Pings that the host sends for the guest. Most systems let everybody do that, in
//! different ways.

use std::io;
use std::net::IpAddr;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Echo,
    /// Some system on the way says so, or ours, also if it does not let us send any.
    Unreachable,
    Nothing,
}

/// Who asks waits for less than this, usually.
const TIMEOUT: Duration = Duration::from_secs(4);

/// Sends one, and waits for the answer.
pub fn ping(to: IpAddr, sequence: u16, data: &[u8]) -> Answer {
    match os::ping(to, sequence, data) {
        Ok(true) => Answer::Echo,
        Ok(false) => Answer::Nothing,
        Err(e) => match e.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Answer::Nothing,
            _ => Answer::Unreachable,
        },
    }
}

#[cfg(unix)]
mod os {
    use std::io::{self, ErrorKind, Read};
    use std::net::{IpAddr, SocketAddr};
    use std::time::Instant;

    use lightstack::wire::checksum;
    use socket2::{Domain, Protocol, Socket, Type};

    use super::TIMEOUT;

    /// Linux gives such sockets an identifier, and only what has that.
    const HAS_IDENTIFIER: bool = cfg!(any(target_os = "linux", target_os = "android"));

    pub fn ping(to: IpAddr, sequence: u16, data: &[u8]) -> io::Result<bool> {
        let (domain, protocol, request) = match to {
            IpAddr::V4(_) => (Domain::IPV4, Protocol::ICMPV4, 8),
            IpAddr::V6(_) => (Domain::IPV6, Protocol::ICMPV6, 128),
        };
        // Linux has a setting for who may use the first kind. The other one is for root.
        let (mut socket, is_raw) = match Socket::new(domain, Type::DGRAM, Some(protocol)) {
            Ok(socket) => (socket, false),
            Err(e) => (Socket::new(domain, Type::RAW, Some(protocol)).map_err(|_| e)?, true),
        };
        socket.connect(&SocketAddr::new(to, 0).into())?;
        let mut identifier = [0; 2];
        getrandom::fill(&mut identifier).map_err(io::Error::from)?;
        let mut message = [&[request, 0, 0, 0][..], &identifier, &sequence.to_be_bytes(), data].concat();
        if to.is_ipv4() {
            let sum = checksum(&message);
            message[2..4].copy_from_slice(&sum.to_be_bytes());
        }
        socket.send(&message)?;

        let end = Instant::now() + TIMEOUT;
        let mut buffer = vec![0; message.len() + 60];
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(false);
            }
            socket.set_read_timeout(Some(left))?;
            let n = match socket.read(&mut buffer) {
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                result => result?,
            };
            let expected = (is_raw || !HAS_IDENTIFIER).then_some(identifier);
            if is_answer(&buffer[..n], to, expected, sequence) {
                return Ok(true);
            }
        }
    }

    pub fn is_answer(packet: &[u8], to: IpAddr, identifier: Option<[u8; 2]>, sequence: u16) -> bool {
        let (kind, message) = match to {
            // Some sockets give the IP header as well.
            IpAddr::V4(_) if packet.first().is_some_and(|b| b >> 4 == 4) => {
                (0, packet.get(usize::from(packet[0] & 15) * 4..).unwrap_or_default())
            }
            IpAddr::V4(_) => (0, packet),
            IpAddr::V6(_) => (129, packet),
        };
        let Some(header) = message.first_chunk::<8>() else { return false };
        header[..2] == [kind, 0]
            && identifier.is_none_or(|id| header[4..6] == id)
            && header[6..] == sequence.to_be_bytes()
    }
}

#[cfg(windows)]
mod os {
    use std::io;
    use std::net::IpAddr;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    use windows_sys::Win32::Networking::WinSock::{AF_INET6, SOCKADDR_IN6};

    use super::TIMEOUT;

    struct Handle(HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: nobody else has it.
            unsafe { IcmpCloseHandle(self.0) };
        }
    }

    /// The system chooses the sequence number.
    pub fn ping(to: IpAddr, _: u16, data: &[u8]) -> io::Result<bool> {
        let size = u16::try_from(data.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
        // SAFETY: these have no conditions.
        let handle = unsafe { if to.is_ipv4() { IcmpCreateFile() } else { Icmp6CreateFile() } };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let handle = Handle(handle);
        // For the reply with its data, an ICMP error, and an IO_STATUS_BLOCK, all aligned.
        let header = size_of::<ICMP_ECHO_REPLY>().max(size_of::<ICMPV6_ECHO_REPLY_LH>());
        let mut reply = vec![0u64; (header + data.len() + 8 + 16).div_ceil(8)];
        let reply_size = (reply.len() * 8) as u32;
        let timeout = TIMEOUT.as_millis() as u32;
        let request = data.as_ptr().cast();
        // SAFETY: the pointers are to memory of the sizes that are given, and it returns
        // when it is done with them.
        let count = unsafe {
            match to {
                IpAddr::V4(to) => IcmpSendEcho(
                    handle.0,
                    u32::from_ne_bytes(to.octets()),
                    request,
                    size,
                    null(),
                    reply.as_mut_ptr().cast(),
                    reply_size,
                    timeout,
                ),
                IpAddr::V6(to) => {
                    let from = SOCKADDR_IN6 { sin6_family: AF_INET6, ..Default::default() };
                    let mut address = from;
                    address.sin6_addr.u.Byte = to.octets();
                    Icmp6SendEcho2(
                        handle.0,
                        null_mut(),
                        None,
                        null(),
                        &from,
                        &address,
                        request,
                        size,
                        null(),
                        reply.as_mut_ptr().cast(),
                        reply_size,
                        timeout,
                    )
                }
            }
        };
        let status = if count == 0 {
            io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32
        } else if to.is_ipv4() {
            // SAFETY: there is one.
            unsafe { (*reply.as_ptr().cast::<ICMP_ECHO_REPLY>()).Status }
        } else {
            // SAFETY: there is one.
            unsafe { (*reply.as_ptr().cast::<ICMPV6_ECHO_REPLY_LH>()).Status }
        };
        match status {
            IP_SUCCESS if count > 0 => Ok(true),
            IP_REQ_TIMED_OUT => Ok(false),
            status => Err(io::Error::from_raw_os_error(status as i32)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// If this system lets us. Containers may not, and some machines have no IPv6.
    #[test]
    fn this_host_answers() {
        for to in ["127.0.0.1", "::1"] {
            let answer = ping(to.parse().unwrap(), 7, b"some data");
            assert!(answer != Answer::Nothing, "{to}");
            println!("{to}: {answer:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn answers_are_told_from_others() {
        let (v4, v6) = ("192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap());
        let is = |packet: &[u8], to, id| os::is_answer(packet, to, id, 0x0102);
        let answer = [0, 0, 9, 9, 5, 6, 1, 2, 3];
        assert!(is(&answer, v4, Some([5, 6])) && is(&answer, v4, None) && !is(&answer, v4, Some([5, 7])));
        assert!(!is(&answer, v6, None) && !is(&answer[..7], v4, None));
        let mut ip = [0; 24].to_vec();
        ip[0] = 0x46;
        assert!(is(&[&ip[..], &answer].concat(), v4, Some([5, 6])));
        assert!(!is(&ip[..20], v4, None));
        let other = |i: usize, b: u8| {
            let mut other = answer;
            other[i] = b;
            other
        };
        // Our own question, and another number.
        assert!(!is(&other(0, 8), v4, None) && !is(&other(7, 3), v4, None));
        assert!(is(&other(0, 129), v6, None));
    }
}
