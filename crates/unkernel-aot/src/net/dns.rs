//! The part of DNS (RFC 1035) that a guest's resolver needs. The host looks names
//! up with its own resolver, which only has addresses.

use std::net::Ipv4Addr;

const TYPE_A: u16 = 1;
const CLASS_IN: u16 = 1;

/// Few enough to fit into the 512 bytes that every client accepts.
pub const MAX_ANSWERS: usize = 12;

/// In seconds. The policy remembers addresses for longer than that.
const TTL: u32 = 60;

pub struct Query {
    /// The message, up to the end of its question.
    message: Vec<u8>,
    pub name: String,
    /// Whether it is about IPv4 addresses. We know of nothing else.
    pub for_address: bool,
}

impl Query {
    /// `None` if this is not a query with one question.
    pub fn parse(message: &[u8]) -> Option<Self> {
        let u16_at = |i: usize| Some(u16::from_be_bytes([*message.get(i)?, *message.get(i + 1)?]));
        // A standard query, not an answer to one.
        if u16_at(2)? & 0xf800 != 0 || u16_at(4)? != 1 {
            return None;
        }
        let mut at = 12;
        let mut name = String::new();
        loop {
            let len = *message.get(at)? as usize;
            at += 1;
            if len == 0 {
                break;
            }
            // More would be a reference, which a first name cannot have.
            if len > 63 || name.len() + len > 253 {
                return None;
            }
            if !name.is_empty() {
                name.push('.');
            }
            // What is not ASCII, or has a dot, does not become a valid name.
            name.extend(
                message.get(at..at + len)?.iter().map(|&b| if b == b'.' { '\0' } else { char::from(b) }),
            );
            at += len;
        }
        let (kind, class) = (u16_at(at)?, u16_at(at + 2)?);
        let for_address = kind == TYPE_A && class == CLASS_IN;
        Some(Self { message: message[..at + 4].to_vec(), name, for_address })
    }

    /// The answer, or without `addresses`, that there is no such name.
    pub fn answer(&self, addresses: Option<&[Ipv4Addr]>) -> Vec<u8> {
        let mut out = self.message.clone();
        let answers = addresses.unwrap_or_default();
        let answers = &answers[..answers.len().min(MAX_ANSWERS)];
        // An answer, with recursion available; "recursion desired" is copied.
        out[2] = 0x80 | out[2] & 1;
        out[3] = 0x80 | if addresses.is_none() { 3 } else { 0 };
        out[6..12].fill(0);
        out[7] = answers.len() as u8;
        for address in answers {
            // The name is that of the question.
            out.extend_from_slice(&[0xc0, 12]);
            out.extend_from_slice(&TYPE_A.to_be_bytes());
            out.extend_from_slice(&CLASS_IN.to_be_bytes());
            out.extend_from_slice(&TTL.to_be_bytes());
            out.extend_from_slice(&[0, 4]);
            out.extend_from_slice(&address.octets());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const QUERY: &[u8] = b"\x12\x34\x01\x20\0\x01\0\0\0\0\0\x01\x01a\x07Example\0\0\x01\0\x01\0\0\x29";

    #[test]
    fn answers() {
        let query = Query::parse(QUERY).unwrap();
        assert_eq!((&*query.name, query.for_address), ("a.Example", true));
        let answer = query.answer(Some(&[Ipv4Addr::new(192, 0, 2, 1)]));
        let head = b"\x12\x34\x81\x80\0\x01\0\x01\0\0\0\0\x01a\x07Example\0\0\x01\0\x01";
        assert_eq!(answer, [&head[..], b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04\xc0\0\x02\x01"].concat());
        assert_eq!(query.answer(None)[2..8], *b"\x81\x83\0\x01\0\0");
        assert!(query.answer(Some(&[Ipv4Addr::LOCALHOST; 99])).len() <= 512);
    }

    #[test]
    fn rejects_other_messages() {
        for end in 0..QUERY.len() - 3 {
            assert!(Query::parse(&QUERY[..end]).is_none(), "{end}");
        }
        // Also if the type is another one.
        let mut other = QUERY.to_vec();
        other[23] = 28;
        assert!(Query::parse(&other[..25]).is_none());
        let with = |i: usize, b: u8| {
            let mut q = QUERY.to_vec();
            q[i] = b;
            Query::parse(&q)
        };
        assert!(with(2, 0x81).is_none() && with(5, 2).is_none() && with(12, 0xc0).is_none());
        assert!(!with(23, 28).unwrap().for_address);
        assert_eq!(with(13, b'.').unwrap().name, "\0.Example");
    }
}
