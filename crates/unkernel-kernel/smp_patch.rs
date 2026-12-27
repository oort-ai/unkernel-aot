//! Makes the kernel for several CPUs from the one for a single CPU, with the patch that
//! comes with it. It is a port of `kpatch.ts` and `kremap.ts` of unkernel:
//!
//! MIT License. Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
//!
//! Permission is hereby granted, free of charge, to any person obtaining a copy
//! of this software and associated documentation files (the "Software"), to deal
//! in the Software without restriction, including without limitation the rights
//! to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
//! copies of the Software, and to permit persons to whom the Software is
//! furnished to do so, subject to the following conditions:
//!
//! The above copyright notice and this permission notice shall be included in all
//! copies or substantial portions of the Software.
//!
//! THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
//! IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
//! FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
//! AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
//! LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
//! OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
//! SOFTWARE.
//!
//! Two steps: the numbers of functions, globals and types in the code, and addresses of
//! data, become those of the other kernel, which makes most of the code the same. Then
//! come the differences of the bytes.

use sha2::{Digest, Sha256};

const SECTION: &[u8] = b"unkernel.kernel.smp.kwpatch";
const PREFIX: &[u8] = b"unkernel.";
const CODE: u8 = 10;

struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, at: 0 }
    }

    fn byte(&mut self) -> u8 {
        self.at += 1;
        self.data[self.at - 1]
    }

    fn take(&mut self, count: usize) -> &'a [u8] {
        self.at += count;
        &self.data[self.at - count..self.at]
    }

    fn unsigned(&mut self) -> usize {
        let (mut value, mut shift) = (0, 0);
        loop {
            let byte = self.byte();
            value |= usize::from(byte & 0x7f) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                return value;
            }
        }
    }

    fn signed(&mut self) -> i64 {
        let (mut value, mut shift) = (0i64, 0);
        loop {
            let byte = self.byte();
            value |= i64::from(byte & 0x7f) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                let unused = 64u32.saturating_sub(shift);
                return value << unused >> unused;
            }
        }
    }

    fn zigzag(&mut self) -> isize {
        let value = self.unsigned();
        (value >> 1) as isize ^ -((value & 1) as isize)
    }
}

fn put_unsigned(out: &mut Vec<u8>, mut value: usize) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn put_signed(out: &mut Vec<u8>, mut value: i64) {
    loop {
        let byte = value as u8 & 0x7f;
        value >>= 7;
        if value == i64::from(byte & 0x40 != 0).wrapping_neg() {
            return out.push(byte);
        }
        out.push(byte | 0x80);
    }
}

/// The sections: what each is, where it starts, its content, and its end.
fn sections(module: &[u8]) -> Vec<(u8, usize, usize, usize)> {
    let mut reader = Reader { data: module, at: 8 };
    let mut found = Vec::new();
    while reader.at < module.len() {
        let start = reader.at;
        let id = reader.byte();
        let size = reader.unsigned();
        found.push((id, start, reader.at, reader.at + size));
        reader.at += size;
    }
    found
}

/// The kernel for several CPUs, with the other sections of the bundle. `None` if there is
/// no patch in it.
///
/// Panics if the patch does not fit.
pub fn apply(bundle: &[u8]) -> Option<Vec<u8>> {
    let (mut patch, mut base, mut others) = (None, bundle[..8].to_vec(), Vec::new());
    for (id, start, content, end) in sections(bundle) {
        if id == 0 {
            let mut reader = Reader { data: &bundle[..end], at: content };
            let length = reader.unsigned();
            let name = reader.take(length);
            if name == SECTION {
                patch = Some(&bundle[reader.at..end]);
                continue;
            }
            if name.starts_with(PREFIX) {
                others.extend_from_slice(&bundle[start..end]);
                continue;
            }
        }
        base.extend_from_slice(&bundle[start..end]);
    }
    let mut module = patched(&base, patch?);
    module.extend(others);
    Some(module)
}

fn patched(base: &[u8], patch: &[u8]) -> Vec<u8> {
    let mut reader = Reader::new(patch);
    assert_eq!(reader.take(4), b"KWP1", "another kind of patch");
    let flags = reader.unsigned();
    let (base_length, length) = (reader.unsigned(), reader.unsigned());
    let (base_hash, hash) = (reader.take(32), reader.take(32));
    assert_eq!(base.len(), base_length, "the patch is for another kernel");
    assert_eq!(&Sha256::digest(base)[..], base_hash, "the patch is for another kernel");
    let renumbered = (flags & 1 != 0).then(|| Numbers::read(&mut reader).apply(base));
    let base = renumbered.as_deref().unwrap_or(base);

    // How many bytes are the base's plus a difference, how many are new, and how far to
    // go in the base after that.
    let count = reader.unsigned();
    let steps: Vec<_> = (0..count).map(|_| (reader.unsigned(), reader.unsigned(), reader.zigzag())).collect();
    let mut differences = Vec::new();
    let total = steps.iter().map(|s| s.0).sum();
    while differences.len() < total {
        let zeros = reader.unsigned();
        differences.resize(differences.len() + zeros, 0);
        let others = reader.unsigned();
        differences.extend_from_slice(reader.take(others));
    }
    let mut differences = &differences[..];
    let mut out = Vec::with_capacity(length);
    let mut from = 0usize;
    for (changed, new, skip) in steps {
        let (these, rest) = differences.split_at(changed);
        out.extend(base[from..from + changed].iter().zip(these).map(|(a, b)| a.wrapping_add(*b)));
        differences = rest;
        out.extend_from_slice(reader.take(new));
        from = (from + changed).checked_add_signed(skip).unwrap();
    }
    assert_eq!(&Sha256::digest(&out)[..], hash, "the patch made something else");
    out
}

/// What the numbers of one kernel are in the other.
struct Numbers {
    functions: Vec<usize>,
    globals: Vec<usize>,
    types: Vec<usize>,
    /// Addresses from, to, and how far they move. In order.
    data: Vec<(usize, usize, isize)>,
}

impl Numbers {
    fn read(reader: &mut Reader) -> Self {
        let mut map = || {
            let mut next = 0;
            let count = reader.unsigned();
            let entry = |_| {
                let value = reader.zigzag() + next;
                next = value + 1;
                value as usize
            };
            (0..count).map(entry).collect()
        };
        let (functions, globals, types) = (map(), map(), map());
        let count = reader.unsigned();
        let mut at = 0;
        let range = |_| {
            let start = at + reader.unsigned();
            at = start + reader.unsigned();
            (start, at, reader.zigzag())
        };
        Self { functions, globals, types, data: (0..count).map(range).collect() }
    }

    fn address(&self, address: usize) -> usize {
        let after = self.data.partition_point(|range| range.0 <= address);
        match after.checked_sub(1).map(|i| self.data[i]) {
            Some((_, end, distance)) if address < end => address.wrapping_add_signed(distance),
            _ => address,
        }
    }

    fn apply(&self, module: &[u8]) -> Vec<u8> {
        let Some(code) = sections(module).into_iter().find(|s| s.0 == CODE) else { return module.to_vec() };
        let mut reader = Reader { data: module, at: code.2 };
        let count = reader.unsigned();
        let mut bodies = Vec::with_capacity(code.3 - code.2);
        put_unsigned(&mut bodies, count);
        for _ in 0..count {
            let length = reader.unsigned();
            let body = self.body(reader.take(length));
            put_unsigned(&mut bodies, body.len());
            bodies.extend(body);
        }
        let mut out = module[..=code.1].to_vec();
        put_unsigned(&mut out, bodies.len());
        out.extend(bodies);
        out.extend_from_slice(&module[code.3..]);
        out
    }

    fn body(&self, body: &[u8]) -> Vec<u8> {
        let mut walk = Walk { reader: Reader::new(body), out: Vec::with_capacity(body.len()), copied: 0 };
        for _ in 0..walk.reader.unsigned() {
            walk.reader.unsigned();
            walk.reader.byte();
        }
        while walk.reader.at < body.len() {
            self.instruction(&mut walk);
        }
        walk.copy_until(body.len());
        walk.out
    }

    fn instruction(&self, walk: &mut Walk) {
        let numbered = |map: &[usize], value: usize| map.get(value).copied().unwrap_or(value);
        let opcode = walk.reader.byte();
        match opcode {
            0x00 | 0x01 | 0x05 | 0x0b | 0x0f | 0x1a | 0x1b | 0x45..=0xc4 | 0xd1 => {}
            0x02..=0x04 => {
                let next = walk.reader.data[walk.reader.at];
                if next == 0x40 || (0x6f..=0x7f).contains(&next) {
                    walk.reader.at += 1;
                } else {
                    walk.signed(|value| numbered(&self.types, value as usize) as i64);
                }
            }
            0x0c | 0x0d | 0x20..=0x22 | 0x25 | 0x26 | 0x3f | 0x40 => {
                walk.reader.unsigned();
            }
            0x0e => {
                for _ in 0..=walk.reader.unsigned() {
                    walk.reader.unsigned();
                }
            }
            0x10 | 0x12 | 0xd2 => walk.unsigned(|value| numbered(&self.functions, value)),
            0x11 | 0x13 => {
                walk.unsigned(|value| numbered(&self.types, value));
                walk.reader.unsigned();
            }
            0x1c => {
                let count = walk.reader.unsigned();
                walk.reader.at += count;
            }
            0x23 | 0x24 => walk.unsigned(|value| numbered(&self.globals, value)),
            0x28..=0x3e => self.memory_operand(walk),
            0x41 | 0x42 => walk.signed(|value| match u32::try_from(value) {
                Ok(address) if address > 0 => self.address(address as usize) as i64,
                _ => value,
            }),
            0x43 => walk.reader.at += 4,
            0x44 => walk.reader.at += 8,
            0xd0 => walk.reader.at += 1,
            0xfc => {
                let count = match walk.reader.unsigned() {
                    0..=7 => 0,
                    9 | 11 | 13 | 15..=17 => 1,
                    8 | 10 | 12 | 14 => 2,
                    other => panic!("opcode 0xfc {other}"),
                };
                for _ in 0..count {
                    walk.reader.unsigned();
                }
            }
            0xfe => match walk.reader.unsigned() {
                3 => walk.reader.at += 1,
                _ => self.memory_operand(walk),
            },
            other => panic!("opcode {other:#x}"),
        }
    }

    fn memory_operand(&self, walk: &mut Walk) {
        if walk.reader.unsigned() & 0x40 != 0 {
            walk.reader.unsigned();
        }
        walk.unsigned(|value| self.address(value));
    }
}

/// A function's code on its way.
struct Walk<'a> {
    reader: Reader<'a>,
    out: Vec<u8>,
    /// How much of it is in `out`.
    copied: usize,
}

impl Walk<'_> {
    fn copy_until(&mut self, end: usize) {
        self.out.extend_from_slice(&self.reader.data[self.copied..end]);
    }

    fn unsigned(&mut self, change: impl Fn(usize) -> usize) {
        let start = self.reader.at;
        let value = self.reader.unsigned();
        let changed = change(value);
        if changed != value {
            self.copy_until(start);
            put_unsigned(&mut self.out, changed);
            self.copied = self.reader.at;
        }
    }

    fn signed(&mut self, change: impl Fn(i64) -> i64) {
        let start = self.reader.at;
        let value = self.reader.signed();
        let changed = change(value);
        if changed != value {
            self.copy_until(start);
            put_signed(&mut self.out, changed);
            self.copied = self.reader.at;
        }
    }
}
