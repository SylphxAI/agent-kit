use crate::{FinalWriter, Image, PullError, Scope};

pub const RESET_BYTES: usize = 64;
pub const ETAG_BYTES: usize = 84;
const MAGIC: &[u8; 12] = b"scope_reset\x01";
const HEX: &[u8; 16] = b"0123456789abcdef";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cursor {
    pub scope: Scope,
    pub generation: u64,
    pub position: u64,
}

impl Cursor {
    /// A single weak HTTP ETag for the logical view (not a credential).
    pub fn to_etag(self) -> [u8; ETAG_BYTES] {
        let mut out = [0; ETAG_BYTES];
        out[..3].copy_from_slice(b"W/\"");
        let fields = [
            self.scope.dataset.tenant,
            self.scope.dataset.view,
            self.scope.session,
            self.generation,
            self.position,
        ];
        for (pair, byte) in out[3..83]
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .zip(fields.into_iter().flat_map(u64::to_be_bytes))
        {
            pair[0] = HEX[usize::from(byte >> 4)];
            pair[1] = HEX[usize::from(byte & 15)];
        }
        out[83] = b'"';
        out
    }

    /// Accepts only the canonical single tag. Reject HTTP wildcard and lists.
    pub fn from_etag(tag: &[u8]) -> Option<Self> {
        if tag.len() != ETAG_BYTES || &tag[..3] != b"W/\"" || tag[83] != b'"' {
            return None;
        }
        let mut fields = [0; 5];
        for (field, digits) in fields.iter_mut().zip(tag[3..83].as_chunks::<16>().0) {
            for digit in digits {
                *field = (*field << 4) | HEX.iter().position(|ch| ch == digit)? as u64;
            }
        }
        let [tenant, view, session, generation, position] = fields;
        Some(Self {
            scope: scope(tenant, view, session),
            generation,
            position,
        })
    }
}

fn scope(tenant: u64, view: u64, session: u64) -> Scope {
    Scope {
        dataset: crate::Dataset { tenant, view },
        session,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScopeReset {
    pub scope: Scope,
    pub generation: u64,
}

impl ScopeReset {
    pub fn encode(self) -> [u8; RESET_BYTES] {
        let mut out = [0; RESET_BYTES];
        out[..12].copy_from_slice(MAGIC);
        for (target, field) in out[16..48].as_chunks_mut::<8>().0.iter_mut().zip([
            self.scope.dataset.tenant,
            self.scope.dataset.view,
            self.scope.session,
            self.generation,
        ]) {
            target.copy_from_slice(&field.to_be_bytes());
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != RESET_BYTES
            || &bytes[..12] != MAGIC
            || bytes[12..16] != [0; 4]
            || bytes[48..] != [0; 16]
        {
            return None;
        }
        let field = |i| u64::from_be_bytes(bytes[i..i + 8].try_into().unwrap());
        Some(Self {
            scope: scope(field(16), field(24), field(32)),
            generation: field(40),
        })
    }
}

pub(crate) const END: u8 = 0;
pub(crate) const PUT: u8 = 1;
pub(crate) const REMOVE: u8 = 2;
pub(crate) const ROLLUP: u8 = 3;
const GROUP_CAPACITY: usize = 256;

pub(crate) struct Scratch {
    groups: [(u64, i64); GROUP_CAPACITY],
    occupied: [u64; GROUP_CAPACITY / 64],
    header: [u8; 21],
}

pub(crate) struct Encoder<'a, W> {
    writer: &'a mut W,
    scratch: Scratch,
}

impl<'a, W: FinalWriter> Encoder<'a, W> {
    pub(crate) fn new(writer: &'a mut W) -> Self {
        Self {
            writer,
            scratch: Scratch {
                groups: [(0, 0); GROUP_CAPACITY],
                occupied: [0; GROUP_CAPACITY / 64],
                header: [0; 21],
            },
        }
    }

    pub(crate) fn put(&mut self, image: Image<'_>) -> Result<(), PullError> {
        self.group(image.rollups, 1)?;
        self.record(PUT, image.id, Some(image.payload.len() as u64))?;
        self.writer.write(image.payload).map_err(PullError::Output)
    }

    pub(crate) fn remove(&mut self, image: Image<'_>) -> Result<(), PullError> {
        self.group(image.rollups, -1)?;
        self.record(REMOVE, image.id, None)
    }

    fn group(&mut self, keys: &[u64], sign: i64) -> Result<(), PullError> {
        for &key in keys {
            let start = (key.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 56) as usize;
            let mut found = false;
            for offset in 0..GROUP_CAPACITY {
                let i = (start + offset) % GROUP_CAPACITY;
                let slot = &mut self.scratch.groups[i];
                let bitmap = &mut self.scratch.occupied[i / 64];
                let bit = 1 << (i % 64);
                if *bitmap & bit == 0 {
                    *bitmap |= bit;
                    *slot = (key, sign);
                } else if slot.0 == key {
                    slot.1 = slot.1.checked_add(sign).ok_or(PullError::InvalidImage)?;
                } else {
                    continue;
                }
                found = true;
                break;
            }
            if !found {
                return Err(PullError::RollupCapacity);
            }
        }
        Ok(())
    }

    fn record(&mut self, op: u8, key: u64, value: Option<u64>) -> Result<(), PullError> {
        let bytes = &mut self.scratch.header;
        bytes[0] = op;
        let mut n = 1 + encode_uint(key, &mut bytes[1..]);
        if let Some(value) = value {
            n += encode_uint(value, &mut bytes[n..]);
        }
        self.writer.write(&bytes[..n]).map_err(PullError::Output)
    }

    pub(crate) fn end(mut self) -> Result<(), PullError> {
        for (page, mut occupied) in self.scratch.occupied.into_iter().enumerate() {
            while occupied != 0 {
                let idx = page * 64 + occupied.trailing_zeros() as usize;
                occupied &= occupied - 1;
                let (key, weight) = self.scratch.groups[idx];
                if weight != 0 {
                    let zigzag = ((weight as u64) << 1) ^ ((weight >> 63) as u64);
                    self.record(ROLLUP, key, Some(zigzag))?;
                }
            }
        }
        self.writer.write(&[END]).map_err(PullError::Output)
    }
}

fn encode_uint(mut value: u64, buf: &mut [u8]) -> usize {
    for (i, byte) in buf.iter_mut().enumerate() {
        *byte = (value & 127) as u8;
        value >>= 7;
        if value == 0 {
            return i + 1;
        }
        *byte |= 128;
    }
    unreachable!("u64 LEB128 fits in 10 bytes")
}

pub(crate) fn uint(bytes: &mut &[u8]) -> Option<u64> {
    let mut result = 0;
    for shift in (0..64).step_by(7) {
        let (byte, rest) = bytes.split_first()?;
        *bytes = rest;
        if shift == 63 && *byte > 1 {
            return None;
        }
        result |= u64::from(byte & 127) << shift;
        if byte & 128 == 0 {
            return (shift == 0 || *byte != 0).then_some(result);
        }
    }
    None
}
