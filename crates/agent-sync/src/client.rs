use std::collections::{HashMap, HashSet};

use crate::{Cursor, Reply, Scope, ScopeReset, wire};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Applied {
    Data,
    Reset,
    Ignored,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientError {
    WrongScope,
    MissingBase,
    InvalidBody,
}

/// Cache for exactly one scope, including the generation high-water mark.
/// Apply only complete responses from the authenticated sync endpoint. Persist
/// or discard the whole cache (including its watermark) together. The caller
/// must not keep another copy of rows/rollups outside this lifecycle.
pub struct Materialized {
    scope: Scope,
    generation: Option<u64>,
    cursor: Option<Cursor>,
    content: Content,
}

const INLINE: usize = 24;

#[derive(Default)]
struct Content {
    // Avoid one allocation per small record. Reset can reclaim these two map
    // allocations directly instead of walking the rows/rollups entry by entry.
    small: HashMap<u64, (u8, [u8; INLINE])>,
    large: HashMap<u64, Box<[u8]>>,
    rollups: HashMap<u64, u64>,
}

impl Content {
    fn set(&mut self, id: u64, payload: &[u8]) {
        if payload.len() <= INLINE {
            let mut data = [0; INLINE];
            data[..payload.len()].copy_from_slice(payload);
            self.large.remove(&id);
            self.small.insert(id, (payload.len() as u8, data));
        } else {
            self.small.remove(&id);
            self.large.insert(id, payload.into());
        }
    }

    fn remove(&mut self, id: u64) {
        self.small.remove(&id);
        self.large.remove(&id);
    }
}

impl Materialized {
    pub fn new(scope: Scope) -> Self {
        Self {
            scope,
            generation: None,
            cursor: None,
            content: Content::default(),
        }
    }

    pub fn cursor(&self) -> Option<Cursor> {
        self.cursor
    }
    pub fn generation(&self) -> Option<u64> {
        self.generation
    }
    pub fn row_count(&self) -> usize {
        self.content.small.len() + self.content.large.len()
    }
    pub fn rollup_count(&self) -> usize {
        self.content.rollups.len()
    }
    pub fn row(&self, id: u64) -> Option<&[u8]> {
        self.content
            .small
            .get(&id)
            .map(|(n, bytes)| &bytes[..usize::from(*n)])
            .or_else(|| self.content.large.get(&id).map(AsRef::as_ref))
    }
    pub fn rollup(&self, key: u64) -> u64 {
        self.content.rollups.get(&key).copied().unwrap_or(0)
    }

    /// The scope and mode come from the trusted response envelope. For a delta
    /// `base` must be the ETag of the request that elicited this response, not
    /// the cache's cursor at receipt time.
    pub fn apply(&mut self, reply: Reply, body: &[u8]) -> Result<Applied, ClientError> {
        let (base, next) = match reply {
            Reply::Reset(reset) => {
                if reset.scope != self.scope {
                    return Err(ClientError::WrongScope);
                }
                if ScopeReset::decode(body) != Some(reset) {
                    return Err(ClientError::InvalidBody);
                }
                if self
                    .generation
                    .is_some_and(|generation| reset.generation <= generation)
                {
                    return Ok(Applied::Ignored);
                }
                self.content = Content::default();
                self.cursor = None;
                self.generation = Some(reset.generation);
                return Ok(Applied::Reset);
            }
            Reply::NotModified(next) => {
                if next.scope != self.scope {
                    return Err(ClientError::WrongScope);
                }
                if !body.is_empty() {
                    return Err(ClientError::InvalidBody);
                }
                // A 304 carries no data and cannot move either watermark.
                return Ok(Applied::Ignored);
            }
            Reply::Data { base, next } => (base, next),
        };
        if next.scope != self.scope || base.is_some_and(|b| b.scope != self.scope) {
            return Err(ClientError::WrongScope);
        }
        if self
            .generation
            .is_some_and(|generation| next.generation < generation)
            || self
                .cursor
                .is_some_and(|c| next.generation == c.generation && next.position <= c.position)
        {
            return Ok(Applied::Ignored);
        }
        if let Some(base) = base {
            if self.cursor != Some(base)
                || base.generation != next.generation
                || base.position >= next.position
            {
                return Err(ClientError::MissingBase);
            }
            // Validate completely before updating the existing checkpoint.
            let mut seen_rollups = HashSet::new();
            for op in (Records { body, ended: false }) {
                if let Op::Rollup(key, weight) = op?
                    && (!seen_rollups.insert(key)
                        || self.rollup(key).checked_add_signed(weight).is_none())
                {
                    return Err(ClientError::InvalidBody);
                }
            }
            install(&mut self.content, body, false)?;
        } else {
            let mut replacement = Content::default();
            install(&mut replacement, body, true)?;
            self.content = replacement;
        }
        self.generation = Some(next.generation);
        self.cursor = Some(next);
        Ok(Applied::Data)
    }
}

fn install(content: &mut Content, body: &[u8], snapshot: bool) -> Result<(), ClientError> {
    for op in (Records { body, ended: false }) {
        match op? {
            Op::Put(id, data) => content.set(id, data),
            Op::Remove(id) if !snapshot => content.remove(id),
            Op::Rollup(key, weight) => {
                if snapshot && (weight <= 0 || content.rollups.contains_key(&key)) {
                    return Err(ClientError::InvalidBody);
                }
                let value = content
                    .rollups
                    .get(&key)
                    .copied()
                    .unwrap_or(0)
                    .checked_add_signed(weight)
                    .ok_or(ClientError::InvalidBody)?;
                if value == 0 {
                    content.rollups.remove(&key);
                } else {
                    content.rollups.insert(key, value);
                }
            }
            Op::Remove(_) => return Err(ClientError::InvalidBody),
        }
    }
    Ok(())
}

enum Op<'a> {
    Put(u64, &'a [u8]),
    Remove(u64),
    Rollup(u64, i64),
}

struct Records<'a> {
    body: &'a [u8],
    ended: bool,
}

impl<'a> Iterator for Records<'a> {
    type Item = Result<Op<'a>, ClientError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.ended {
            return None;
        }
        let result = self.record();
        if !matches!(result, Some(Ok(_))) {
            self.ended = true;
        }
        result
    }
}

impl<'a> Records<'a> {
    fn record(&mut self) -> Option<Result<Op<'a>, ClientError>> {
        if self.body == [wire::END] {
            return None;
        }
        Some(self.read_op().ok_or(ClientError::InvalidBody))
    }
    fn read_op(&mut self) -> Option<Op<'a>> {
        let (op, rest) = self.body.split_first()?;
        self.body = rest;
        let id = wire::uint(&mut self.body)?;
        match *op {
            wire::PUT => {
                let n = usize::try_from(wire::uint(&mut self.body)?).ok()?;
                let (data, rest) = self.body.split_at_checked(n)?;
                self.body = rest;
                Some(Op::Put(id, data))
            }
            wire::REMOVE => Some(Op::Remove(id)),
            wire::ROLLUP => {
                let n = wire::uint(&mut self.body)?;
                let w = ((n >> 1) as i64) ^ -((n & 1) as i64);
                (w != 0).then_some(Op::Rollup(id, w))
            }
            _ => None,
        }
    }
}
