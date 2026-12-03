//! Fixture and B0 from 355f83baf86df4c88f32841240c73fbfb700b0d5:
//! prototypes/cognition-sync/src/{main,gryphon_delta}.rs. Production adapters
//! are in main.rs; neither the prototype router nor its candidate is used.

use std::{collections::BTreeMap, fmt::Write as _};

pub const ROWS: usize = 100_000;
pub const TABS: usize = 50;
pub const AGENTS: usize = 237;
pub const GROUPS: usize = 32;
pub const ROLLUPS: usize = 1 + GROUPS + 2 + 2 * GROUPS;
pub const WINDOWS: usize = 800;

pub struct Rng(pub u64);
impl Rng {
    fn pick(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Row {
    pub payload: u64,
    pub group: u8,
    pub kind: u8,
    pub audience: u8,
    pub label: u8,
}

impl Row {
    pub fn keys(self) -> [u64; 4] {
        let kind = u64::from(self.kind);
        let group = u64::from(self.group);
        let groups = GROUPS as u64;
        [
            0,
            1 + group,
            1 + groups + kind,
            1 + groups + 2 + 2 * group + kind,
        ]
    }

    pub fn write(self, id: usize, out: &mut String) {
        write!(
            out,
            r#"{{"id":{id},"payload":"{:016x}","group":{},"kind":{},"audience":{},"label":{}}}"#,
            self.payload, self.group, self.kind, self.audience, self.label
        )
        .unwrap();
    }

    // Original checkpoint's lossless 12-byte record, used as the new row body.
    pub fn record(self) -> [u8; 12] {
        let mut bytes = [0; 12];
        bytes[..8].copy_from_slice(&self.payload.to_le_bytes());
        bytes[8..].copy_from_slice(&[self.group, self.kind, self.audience, self.label]);
        bytes
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub grants: u8,
    pub group: Option<u8>,
    pub max_label: u8,
}

pub fn policies() -> [Policy; TABS] {
    std::array::from_fn(|tab| match tab % 3 {
        0 => Policy {
            grants: 7,
            group: None,
            max_label: 3,
        },
        1 => Policy {
            grants: 2,
            group: None,
            max_label: 2,
        },
        _ => Policy {
            grants: 4,
            group: Some((tab % GROUPS) as u8),
            max_label: 0,
        },
    })
}

// Original independent per-subscriber predicate; not used by ForwardProof.
pub fn allowed(p: Policy, row: Row) -> bool {
    (0..3).any(|i| (row.audience >> i) % 2 == 1 && (p.grants >> i) % 2 == 1)
        && row.label <= p.max_label
        && p.group.is_none_or(|group| group == row.group)
}

pub fn random_row(rng: &mut Rng) -> Row {
    Row {
        payload: (rng.pick(1 << 24) as u64) << 32 | rng.pick(1 << 28) as u64,
        group: rng.pick(GROUPS) as u8,
        kind: rng.pick(2) as u8,
        audience: (rng.pick(7) + 1) as u8,
        label: rng.pick(4) as u8,
    }
}

#[derive(Clone, Copy)]
pub struct Edit {
    pub id: usize,
    pub before: Option<Row>,
    pub after: Option<Row>,
}

pub struct Replay {
    pub rows: Vec<Option<Row>>,
    rng: Rng,
    pub raw: usize,
    pub raw_zset: usize,
    pub actors: [usize; AGENTS],
}

impl Replay {
    pub fn new(seed: u64) -> Self {
        let mut rng = Rng(seed);
        let rows = (0..ROWS).map(|_| Some(random_row(&mut rng))).collect();
        Self {
            rows,
            rng,
            raw: 0,
            raw_zset: 0,
            actors: [0; AGENTS],
        }
    }

    pub fn window(&mut self, window: usize) -> Vec<Edit> {
        let group = self.rng.pick(ROWS);
        let mut original = BTreeMap::new();
        for m in 0..(12 + window % 2) {
            let actor = (self.raw * 31 + 1) % AGENTS;
            self.actors[actor] += 1;
            let id = if m % 4 < 3 {
                (group + actor % 2) % ROWS
            } else {
                self.rng.pick(ROWS)
            };
            let prev = self.rows[id];
            original.entry(id).or_insert(prev);
            let next = match self.rng.pick(10) {
                0 => None,
                1 => prev,
                _ => Some(random_row(&mut self.rng)),
            };
            if prev != next {
                self.raw_zset += usize::from(prev.is_some()) + usize::from(next.is_some());
            }
            self.rows[id] = next;
            self.raw += 1;
        }
        // Same sorted net IDs as the original folded window, including no-ops.
        original
            .into_iter()
            .map(|(id, before)| Edit {
                id,
                before,
                after: self.rows[id],
            })
            .collect()
    }
}

pub fn row_width(id: usize, row: Row, buf: &mut String) -> u64 {
    buf.clear();
    row.write(id, buf);
    (buf.len() + 1) as u64 // includes one separator per row
}

pub fn full_bytes(sum: u64) -> u64 {
    if sum == 0 { 2 } else { sum + 1 }
}

#[derive(Clone, Copy)]
pub struct Published {
    pub b0: u64,
    pub raw_zset: usize,
    pub net_zset: usize,
    pub puts: usize,
    pub retracted: usize,
}

pub fn published(seed: u64) -> Published {
    match seed {
        599 => Published {
            b0: 160_978_820_718,
            raw_zset: 16_456,
            net_zset: 7_136,
            puts: 80_747,
            retracted: 100_236,
        },
        600 => Published {
            b0: 161_084_655_430,
            raw_zset: 16_286,
            net_zset: 7_096,
            puts: 78_836,
            retracted: 100_202,
        },
        _ => panic!("expected a pinned seed: 599 or 600"),
    }
}
