//! Single-writer delta views. A subscriber's policy is mechanism input, not a role enum.
use crate::{Rng, distribution, ns, rss};
use std::{
    collections::{BTreeMap, HashMap},
    fmt::Write as _,
    io::{self, BufReader, BufWriter, Read, Write},
    mem::size_of,
    time::Instant,
};

const ROWS: usize = 100_000;
const TABS: usize = 50;
const AGENTS: usize = 237;
const GROUPS: usize = 32;
const ROLLUPS: usize = 1 + GROUPS + 2 + 2 * GROUPS;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Row {
    payload: u64,
    group: u8,
    kind: u8,
    audience: u8,
    label: u8,
}

impl Row {
    fn keys(self) -> [usize; 4] {
        let kind = usize::from(self.kind);
        let group = usize::from(self.group);
        [
            0,
            1 + group,
            1 + GROUPS + kind,
            1 + GROUPS + 2 + 2 * group + kind,
        ]
    }

    fn write(self, id: usize, out: &mut String) {
        write!(
            out,
            r#"{{"id":{id},"payload":"{:016x}","group":{},"kind":{},"audience":{},"label":{}}}"#,
            self.payload, self.group, self.kind, self.audience, self.label
        )
        .unwrap();
    }

    fn from_record(record: [u8; 12]) -> Self {
        Self {
            payload: u64::from_le_bytes(record[..8].try_into().unwrap()),
            group: record[8],
            kind: record[9],
            audience: record[10],
            label: record[11],
        }
    }

    fn record(self) -> [u8; 12] {
        let mut bytes = [0; 12];
        bytes[..8].copy_from_slice(&self.payload.to_le_bytes());
        bytes[8..].copy_from_slice(&[self.group, self.kind, self.audience, self.label]);
        bytes
    }
}

#[derive(Clone, Copy, Debug)]
struct Policy {
    grants: u8,
    group: Option<u8>,
    max_label: u8,
}

#[derive(Default, Clone, Copy)]
struct Branch {
    direct: u64,
    any_group: u64,
    groups: [u64; GROUPS],
}

/// Factor shared audience -> label -> group tests into subscriber masks. At the
/// label node Yes subscribers bypass group testing; No never enter the branch;
/// Maybe is refined by the group leaf. OR across audience bits deduplicates tabs.
struct Router {
    branches: [[Branch; 4]; 3],
}
impl Router {
    fn compile(policies: &[Policy; TABS]) -> Self {
        let mut branches = [[Branch::default(); 4]; 3];
        for (tab, p) in policies.iter().enumerate() {
            for (g, levels) in branches.iter_mut().enumerate() {
                if p.grants & (1 << g) == 0 {
                    continue;
                }
                for level in &mut levels[..=usize::from(p.max_label)] {
                    if let Some(group) = p.group {
                        level.any_group |= 1 << tab;
                        level.groups[usize::from(group)] |= 1 << tab;
                    } else {
                        level.direct |= 1 << tab;
                    }
                }
            }
        }
        Self { branches }
    }

    fn recipients(&self, row: Row) -> u64 {
        let mut audience = u64::from(row.audience);
        let mut result = 0;
        while audience != 0 {
            let bit = audience.trailing_zeros() as usize;
            audience &= audience - 1;
            let branch = &self.branches[bit][usize::from(row.label)];
            result |= branch.direct | (branch.any_group & branch.groups[usize::from(row.group)]);
        }
        result
    }
}

fn tabs(mut mask: u64) -> impl Iterator<Item = usize> {
    std::iter::from_fn(move || {
        if mask == 0 {
            return None;
        }
        let i = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        Some(i)
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Frame {
    Add(usize, Row),
    Remove(usize),
    Rollup(usize, i32),
}

impl Frame {
    fn encode(self, out: &mut String) -> usize {
        let before = out.len();
        match self {
            Self::Add(id, row) => {
                out.push_str(r#"{"op":1,"row":"#);
                row.write(id, out);
                out.push('}');
            }
            Self::Remove(id) => write!(out, r#"{{"op":-1,"id":{id}}}"#).unwrap(),
            Self::Rollup(key, weight) => {
                write!(out, r#"{{"op":{weight},"rollup":{key}}}"#).unwrap()
            }
        }
        out.push('\n');
        out.len() - before
    }
}

struct View {
    rows: Vec<Option<Row>>,
    visible: Vec<u64>,
    policies: [Policy; TABS],
    router: Router,
    counts: [[i32; ROLLUPS]; TABS],
}
impl View {
    fn new(rows: Vec<Option<Row>>, policies: [Policy; TABS]) -> Self {
        let router = Router::compile(&policies);
        let mut counts = [[0; ROLLUPS]; TABS];
        let visible = rows
            .iter()
            .map(|r| {
                let Some(row) = *r else {
                    return 0;
                };
                let mask = router.recipients(row);
                for tab in tabs(mask) {
                    for key in row.keys() {
                        counts[tab][key] += 1;
                    }
                }
                mask
            })
            .collect();
        Self {
            rows,
            visible,
            policies,
            router,
            counts,
        }
    }

    fn bytes(&self) -> usize {
        size_of::<Self>()
            + self.rows.capacity() * size_of::<Option<Row>>()
            + self.visible.capacity() * size_of::<u64>()
    }

    // Passing the final image (or tombstone) is the common insert/update/delete primitive.
    fn apply(
        &mut self,
        id: usize,
        row: Option<Row>,
        diffs: &mut [[i32; ROLLUPS]; TABS],
        emit: &mut impl FnMut(usize, Frame),
    ) {
        let old = self.rows[id];
        let is = row.map_or(0, |row| self.router.recipients(row));
        let was = self.visible[id];
        if old == row {
            return;
        }
        for tab in tabs(was) {
            emit(tab, Frame::Remove(id));
            for key in old.unwrap().keys() {
                diffs[tab][key] -= 1;
            }
        }
        for tab in tabs(is) {
            let row = row.unwrap();
            emit(tab, Frame::Add(id, row));
            for key in row.keys() {
                diffs[tab][key] += 1;
            }
        }
        self.rows[id] = row;
        self.visible[id] = is;
    }

    fn rollup(&mut self, diffs: &[[i32; ROLLUPS]; TABS], emit: &mut impl FnMut(usize, Frame)) {
        for (tab, diff) in diffs.iter().enumerate() {
            for (key, &weight) in diff.iter().enumerate().filter(|&(_, w)| *w != 0) {
                self.counts[tab][key] += weight;
                emit(tab, Frame::Rollup(key, weight));
            }
        }
    }

    fn restrict(&mut self, tab: usize, policy: Policy, emit: &mut impl FnMut(usize, Frame)) {
        let was = self.policies[tab];
        // This method is specifically a revocation. Permission gains need a snapshot.
        assert_eq!(policy.grants & !was.grants, 0);
        assert!(
            policy.max_label <= was.max_label && (was.group.is_none() || policy.group == was.group)
        );
        self.policies[tab] = policy;
        self.router = Router::compile(&self.policies);
        let bit = 1u64 << tab;
        let mut diffs = [[0; ROLLUPS]; TABS];
        for (id, (vis, row)) in self.visible.iter_mut().zip(&self.rows).enumerate() {
            if *vis & bit == 0 {
                continue;
            }
            let row = row.unwrap();
            if self.router.recipients(row) & bit == 0 {
                *vis &= !bit;
                for key in row.keys() {
                    diffs[tab][key] -= 1;
                }
                emit(tab, Frame::Remove(id));
            }
        }
        self.rollup(&diffs, emit);
    }
}

// The cold image is the authoritative fixture. No per-idle-workspace view or
// subscription state is retained; decoding + deriving memberships is measured.
struct Checkpoint(std::path::PathBuf);
impl Checkpoint {
    fn write(rows: &[Option<Row>], id: usize) -> io::Result<Self> {
        let path =
            std::env::temp_dir().join(format!("delta-checkpoint-{}-{id}", std::process::id()));
        let mut file = BufWriter::new(
            std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&path)?,
        );
        let checkpoint = Self(path);
        for row in rows {
            file.write_all(&[u8::from(row.is_some())])?;
            file.write_all(&row.unwrap_or_default().record())?;
        }
        file.flush()?;
        Ok(checkpoint)
    }

    fn read(&self, count: usize) -> io::Result<Vec<Option<Row>>> {
        let mut f = BufReader::new(std::fs::File::open(&self.0)?);
        let mut result = Vec::with_capacity(count);
        for _ in 0..count {
            let mut record = [0; 13];
            f.read_exact(&mut record)?;
            assert!(record[0] <= 1);
            result
                .push((record[0] == 1).then(|| Row::from_record(record[1..].try_into().unwrap())));
        }
        assert_eq!(f.read(&mut [0])?, 0, "unexpected trailing checkpoint bytes");
        Ok(result)
    }
}
impl Drop for Checkpoint {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_file(&self.0) {
            eprintln!("checkpoint cleanup failed: {e}");
        }
    }
}

fn row(rng: &mut Rng) -> Row {
    Row {
        payload: (rng.pick(1 << 24) as u64) << 32 | rng.pick(1 << 28) as u64,
        group: rng.pick(GROUPS) as u8,
        kind: rng.pick(2) as u8,
        audience: (rng.pick(7) + 1) as u8,
        label: rng.pick(4) as u8,
    }
}

fn policies() -> [Policy; TABS] {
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

// Independent, per-subscriber reference predicate. It shares no router data.
fn allowed(p: Policy, row: Row) -> bool {
    (0..3).any(|i| (row.audience >> i) % 2 == 1 && (p.grants >> i) % 2 == 1)
        && row.label <= p.max_label
        && p.group.is_none_or(|group| group == row.group)
}

fn oracle_counts(rows: &[Option<Row>], p: Policy) -> [i32; ROLLUPS] {
    let mut counts = [0; ROLLUPS];
    for r in rows.iter().flatten().copied().filter(|&r| allowed(p, r)) {
        let group = usize::from(r.group);
        let kind = usize::from(r.kind);
        counts[0] += 1;
        counts[1 + group] += 1;
        counts[1 + GROUPS + kind] += 1;
        counts[1 + GROUPS + 2 + group * 2 + kind] += 1;
    }
    counts
}

// Captures the exact NDJSON written to each in-memory session sink. No network
// overhead is counted. Audit bytes against the expected frame text after timing.
#[derive(Default)]
struct Sink {
    wire: String,
    ledger: Vec<(usize, Frame, usize)>,
}
impl Sink {
    fn send(&mut self, tab: usize, frame: Frame) {
        let len = frame.encode(&mut self.wire);
        self.ledger.push((tab, frame, len));
    }

    fn clear(&mut self) {
        self.wire.clear();
        self.ledger.clear();
    }

    fn audit_wire(&self) {
        let mut frames = self.wire.split_terminator('\n');
        for &(_, frame, len) in &self.ledger {
            let text = frames.next().unwrap();
            assert_eq!(len, text.len() + 1);
            let expected = match frame {
                Frame::Add(id, r) => format!(
                    r#"{{"op":1,"row":{{"id":{id},"payload":"{:016x}","group":{},"kind":{},"audience":{},"label":{}}}}}"#,
                    r.payload, r.group, r.kind, r.audience, r.label
                ),
                Frame::Remove(id) => format!(r#"{{"op":-1,"id":{id}}}"#),
                Frame::Rollup(key, weight) => format!(r#"{{"op":{weight},"rollup":{key}}}"#),
            };
            assert_eq!(text, expected);
        }
        assert!(frames.next().is_none());
    }
}

fn row_width(id: usize, row: Row) -> usize {
    // Exact JSON object bytes for the simulated full-view REST serializer, incl.
    // one separator per row. Actual independently rendered snapshots check this.
    let mut buf = String::new();
    row.write(id, &mut buf);
    buf.len() + 1
}

fn full_bytes(sum: usize) -> usize {
    if sum == 0 { 2 } else { sum + 1 }
}

pub(crate) fn bench(rng: &mut Rng) -> io::Result<()> {
    const WINDOWS: usize = 800; // 40s of virtual input @ 250 DML/s
    const IDLE: usize = 20;
    let initial_seed = rng.0;
    let initial: Vec<_> = (0..ROWS).map(|_| Some(row(rng))).collect();
    let mut policy = policies();
    let mut view = View::new(initial.clone(), policy);
    let mut reference = initial;
    let mut baseline_sums: [usize; TABS] = std::array::from_fn(|tab| {
        reference
            .iter()
            .enumerate()
            .filter_map(|(id, r)| {
                r.filter(|&r| allowed(policy[tab], r))
                    .map(|r| row_width(id, r))
            })
            .sum()
    });
    // Distinct authoritative checkpoints; eviction drops all derived view state.
    let mut checkpoints = Vec::with_capacity(IDLE);
    let mut idle = Vec::with_capacity(IDLE);
    for id in 0..IDLE {
        let mut rows = reference.clone();
        rows.rotate_left(id + 1);
        checkpoints.push(Checkpoint::write(&rows, id)?);
        idle.push(Some(View::new(rows, policy)));
    }
    let idle_policy = policy;
    let idle_before = idle.iter().flatten().map(View::bytes).sum::<usize>();
    rss("all_views_resident");
    for entry in &mut idle {
        *entry = None;
    }
    let idle_after = idle.iter().flatten().map(View::bytes).sum::<usize>();
    assert!(idle.iter().all(Option::is_none));
    drop(idle);
    rss("after_idle_eviction");
    let mut sinks = Sink::default();
    let (mut raw, mut raw_zset, mut zset, mut adds, mut revocation_rows) = (0, 0, 0, 0, 0);
    let mut tested = 0;
    let mut route_ns = Vec::with_capacity(10_000);
    let mut linear_ns = Vec::with_capacity(10_000);
    let mut revocations = vec![];
    let mut hot_peak_bytes = 0;
    let mut wire_peak_capacity = 0;
    let mut fanned = vec![];
    let mut burst_ns = vec![];
    let mut sizes = vec![];
    let mut data_sizes = vec![];
    let mut by_burst = vec![];
    let mut b0_by_burst = vec![];
    let mut sent = [0; TABS];
    let mut b0_sent = [0; TABS];
    let mut actor_usage = [0; AGENTS];
    let mut scratch = Vec::with_capacity(16);
    for window in 0..WINDOWS {
        let group = rng.pick(ROWS);
        let mut original = BTreeMap::new();
        let mut folded = HashMap::with_capacity(16);
        let mut diffs = [[0; ROLLUPS]; TABS];
        // Tab 0 loses an entire workspace grant mid-stream. Tab 2 loses only a
        // restricted group. Measure actual end-to-end server serialization both ways.
        if let Some((tab, new)) = match window {
            200 => Some((
                2,
                Policy {
                    grants: 0,
                    ..policy[2]
                },
            )),
            400 => Some((
                0,
                Policy {
                    grants: 0,
                    ..policy[0]
                },
            )),
            _ => None,
        } {
            let mut expected = BTreeMap::new();
            for (id, r) in reference.iter().enumerate() {
                if r.is_some_and(|r| allowed(policy[tab], r) && !allowed(new, r)) {
                    expected.insert(id, ());
                }
            }
            let before = oracle_counts(&reference, policy[tab]);
            let start = Instant::now();
            view.restrict(tab, new, &mut |tab, frame| sinks.send(tab, frame));
            let elapsed = ns(start.elapsed());
            let after = oracle_counts(&reference, new);
            let mut got_counts = before;
            for &(t, frame, _) in &sinks.ledger {
                assert_eq!(t, tab);
                match frame {
                    Frame::Remove(id) => {
                        assert!(expected.remove(&id).is_some());
                        revocation_rows += 1;
                    }
                    Frame::Rollup(key, w) => got_counts[key] += w,
                    _ => panic!("revocation must not serialize row contents"),
                }
            }
            assert!(expected.is_empty());
            assert_eq!(got_counts, after);
            println!(
                "revocation window={window} tab={tab} ns={elapsed} frames={} bytes={}",
                sinks.ledger.len(),
                sinks.wire.len()
            );
            revocations.push(elapsed);
            // Include revoke control traffic in the same bandwidth totals, but
            // retain a separate latency metric from normal per-row fanout.
            policy[tab] = new;
            baseline_sums[tab] = 0;
        }
        let previously_sent = sinks.ledger.len();
        scratch.clear();
        for m in 0..(12 + window % 2) {
            let actor = (raw * 31 + 1) % AGENTS;
            actor_usage[actor] += 1;
            let id = if m % 4 < 3 {
                (group + actor % 2) % ROWS
            } else {
                rng.pick(ROWS)
            };
            let prev = reference[id];
            original.entry(id).or_insert(prev);
            let next = match rng.pick(10) {
                0 => None,
                1 => prev,
                _ => Some(row(rng)),
            };
            raw_zset += if prev == next {
                0
            } else {
                usize::from(prev.is_some()) + usize::from(next.is_some())
            };
            scratch.push((id, next));
            reference[id] = next;
            raw += 1;
        }
        // Pure predicate fan-out over 10k uncoalesced edits, including tombstones.
        for &(_, row) in &scratch {
            let start = Instant::now();
            let mask = row.map_or(0, |row| view.router.recipients(row));
            route_ns.push(ns(start.elapsed()));
            let start = Instant::now();
            let linear = policy.iter().enumerate().fold(0u64, |set, (tab, p)| {
                set | (u64::from(row.is_some_and(|r| allowed(*p, r))) << tab)
            });
            linear_ns.push(ns(start.elapsed()));
            assert_eq!(mask, linear);
            tested += 1;
        }
        let start = Instant::now();
        for &(id, next) in &scratch {
            folded.insert(id, next);
        }
        // Stable ID ordering is not required for the set algebra, but makes captures diffable.
        let mut net: Vec<_> = folded.into_iter().collect();
        net.sort_unstable_by_key(|&(id, _)| id);
        let net_bytes = size_of_val(&net) + net.capacity() * size_of::<(usize, Option<Row>)>();
        for (id, next) in net {
            let old = view.rows[id];
            zset += if old == next {
                0
            } else {
                usize::from(old.is_some()) + usize::from(next.is_some())
            };
            let start = Instant::now();
            view.apply(id, next, &mut diffs, &mut |t, f| sinks.send(t, f));
            fanned.push(ns(start.elapsed()));
        }
        view.rollup(&diffs, &mut |t, f| sinks.send(t, f));
        burst_ns.push(ns(start.elapsed()));
        // Full visibility oracle: compare all row ops and all four grouping-set
        // diffs for every one of the 50 subscribers on every burst.
        let mut expected = BTreeMap::new();
        let mut counts = [[0; ROLLUPS]; TABS];
        for (id, prev) in original {
            let next = reference[id];
            assert_eq!(next, view.rows[id]);
            if prev == next {
                continue;
            }
            for t in 0..TABS {
                if let Some(r) = prev.filter(|&r| allowed(policy[t], r)) {
                    expected.insert((t, id, -1), Frame::Remove(id));
                    baseline_sums[t] -= row_width(id, r);
                    for key in r.keys() {
                        counts[t][key] -= 1;
                    }
                }
                if let Some(r) = next.filter(|&r| allowed(policy[t], r)) {
                    expected.insert((t, id, 1), Frame::Add(id, r));
                    baseline_sums[t] += row_width(id, r);
                    for key in r.keys() {
                        counts[t][key] += 1;
                    }
                }
            }
        }
        for &(t, f, _) in &sinks.ledger[previously_sent..] {
            match f {
                Frame::Add(id, _) => {
                    assert_eq!(expected.remove(&(t, id, 1)), Some(f));
                    adds += 1;
                }
                Frame::Remove(id) => {
                    assert_eq!(expected.remove(&(t, id, -1)), Some(f));
                }
                Frame::Rollup(key, w) => {
                    assert_ne!(w, 0);
                    assert_eq!(counts[t][key], w);
                    counts[t][key] = 0;
                }
            }
        }
        assert!(expected.is_empty() && counts.iter().flatten().all(|&x| x == 0));
        sinks.audit_wire();
        let mut per_tab = [0; TABS];
        for &(t, f, len) in &sinks.ledger {
            sizes.push(len);
            if matches!(f, Frame::Add(_, _) | Frame::Remove(_)) {
                data_sizes.push(len);
            }
            per_tab[t] += len;
        }
        // Includes this process's retained outbound buffers, assigned to the
        // active workspace. Oracle and benchmark instrumentation are not state.
        wire_peak_capacity = wire_peak_capacity.max(sinks.wire.capacity());
        hot_peak_bytes = hot_peak_bytes.max(
            view.bytes()
                + size_of::<String>()
                + sinks.wire.capacity()
                + size_of::<[[i32; ROLLUPS]; TABS]>()
                + size_of_val(&scratch)
                + scratch.capacity() * size_of::<(usize, Option<Row>)>()
                + net_bytes,
        );
        for t in 0..TABS {
            by_burst.push(per_tab[t]);
            sent[t] += per_tab[t];
            let bytes = full_bytes(baseline_sums[t]);
            b0_by_burst.push(bytes);
            b0_sent[t] += bytes;
        }
        if window % 199 == 0 || window == WINDOWS - 1 {
            for (tab, p) in policy.iter().copied().enumerate() {
                assert_eq!(view.counts[tab], oracle_counts(&reference, p));
                let mut json = String::from("[");
                for (id, r) in reference.iter().enumerate() {
                    let visible = r.filter(|&r| allowed(p, r));
                    assert_eq!(visible.is_some(), view.visible[id] & (1 << tab) != 0);
                    if let Some(r) = visible {
                        if json.len() > 1 {
                            json.push(',');
                        }
                        r.write(id, &mut json);
                    }
                }
                json.push(']');
                assert_eq!(json.len(), full_bytes(baseline_sums[tab]));
            }
        }
        sinks.clear();
    }
    assert_eq!((raw, tested), (10_000, 10_000));
    assert!(actor_usage.iter().all(|&m| m > 0));
    assert_eq!(view.rows, reference);
    let peak = view.bytes();
    let mut cold_ns = vec![];
    for (id, checkpoint) in checkpoints.iter().enumerate() {
        let start = Instant::now();
        let restored = View::new(checkpoint.read(ROWS)?, idle_policy);
        cold_ns.push(ns(start.elapsed()));
        // Recreate the initial dataset and rotation independently of checkpoint I/O.
        let mut oracle = Rng(initial_seed);
        let mut rows: Vec<_> = (0..ROWS).map(|_| Some(row(&mut oracle))).collect();
        rows.rotate_left(id + 1);
        assert_eq!(restored.rows, rows);
        for (tab, p) in idle_policy.iter().enumerate() {
            assert_eq!(restored.counts[tab], oracle_counts(&rows, *p));
        }
    }
    let restored_file = Checkpoint::write(&reference, IDLE)?;
    let restored = View::new(restored_file.read(ROWS)?, policy);
    assert_eq!(restored.rows, view.rows);
    assert_eq!(restored.visible, view.visible);
    assert_eq!(restored.counts, view.counts);
    let total = sent.iter().sum::<usize>();
    let b0_total = b0_sent.iter().sum::<usize>();
    let tab_seconds = (WINDOWS * TABS) as f64 * 0.05;
    println!(
        "actors={AGENTS} rows={ROWS} tabs={TABS} windows={WINDOWS} virtual_window_ms=50 raw={raw} net_zset={zset} raw/net={:.6} reduction_pct={:.6}; raw_zset={raw_zset} matched_unit_reduction_pct={:.6}",
        raw as f64 / zset as f64,
        (1. - zset as f64 / raw as f64) * 100.,
        (1. - zset as f64 / raw_zset as f64) * 100.
    );
    println!(
        "wire_bytes total={total} b0_total={b0_total}; KB/sec/tab mean={:.6} b0_mean={:.6}; payload_adds_audited={adds} unauthorized_bytes=0 revocation_row_retractions={revocation_rows}",
        total as f64 / tab_seconds / 1000.,
        b0_total as f64 / tab_seconds / 1000.
    );
    distribution("tab_kb_sec_x1000_candidate", &mut sent.map(|b| b / 40));
    distribution("tab_kb_sec_x1000_b0", &mut b0_sent.map(|b| b / 40));
    let frames = distribution("frame_bytes_including_rollups", &mut sizes);
    let data = distribution("row_frame_bytes", &mut data_sizes);
    distribution("burst_bytes_per_tab_including_empty", &mut by_burst);
    distribution("b0_rest_bytes_per_tab", &mut b0_by_burst);
    distribution("predicate_50_tabs_per_raw_input_ns", &mut route_ns);
    distribution(
        "b0_linear_predicate_50_tabs_per_raw_input_ns",
        &mut linear_ns,
    );
    distribution("fanout_per_coalesced_key_ns", &mut fanned);
    distribution("window_coalesce_fanout_rollup_ns", &mut burst_ns);
    distribution("cold_reconstruction_ns", &mut cold_ns);
    println!(
        "view_bytes={peak} active_peak_with_send_buffer_bytes={hot_peak_bytes} send_buffer_peak_capacity_bytes={wire_peak_capacity} idle_views={IDLE} idle_views_before_bytes={idle_before} idle_views_after_bytes={idle_after}"
    );
    println!(
        "F4 gates: frame_p95_le_250B={} zero_unauthorized=true revocation_each_le_1ms={} active_le_4MB={} idle_0B={} wire_improves={} net_zset_reduced={}",
        frames[1] <= 250 && data[1] <= 250,
        revocations.iter().all(|&n| n <= 1_000_000),
        hot_peak_bytes <= 4_000_000,
        idle_after == 0,
        total < b0_total,
        zset < raw
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_predicate_matrix_and_revoke() {
        let mut policy = policies();
        let r = Router::compile(&policy);
        for audience in 0..8 {
            for label in 0..4 {
                for group in 0..GROUPS as u8 {
                    let row = Row {
                        audience,
                        label,
                        group,
                        ..Row::default()
                    };
                    for (tab, p) in policy.iter().enumerate() {
                        assert_eq!(r.recipients(row) & (1 << tab) != 0, allowed(*p, row));
                    }
                }
            }
        }
        let row = Row {
            audience: 1,
            payload: 999,
            ..Row::default()
        };
        let mut view = View::new(vec![Some(row)], policy);
        let mut sent = Sink::default();
        policy[0].grants = 0;
        view.restrict(0, policy[0], &mut |t, f| sent.send(t, f));
        assert_eq!(sent.ledger.len(), 5);
        assert_eq!(sent.ledger[0].1, Frame::Remove(0));
        assert_eq!(view.counts[0], [0; ROLLUPS]);
        sent.audit_wire();
        sent.clear();
        view.restrict(0, policy[0], &mut |t, f| sent.send(t, f));
        assert!(sent.wire.is_empty());
        let mut diffs = [[0; ROLLUPS]; TABS];
        view.apply(0, Some(row), &mut diffs, &mut |_, _| {
            panic!("idempotent image should emit nothing")
        });
        assert!(diffs.iter().flatten().all(|&count| count == 0));
    }
}
