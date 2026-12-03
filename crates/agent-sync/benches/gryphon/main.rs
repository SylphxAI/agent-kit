//! Release benchmark against agent_sync, not the original prototype engine.
mod fixture;

use agent_sync::{
    ACTIVE_BUFFER_BYTES, Access, Applied, AtmsPprSource, Change, Cursor, Dataset, FinalWriter,
    ForwardProof, Head, IDLE_HOT_BYTES_PER_SCOPE, Image, Materialized, Pull, PullError, Reply,
    Scope, ScopeReset, SyncService,
};
use fixture::{
    Edit, Policy, ROLLUPS, ROWS, Replay, Row, TABS, WINDOWS, allowed, full_bytes, row_width,
};
use std::{cell::Cell, hint::black_box, io, mem::size_of, time::Instant};

const DATASET: Dataset = Dataset {
    tenant: 13,
    view: 29,
};
const CAPACITY: usize = 1_024;
const MAX_EDITS: usize = 13;
const REVOCATIONS: [(usize, usize); 2] = [(200, 2), (400, 0)];

fn scope(tab: usize) -> Scope {
    Scope {
        dataset: DATASET,
        session: tab as u64 + 1,
    }
}

// Stand-in authenticated integration port: live exact-scope checks and
// generation/tombstone lookup, but not a cryptographic witness verifier.
struct Authority {
    policies: [Policy; TABS],
    generations: [u64; TABS],
}
impl Authority {
    fn new() -> Self {
        Self {
            policies: fixture::policies(),
            generations: [1; TABS],
        }
    }
    fn revoke(&mut self, tab: usize) {
        self.generations[tab] += 1;
        self.policies[tab].grants = 0;
    }
}
impl ForwardProof for Authority {
    type Proof = Scope;
    type Grant = Policy;

    fn verify(&self, proof: &Scope, requested: Scope) -> Option<Access<Policy>> {
        if *proof != requested || requested.dataset != DATASET {
            return None;
        }
        let tab = usize::try_from(requested.session.checked_sub(1)?).ok()?;
        let policy = *self.policies.get(tab)?;
        Some(Access {
            generation: self.generations[tab],
            grant: (policy.grants != 0).then_some(policy),
        })
    }

    fn can_read(&self, grant: &Policy, image: Image<'_>) -> bool {
        let [.., group, _kind, audience, label] = *image.payload else {
            return false;
        };
        image.payload.len() == 12
            && audience & grant.grants != 0
            && label <= grant.max_label
            && grant.group.is_none_or(|g| g == group)
    }
}

#[derive(Clone, Copy)]
struct Encoded {
    body: [u8; 12],
    keys: [u64; 4],
}
impl Encoded {
    fn new(row: Row) -> Self {
        Self {
            body: row.record(),
            keys: row.keys(),
        }
    }
    fn image(&self, id: usize) -> Image<'_> {
        Image {
            dataset: DATASET,
            id: id as u64,
            payload: &self.body,
            rollups: &self.keys,
        }
    }
}

#[derive(Clone, Copy)]
struct SourceEdit {
    id: usize,
    before: Option<Encoded>,
    after: Option<Encoded>,
}
impl From<Edit> for SourceEdit {
    fn from(edit: Edit) -> Self {
        Self {
            id: edit.id,
            before: edit.before.map(Encoded::new),
            after: edit.after.map(Encoded::new),
        }
    }
}

// In-memory adapter to the pinned checkpoint + latest coalesced commit. It
// retains no subscription data. The expensive bootstrap and oracle are not
// inside a timed key or inside the steady-state wire totals.
struct Source {
    rows: Vec<Option<Encoded>>,
    latest: [Option<SourceEdit>; MAX_EDITS],
    position: u64,
    calls: Cell<u64>,
}
impl Source {
    fn new(rows: Vec<Option<Encoded>>) -> Self {
        Self {
            rows,
            latest: [None; MAX_EDITS],
            position: 0,
            calls: Cell::new(0),
        }
    }
    fn commit(&mut self, edits: impl IntoIterator<Item = SourceEdit>) {
        self.latest.fill(None);
        for (i, edit) in edits.into_iter().enumerate() {
            self.latest[i] = Some(edit);
            if !self.rows.is_empty() {
                self.rows[edit.id] = edit.after;
            }
        }
        self.position += 1;
    }
    fn check(&self, dataset: Dataset) -> Result<(), PullError> {
        self.calls.set(self.calls.get() + 1);
        if dataset == DATASET {
            Ok(())
        } else {
            Err(PullError::Source)
        }
    }
}
impl AtmsPprSource for Source {
    fn head(&self, dataset: Dataset) -> Result<Head, PullError> {
        self.check(dataset)?;
        Ok(Head {
            position: self.position,
            previous: self.position.checked_sub(1),
        })
    }
    fn latest_changes(
        &self,
        dataset: Dataset,
        visit: &mut dyn FnMut(Change<'_>) -> Result<(), PullError>,
    ) -> Result<(), PullError> {
        self.check(dataset)?;
        for edit in self.latest.iter().map_while(Option::as_ref) {
            visit(Change {
                before: edit.before.as_ref().map(|r| r.image(edit.id)),
                after: edit.after.as_ref().map(|r| r.image(edit.id)),
            })?;
        }
        Ok(())
    }
    fn snapshot(
        &self,
        dataset: Dataset,
        visit: &mut dyn FnMut(Image<'_>) -> Result<(), PullError>,
    ) -> Result<(), PullError> {
        self.check(dataset)?;
        for (id, row) in self.rows.iter().enumerate() {
            if let Some(row) = row {
                visit(row.image(id))?;
            }
        }
        Ok(())
    }
}

type Service = SyncService<Authority, Source>;

struct Capture {
    body: [u8; CAPACITY],
    len: usize,
    writes: usize,
    reply: Option<Reply>,
    finished: bool,
    aborted: bool,
}
impl Capture {
    fn new() -> Self {
        Self {
            body: [0; CAPACITY],
            len: 0,
            writes: 0,
            reply: None,
            finished: false,
            aborted: false,
        }
    }
    fn clear(&mut self) {
        self.len = 0;
        self.writes = 0;
        self.reply = None;
        self.finished = false;
        self.aborted = false;
    }
    fn bytes(&self) -> &[u8] {
        &self.body[..self.len]
    }
    fn assert_denied(&self, outcome: Result<Reply, PullError>) {
        assert!(matches!(outcome, Err(PullError::Denied)));
        assert!(
            self.reply.is_none()
                && self.len == 0
                && self.writes == 0
                && !self.finished
                && !self.aborted
        );
    }
}
impl FinalWriter for Capture {
    fn begin(&mut self, reply: Reply) -> io::Result<()> {
        assert!(self.reply.replace(reply).is_none());
        Ok(())
    }
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        let end = self.len + bytes.len();
        let dst = self
            .body
            .get_mut(self.len..end)
            .ok_or(io::ErrorKind::WriteZero)?;
        dst.copy_from_slice(bytes);
        self.len = end;
        self.writes += 1;
        Ok(())
    }
    fn finish(&mut self) -> io::Result<()> {
        self.finished = true;
        Ok(())
    }
    fn abort(&mut self) {
        self.aborted = true;
    }
}

#[derive(Default)]
struct Bootstrap(Vec<u8>);
impl FinalWriter for Bootstrap {
    fn begin(&mut self, _: Reply) -> io::Result<()> {
        Ok(())
    }
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }
    fn finish(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn abort(&mut self) {
        self.0.clear();
    }
}

fn oracle_keys(row: Row) -> [usize; 4] {
    let (group, kind) = (usize::from(row.group), usize::from(row.kind));
    [
        0,
        1 + group,
        1 + fixture::GROUPS + kind,
        1 + fixture::GROUPS + 2 + group * 2 + kind,
    ]
}

fn assert_cache(cache: &Materialized, rows: &[Option<Row>], policy: Policy) {
    let mut counts = [0; ROLLUPS];
    for (id, row) in rows.iter().enumerate() {
        let visible = row.filter(|&row| allowed(policy, row));
        let expected = visible.map(Row::record);
        assert_eq!(
            cache.row(id as u64),
            expected.as_ref().map(|b| b.as_slice())
        );
        if let Some(row) = visible {
            for k in oracle_keys(row) {
                counts[k] += 1;
            }
        }
    }
    assert_eq!(cache.row_count() as u64, counts[0]);
    assert_eq!(
        cache.rollup_count(),
        counts.iter().filter(|&&c| c != 0).count()
    );
    for (k, expected) in counts.into_iter().enumerate() {
        assert_eq!(cache.rollup(k as u64), expected);
    }
}

fn read_uint(bytes: &mut &[u8]) -> u64 {
    let mut value = 0;
    for i in 0..10 {
        let b = take(bytes, 1)[0];
        assert!(i < 9 || b <= 1, "invalid u64 frame field");
        value |= u64::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            assert!(i == 0 || b != 0, "noncanonical frame field");
            return value;
        }
    }
    panic!("unterminated frame field");
}

fn take<'a>(bytes: &mut &'a [u8], n: usize) -> &'a [u8] {
    let (head, tail) = bytes.split_at(n);
    *bytes = tail;
    head
}

// Parse the physical bytes independently of Materialized and ForwardProof.
// A single unexpected row/rollup/byte fails the run, including extra framing.
fn audit_delta(
    mut body: &[u8],
    e: &[Edit],
    policy: Policy,
    sum: &mut u64,
    tmp: &mut String,
) -> usize {
    let mut diff = [0i64; ROLLUPS];
    let mut puts = 0;
    for edit in e.iter().filter(|e| e.before != e.after) {
        if let Some(row) = edit.before.filter(|&row| allowed(policy, row)) {
            assert_eq!(
                take(&mut body, 1),
                [2],
                "missing or unauthorized row operation"
            );
            assert_eq!(read_uint(&mut body), edit.id as u64);
            *sum -= row_width(edit.id, row, tmp);
            for key in oracle_keys(row) {
                diff[key] -= 1;
            }
        }
        if let Some(row) = edit.after.filter(|&row| allowed(policy, row)) {
            assert_eq!(
                take(&mut body, 1),
                [1],
                "missing or unauthorized row operation"
            );
            assert_eq!(read_uint(&mut body), edit.id as u64);
            assert_eq!(read_uint(&mut body), row.record().len() as u64);
            assert_eq!(
                take(&mut body, 12),
                row.record(),
                "unauthorized row payload"
            );
            *sum += row_width(edit.id, row, tmp);
            for key in oracle_keys(row) {
                diff[key] += 1;
            }
            puts += 1;
        }
    }
    loop {
        match take(&mut body, 1)[0] {
            0 => break,
            3 => {
                let key = usize::try_from(read_uint(&mut body)).unwrap();
                let n = read_uint(&mut body);
                let signed = (n >> 1) as i64 ^ -((n & 1) as i64);
                assert_ne!(signed, 0);
                assert_eq!(
                    std::mem::take(&mut diff[key]),
                    signed,
                    "unauthorized rollup or weight"
                );
            }
            op => panic!("unexpected or unauthorized frame opcode {op}"),
        }
    }
    assert!(body.is_empty() && diff.iter().all(|&d| d == 0));
    puts
}

fn assert_b0_snapshot(rows: &[Option<Row>], policy: Policy, bytes: u64, json: &mut String) {
    json.clear();
    json.push('[');
    for (id, row) in rows.iter().enumerate() {
        if let Some(row) = row.filter(|&r| allowed(policy, r)) {
            if json.len() > 1 {
                json.push(',');
            }
            row.write(id, json);
        }
    }
    json.push(']');
    assert_eq!(json.len() as u64, bytes);
}

fn revoke(
    service: &Service,
    client: &mut Materialized,
    window: usize,
    tab: usize,
    sink: &mut Capture,
) -> (u128, u128) {
    let prior = client.cursor().unwrap();
    let queued = Pull {
        scope: scope(tab),
        cursor: Some(prior),
    };
    let prior_calls = service.update(|_, s| s.calls.get()).unwrap();
    sink.clear();
    let start = Instant::now();
    service
        .update(|authority, _| authority.revoke(tab))
        .unwrap();
    let response = service.emit(queued, &queued.scope, sink).unwrap();
    let server_ns = start.elapsed().as_nanos();
    let applied = client.apply(response, sink.bytes()).unwrap();
    let client_ns = start.elapsed().as_nanos();
    let expected = ScopeReset {
        scope: queued.scope,
        generation: prior.generation + 1,
    };
    let mut expected_bytes = [0u8; 64];
    expected_bytes[..12].copy_from_slice(b"scope_reset");
    for (dst, x) in expected_bytes[16..48]
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip([
            DATASET.tenant,
            DATASET.view,
            queued.scope.session,
            expected.generation,
        ])
    {
        dst.copy_from_slice(&x.to_be_bytes());
    }
    let cleared = client.row_count() == 0 && client.rollup_count() == 0;
    assert_eq!(response, Reply::Reset(expected));
    assert_eq!(sink.reply, Some(response));
    assert_eq!(sink.bytes(), expected_bytes);
    assert_eq!(sink.writes, 1);
    assert!(sink.finished && !sink.aborted);
    assert_eq!(applied, Applied::Reset);
    assert!(cleared && client.cursor().is_none());
    assert_eq!(client.generation(), Some(expected.generation));
    let post_calls = service.update(|_, s| s.calls.get()).unwrap();
    assert_eq!(prior_calls, post_calls);
    println!(
        "reset window={window} tab={tab} transition_through_finish_ns={server_ns} transition_through_client_apply_ns={client_ns} writes={} bytes={} source_calls=0",
        sink.writes, sink.len
    );
    (server_ns, client_ns)
}

#[derive(Default)]
struct Wire {
    b0: u64,
    candidate: u64,
    audited_bytes: u64,
    puts: usize,
    net_zset: usize,
    retracted: usize,
    peak_body: usize,
    denied: usize,
    data: usize,
    resets: usize,
    max_reset_server_ns: u128,
    max_reset_client_ns: u128,
}

fn wire_run(seed: u64) -> Wire {
    let mut replay = Replay::new(seed);
    let mut policy = fixture::policies();
    let mut tmp = String::new();
    let mut json = String::new();
    let mut sums = std::array::from_fn::<_, TABS, _>(|tab| {
        replay
            .rows
            .iter()
            .enumerate()
            .filter_map(|(id, row)| {
                row.filter(|&r| allowed(policy[tab], r))
                    .map(|r| row_width(id, r, &mut tmp))
            })
            .sum::<u64>()
    });
    let checkpoint = replay.rows.iter().map(|r| r.map(Encoded::new)).collect();
    let service = Service::new(Authority::new(), Source::new(checkpoint));
    let mut cursors = std::array::from_fn::<_, TABS, _>(|tab| {
        Some(Cursor {
            scope: scope(tab),
            generation: 1,
            position: 0,
        })
    });
    let mut clients: [_; 2] = REVOCATIONS.map(|(_, tab)| {
        let mut writer = Bootstrap::default();
        let pull = Pull {
            scope: scope(tab),
            cursor: None,
        };
        let reply = service.emit(pull, &pull.scope, &mut writer).unwrap();
        let mut client = Materialized::new(pull.scope);
        assert_eq!(client.apply(reply, &writer.0), Ok(Applied::Data));
        assert_eq!(client.cursor(), cursors[tab]);
        assert_cache(&client, &replay.rows, policy[tab]);
        client
    });
    let mut totals = Wire::default();
    let mut sink = Capture::new();
    // Current validators hit the real NotModified path; no body and no retained
    // per-scope subscription object beyond the external authority port.
    let tag = cursors[1].unwrap();
    let idle = service
        .emit(
            Pull {
                scope: tag.scope,
                cursor: Some(tag),
            },
            &tag.scope,
            &mut sink,
        )
        .unwrap();
    assert_eq!(idle, Reply::NotModified(tag));
    assert_eq!(sink.reply, Some(idle));
    assert!(sink.finished && sink.writes == 0 && sink.len == 0 && !sink.aborted);
    for window in 0..WINDOWS {
        if let Some(i) = REVOCATIONS.iter().position(|&(w, _)| w == window) {
            let tab = REVOCATIONS[i].1;
            assert_cache(&clients[i], &replay.rows, policy[tab]);
            totals.retracted += clients[i].row_count();
            let (server_ns, client_ns) = revoke(&service, &mut clients[i], window, tab, &mut sink);
            totals.candidate += sink.len as u64;
            totals.audited_bytes += sink.len as u64;
            totals.peak_body = totals.peak_body.max(sink.len);
            totals.max_reset_server_ns = totals.max_reset_server_ns.max(server_ns);
            totals.max_reset_client_ns = totals.max_reset_client_ns.max(client_ns);
            totals.resets += 1;
            policy[tab].grants = 0;
            sums[tab] = 0;
            cursors[tab] = None;
        }
        let edits = replay.window(window);
        totals.net_zset += edits
            .iter()
            .filter(|e| e.before != e.after)
            .map(|e| usize::from(e.before.is_some()) + usize::from(e.after.is_some()))
            .sum::<usize>();
        let mut encoded = [None; MAX_EDITS];
        for (i, &edit) in edits.iter().enumerate() {
            encoded[i] = Some(SourceEdit::from(edit));
        }
        service
            .update(|_, source| {
                source.commit(encoded.into_iter().take(edits.len()).map(Option::unwrap))
            })
            .unwrap();
        for tab in 0..TABS {
            sink.clear();
            let pull = Pull {
                scope: scope(tab),
                cursor: cursors[tab],
            };
            let response = service.emit(pull, &pull.scope, &mut sink);
            if policy[tab].grants == 0 {
                sink.assert_denied(response);
                totals.denied += 1;
            } else {
                let next = Cursor {
                    scope: pull.scope,
                    generation: 1,
                    position: window as u64 + 1,
                };
                let expected = Reply::Data {
                    base: pull.cursor,
                    next,
                };
                let reply = response.unwrap();
                assert_eq!(reply, expected);
                assert_eq!(sink.reply, Some(expected));
                assert!(sink.finished && !sink.aborted);
                totals.puts +=
                    audit_delta(sink.bytes(), &edits, policy[tab], &mut sums[tab], &mut tmp);
                totals.audited_bytes += sink.len as u64;
                cursors[tab] = Some(next);
                totals.data += 1;
                if let Some(i) = REVOCATIONS.iter().position(|&(_, t)| t == tab) {
                    assert_eq!(clients[i].apply(reply, sink.bytes()), Ok(Applied::Data));
                }
            }
            totals.candidate += sink.len as u64;
            totals.peak_body = totals.peak_body.max(sink.len);
            let b0 = full_bytes(sums[tab]);
            totals.b0 += b0;
            if window % 199 == 0 || window == WINDOWS - 1 {
                assert_b0_snapshot(&replay.rows, policy[tab], b0, &mut json);
            }
        }
    }
    let published = fixture::published(seed);
    assert_eq!(replay.raw, 10_000);
    assert!(replay.actors.iter().all(|&n| n > 0));
    assert_eq!(replay.raw_zset, published.raw_zset);
    assert_eq!(totals.net_zset, published.net_zset);
    assert_eq!(totals.puts, published.puts);
    assert_eq!(totals.retracted, published.retracted);
    assert_eq!(totals.b0, published.b0);
    assert_eq!(totals.data + totals.denied, TABS * WINDOWS);
    assert_eq!(totals.resets, REVOCATIONS.len());
    println!(
        "fixture rows={ROWS} actors={} tabs={TABS} windows={WINDOWS} virtual_window_ms=50 raw={} raw_zset={} net_zset={} reset_rows_cleared={}",
        replay.actors.len(),
        replay.raw,
        replay.raw_zset,
        totals.net_zset,
        totals.retracted
    );
    totals
}

// The original timed 4,000 sorted coalesced keys (including no-ops). Use the
// exact same keys/policy schedule but publish each as its own latest commit to
// independently time 50 production pulls. This is not per-window throughput or
// the prototype's subroutine timing and charges full envelope/rollup handling.
fn fanout_run(seed: u64) -> Vec<u128> {
    let mut replay = Replay::new(seed);
    let service = Service::new(Authority::new(), Source::new(Vec::new()));
    let mut sink = Capture::new();
    let mut data = [true; TABS];
    let mut position = 0;
    let mut timings = Vec::with_capacity(WINDOWS * 5);
    for window in 0..WINDOWS {
        if let Some(&(_, tab)) = REVOCATIONS.iter().find(|&&(w, _)| w == window) {
            service.update(|a, _| a.revoke(tab)).unwrap();
            data[tab] = false;
        }
        for edit in replay.window(window) {
            service
                .update(|_, s| s.commit([SourceEdit::from(edit)]))
                .unwrap();
            let start = Instant::now();
            for (tab, authorized) in data.into_iter().enumerate() {
                sink.clear();
                let scope = scope(tab);
                let pull = Pull {
                    scope,
                    cursor: authorized.then_some(Cursor {
                        scope,
                        generation: 1,
                        position,
                    }),
                };
                let reply = service.emit(pull, &scope, &mut sink);
                // Keep physical writes observable, without decoding in the timer.
                black_box(&sink);
                if authorized {
                    assert!(matches!(reply.unwrap(), Reply::Data { base: Some(_), .. }));
                } else {
                    sink.assert_denied(reply);
                }
            }
            timings.push(start.elapsed().as_nanos());
            position += 1;
        }
    }
    assert_eq!(timings.len(), 4_000);
    timings.sort_unstable();
    timings
}

fn report_rss() {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status
            .lines()
            .filter(|l| l.starts_with("VmRSS:") || l.starts_with("VmHWM:"))
        {
            println!("process_including_harness {line}");
        }
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let first = args.next();
    // Cargo's custom bench target can also be run by `cargo test --all-targets`.
    // Only the explicit optimized benchmark invocation runs latency gates.
    if cfg!(debug_assertions) || first.is_none() {
        println!("skipped: use cargo bench --bench gryphon -- 599 (or 600)");
        return;
    }
    let seed = match first.as_deref() {
        None | Some("--bench") => 599,
        Some(seed) => seed.parse().expect("expected seed 599 or 600"),
    };
    let _ = fixture::published(seed);
    println!(
        "seed={seed} original=355f83baf86df4c88f32841240c73fbfb700b0d5 engine=agent_sync::SyncService::emit client=agent_sync::Materialized::apply"
    );
    let wire = wire_run(seed);
    let times = fanout_run(seed);
    let q = |p: usize| times[(p * times.len()).div_ceil(100) - 1];
    let peak = ACTIVE_BUFFER_BYTES
        + size_of::<Capture>()
        + 2 * size_of::<[Option<SourceEdit>; MAX_EDITS]>();
    println!(
        "active_buffer_budget_bytes={peak} engine_bytes={ACTIVE_BUFFER_BYTES} writer_bytes={} commit_staging_and_latest_bytes={} writer_max_body_bytes={} idle_hot_bytes_per_scope={} idle_body_bytes=0",
        size_of::<Capture>(),
        2 * size_of::<[Option<SourceEdit>; MAX_EDITS]>(),
        wire.peak_body,
        IDLE_HOT_BYTES_PER_SCOPE
    );
    let unauthorized = wire.candidate - wire.audited_bytes;
    println!(
        "wire_model b0_bytes={} candidate_body_bytes={} b0_over_candidate={:.9} data_pulls={} denied_pulls={} reset_frames={} payload_puts_audited={} policy_audited_body_bytes={} unauthorized_bytes={unauthorized}",
        wire.b0,
        wire.candidate,
        wire.b0 as f64 / wire.candidate as f64,
        wire.data,
        wire.denied,
        wire.resets,
        wire.puts,
        wire.audited_bytes
    );
    println!(
        "fanout_50_pulls_per_coalesced_key_ns n={} p50={} p95={} p99={} max={}",
        times.len(),
        q(50),
        q(95),
        q(99),
        times.last().unwrap()
    );
    report_rss();
    let gates = [
        ("single_64B_reset", wire.resets == 2),
        (
            "reset_lt_1ms",
            wire.max_reset_server_ns < 1_000_000 && wire.max_reset_client_ns < 1_000_000,
        ),
        ("active_buffers_lt_1MB", peak < 1_000_000),
        ("idle_hot_0B", IDLE_HOT_BYTES_PER_SCOPE == 0),
        ("policy_oracle_zero_unauthorized_bytes", unauthorized == 0),
        ("fanout_p95_lt_10us", q(95) < 10_000),
        ("modeled_wire_ge_8220x", wire.b0 >= 8_220 * wire.candidate),
    ];
    for (gate, ok) in gates {
        println!("gate {gate}={ok}");
    }
    println!(
        "limits=serial_in_process,fixture_proof_and_checkpoint_ports,no_real_source_or_cryptographic_verifier,steady_state_body_bytes_only,no_initial_or_reconnect_snapshots,no_http_tls_or_compression,active_buffer_budget_not_rss,idle_excludes_authoritative_state,nanosecond_samples_host_dependent"
    );
    if gates.into_iter().any(|(_, ok)| !ok) {
        std::process::exit(1);
    }
}
