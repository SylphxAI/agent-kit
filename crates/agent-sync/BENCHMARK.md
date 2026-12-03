# Gryphon production-engine benchmark

The optimized library passed both pinned in-process fixture runs below. This is not a production transport or adapter measurement.

## Reproduce

From the workspace root (choose an available CPU with `taskset -pc $`):

```sh
export CARGO_INCREMENTAL=0
for seed in 599 600; do
  taskset -c 2 cargo bench --locked -j 1 -p agent-sync --bench gryphon -- "$seed"
done
```

The benchmark returns status 1 when a quantitative gate fails. An oracle
mismatch also fails the run. `cargo test --all-targets` is not a benchmark run.
No credentials, services, network access, or dependencies beyond `std` are
needed. The recorded build used the optimized Cargo bench profile, Rust
`1.100.1 (20ddd0171 2026-11-25)`, Linux `6.18.35` x86_64, and CPU 2 (one
logical CPU in a container exposing an AMD EPYC 9454).

## Fixture and what is counted

- **Pinned source.** Prototype commit `355f83baf86df4c88f32841240c73fbfb700b0d5`, `src/{main,gryphon_delta}.rs` and `evidence/gryphon-delta-{599,600}.txt`.
  The benchmark ports the original generator, seeds, initial checkpoint,
  237-actor schedule, three role shapes, four grouping sets, and per-window
  edits/revocations: 100,000 rows, 50 sessions, 800 virtual 50 ms windows,
  10,000 mutations. The run asserts the original raw/signed/coalesced operation
  fingerprints, ordinary put counts, rows revoked, and exact B0 totals.
- **Production path.** `agent_sync::SyncService::update/emit` plus the production
  `FinalWriter` interface. Fixture adapters supply in-memory `AtmsPprSource`
  and trusted credentials to `ForwardProof`; they do not supply a replacement
  sync engine or link the prototype router. The two revoked clients bootstrap,
  consume deltas, and clear the real `agent_sync::Materialized` caches. The
  reset request is prepared before the authority update but emitted after it.
  Each reset must be one 64-byte write matching the independently constructed
  frame, with no source read. The oracle checks these clients' rows and all
  rollups at bootstrap and immediately before revocation, then their empty
  caches and advanced generation after reset.
- **Policy oracle.** The harness independently parses every steady-state body
  byte. The original linear per-subscriber predicate checks exact puts,
  retractions, signed rollup counts, and absence of trailing data. Revoked
  fresh pulls must be denied without calling the writer. Unauthorized bytes
  are the difference between observed and oracle-accepted steady-state body
  bytes; a semantic/framing mismatch fails immediately. This is coverage for
  the pinned policy/workload, not a proof over all policies or deployment
  integrations. A current-cursor probe separately verifies no body on
  `NotModified`.
- **Unchanged wire baseline.** B0 is a fresh, ACL-filtered full JSON row array
  for every session and every window (including 2-byte `[]` for the revoked
  views), with no ETags, pagination, or compression. Exact incremental
  byte totals are cross-checked against complete serialized arrays at the
  original six checkpoints and asserted against published totals. The
  production numerator is the sum of bytes accepted by `FinalWriter::write`
  over those windows, plus both resets; it uses the original checkpoint's
  lossless 12-byte row record inside production binary frames. Denied pulls
  contribute no body. This compares **steady-state application bodies** only:
  neither transport overhead nor bootstrap/reconnect snapshots enter the
  ratio. It is not a deployed REST or compressed-network comparison.
- **Latency.** Reset starts immediately before the permission-generation
  transition, ends at synchronous writer finish/return, and separately ends
  after production client cache application (including destruction of old
  cache). Fan-out is nearest-rank wall time over the original 4,000 sorted
  coalesced keys, including no-ops. In a separate replay, each key is offered
  as the latest commit to 50 sequential production pulls. The timer includes
  `emit`, writer capture and response-shape checks, not publication, fixture
  generation or oracle parsing. This is not the prototype's shared-router
  timing (4,490/4,550 ns p95), concurrent throughput, or window latency.
- **Peak/idle memory definition.** The gate measures a conservative typed
  **steady-state active server buffer budget**: engine-declared fixed
  rollup/header/reset buffers, the full bounded final writer object, and two
  complete fixed commit buffers (staging plus latest). It is not peak RSS,
  full stack high-water, or an allocator trace; authoritative state,
  materialized client state, test/oracle bookkeeping, and the growable
  **untimed bootstrap capture** are not part of this gate. Idle is 0 bytes of
  engine-owned hot per-scope state: the service retains no subscriber,
  cursor, queued payload, or derived view objects after a pull. This does not
  claim zero bytes for the fixture's external authority/session state, client
  caches, or transport. Process RSS/high-water is reported separately.

## Recorded release results

| Metric | Seed 599 | Seed 600 |
| --- | ---: | ---: |
| Row puts audited / unauthorized bytes | 80,747 / 0 | 78,836 / 0 |
| B0 modeled body bytes | 160,978,820,718 | 161,084,655,430 |
| Steady-state candidate body bytes | 2,803,285 | 2,781,440 |
| B0 ÷ candidate body bytes | 57,425.06× | 57,914.12× |
| Resets, bytes per reset / writes / source calls | 2 × (64 / 1 / 0) | 2 × (64 / 1 / 0) |
| Workspace-wide reset to server finish | 190 ns | 511 ns |
| Workspace-wide reset through client application | 210,897 ns | 267,222 ns |
| Active server buffers (4,216 + 1,136 + 3,120) | 8,472 B | 8,472 B |
| Engine-owned idle hot bytes per scope | 0 B | 0 B |
| p95 over 4,000 × 50 pull paths | 9,624 ns | 8,993 ns |
| Harness-inclusive VmHWM | 25,788 KiB | 25,112 KiB |

Before sparse rollup encoding and smaller inline client rows, production-path
fan-out p95 was 38,839–39,409 ns and one full reset through the client took
1,012,853 ns. The original prototype emitted approximately 100,000 tombstones
for a full reset and measured 3.25–4.21 ms / 6,913,872 B; its reset surface and
buffer accounting differ from this library. Only two revocations were sampled
per seed. The test does not measure transport, browser storage, the deployed
proof verifier, checkpoint restoration, or a contested writer lock.
