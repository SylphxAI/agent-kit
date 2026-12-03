# Cognition and sync benchmark prototypes

**F1: PROMOTE to production-shaped evaluation. F4: KILL this implementation as a promotion candidate.** F4 ordinary fan-out and wire sizes pass, but revoking a full-access subscription fails the 1 ms budget and drives active working state above 4 MB. This branch is evidence, not deployable code. It does not change any production crate.

## Reproduce

From the repository root (Linux with procfs for RSS; CPU 2 must be available, or check available CPU IDs with `taskset -pc $$`):

~~~sh
cd prototypes/cognition-sync
export CARGO_INCREMENTAL=0
cargo test --release --locked -j 1
cargo clippy --locked -j 1 --all-targets -- -D warnings
for seed in 599 600; do
  taskset -c 2 cargo run --release --locked -j 1 -- atms-ppr "$seed"
  taskset -c 2 cargo run --release --locked -j 1 -- gryphon-delta "$seed"
done
~~~

Measured native optimized Rust on one pinned vCPU, AMD EPYC 9454P exposed by **KVM** (not verified physical bare metal), Rust 1.100.1, 8 GiB cgroup. See [host](evidence/host.txt) and the four raw logs in [evidence](evidence/). Percentiles are nearest rank; the timer is monotonic. MB/KB for gates and payloads are decimal; Linux RSS/HWM are KiB. Oracle and reference-side work is excluded from timed kernels, not from process RSS.

## F1 — bitemporal ATMS + signed changes + masked PPR

30,000 base entity/passage slots + 2,000 derived, 100,000 directed links, 200 branching worlds, 500 retroactive edits and queries per seed. The assumption log resolves valid-time intervals, as-of transaction time and inherited world overrides without deleting history. A topological worklist emits signed membership deltas. A fresh replay of the fact log and rule evaluation verifies every world after every transaction, independently of the incremental change ledger. Exact ACL masks apply to seeds, transitions and returned nodes; a separate reachability traversal checks every ranking. Derived ACLs conservatively intersect all potential premises. The fixed-size engine uses an ATMS-style DAG, not a general ATMS label minimizer or the DBSP runtime. ACT-R uses precomputed power-law activation combined with the timed 15-iteration ranking.

| Gate / metric | Seed 599 | Seed 600 | Result |
|---|---:|---:|---|
| Queries containing stale derived content | 0/500 vs B0 405/500 (81.0%) | 0/500 vs B0 398/500 (79.6%) | Pass |
| Forbidden returned nodes; forbidden-transit probes | 0/9,967; 0/120 | 0/9,876; 0/120 | Pass; B0 returned 6,742 / 7,040 denied nodes |
| Two-hop recall@20 | 960/960 vs B0 1/960 | 960/960 vs B0 0/960 | Pass on planted probes |
| All cascades p50/p95/p99 (µs) | 2.870 / 23.210 / 31.930 | 2.830 / 23.660 / 30.020 | Measured |
| Cascades with derived changes p50/p95/p99 (µs) | 20.580 / 26.360 / 50.730 | 20.571 / 28.370 / 33.840 | Measured |
| Masked PPR + activation p50/p95/p99 (ms) | 0.929079 / 1.041619 / 1.334839 | 0.898619 / 1.019448 / 1.241628 | Pass: p95 <10 ms |
| B0 flat scan p50/p95/p99 (ms) | 0.261409 / 0.305399 / 0.459109 | 0.267690 / 0.288180 / 0.376140 | B0 faster; it omits ACL, graph traversal and cascades |
| CSR allocations | 720,100 B | 720,100 B | Pass: <50 MB; plus 12,000,000 B of world snapshot buffers |
| Process final RSS / HWM (KiB) | 19,792 / 19,792 | 19,724 / 19,724 | Includes oracle |

B0 is unscoped LWW with flat seed match + recency. The planted recall pairs establish graph traversal, not real-corpus retrieval quality. Before promotion beyond the benchmark, compare to an **ACL-correct** production baseline on labeled workloads and verify against real tenancy, ingestion and persistence. The cited DBSP and HippoRAG 2 designs are inspiration, not conformance or claims of superiority over those systems.

## F4 — coalesced signed row/rollup changes, tri-state routing and cold views

10,000 mutations from 237 actor IDs across 100,000 rows, 50 logical sessions and three fixture role shapes; 800 virtual 50 ms windows (40 s, 250 inputs/s). A single writer serializes each payload to an in-process sink. It compares all 10,000 × 50 raw routing decisions and every emitted row and aggregate change against a linear predicate/oracle. Two midstream restrictions distinguish revoking a group subscription from revoking a workspace-wide subscription. Twenty independent idle views are freed and reconstructed from local checkpoint files; reconstruction may benefit from OS page cache. No wall-clock concurrency, socket/TLS overhead, reconnects or browser behavior is measured.

| Gate / metric | Seed 599 | Seed 600 | Result |
|---|---:|---:|---|
| Coalescing: inputs → signed row outputs; reduction vs uncoalesced signed outputs | 10,000 → 7,136; 56.635877% | 10,000 → 7,096; 56.428835% | Pass |
| Single NDJSON frame p50/p95/max | 21 / 100 / 100 B | 21 / 100 / 100 B | Pass: ≤250 B; **not** per-window per-tab |
| Per-tab window p50/p95/max incl. empty/revocation | 409 / 1,028 / 2,087,470 B | 402 / 1,012 / 2,086,663 B | Would fail 250 B if defined per window |
| Total serialized candidate bytes vs simulated REST B0 | 19,580,082 vs 160,978,820,718 | 19,443,336 vs 161,084,655,430 | Pass against requested full-view B0 |
| Mean KB/s/tab, candidate vs B0 | 9.790041 vs 80,489.410359 | 9.721668 vs 80,542.327715 | Uncompressed application bytes only |
| Unauthorized bytes | 0 across 80,747 audited adds | 0 across 78,836 audited adds | Pass; signed rollups/removals also checked |
| 50-tab predicate p50/p95/p99 (µs) | 0.020 / 0.030 / 0.031 | 0.020 / 0.031 / 0.060 | Linear B0: 0.080 / 0.120 / 0.150; 0.080 / 0.140 / 0.200; timer overhead is material |
| Coalesced key fan-out + encoding p50/p95/p99 (µs) | 2.600 / 4.490 / 4.660 | 2.600 / 4.550 / 7.330 | Measured |
| Group revocation | 0.134680 ms; 428 frames | 0.111250 ms; 433 frames | Pass: ≤1 ms |
| Workspace-wide revocation | **3.250136 ms; 99,913 frames** | **4.211155 ms; 99,874 frames** | **Fail: ≤1 ms** |
| Hot view alone / peak incl. send buffer and staging | 3,223,312 / **6,913,872 B** | 3,223,312 / **6,913,872 B** | **Fail: ≤4 MB** |
| Idle retained derived state | 64,466,240 → 0 B (20 views) | 64,466,240 → 0 B (20 views) | Pass; excludes backing state and OS cache |
| Cold reconstruction p50/p95/p99 (ms) | 3.769815 / 3.817085 / 4.122525 | 3.825846 / 3.939455 / 4.007125 | Measured |
| Process RSS all views → after idle eviction (KiB) | 70,940 → 7,924 | 69,588 → 6,572 | Includes fixture and process overhead |

B0 refetches an ACL-filtered full JSON row array each window (no pagination, compression or ETag); the harness tracks exact byte counts and cross-checks them against materialized snapshots. B0 is not a measurement of a deployed service. Full revocation currently scans/retracts each previously readable row and materializes ~2.09 MB of NDJSON into a string with 3,670,016 B of retained capacity. A follow-up should test a bounded, generation-scoped revocation/reset at the serialization boundary. It must prove equivalent removal of every affected row and rollup and zero post-revocation disclosure, including previously queued output. Do not waive either failed gate or infer a production network result.

### Research references

[DBSP](https://arxiv.org/abs/2203.16684), [HippoRAG 2](https://arxiv.org/abs/2502.14802), [Noria](https://www.usenix.org/conference/osdi18/presentation/gjengset), and the cited patent publications US4918621A, US6882993B1, US6763352B2 and US6091724A. Prototype results are not freedom-to-operate or patent-family determinations.
