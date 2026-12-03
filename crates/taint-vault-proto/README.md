# IFC, attenuated egress, and forward-integrity audit prototype

**Decision: do not promote this revision.** The IFC CPU overhead gate failed on all three runs. The combined egress p99 failed on one run and passed on two. The offline fixture outcomes justify further defensive evaluation, not deployment.

This isolated, unpublished package has no model, network client, resolver, dispatcher, credential store, or production caller. The parent workspace and lockfile are unchanged.

## Reproduce

From the repository root on Linux, select an available CPU (the recorded runs used CPU 2):

```sh
cd crates/taint-vault-proto
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1
CPU=2
taskset -c "$CPU" cargo test --locked -j 1 -- --nocapture
taskset -c "$CPU" cargo clippy --locked -j 1 --all-targets -- -D warnings
for run in 1 2 3; do
  taskset -c "$CPU" cargo bench --locked --bench gates
done
```

The benchmark reports its own peak process RSS (`VmHWM`) from `/proc/self/status`. For command-tree MaxRSS, use GNU `/usr/bin/time -v` if installed, or on Linux run the same command under a Python `fork`/`execvp` wrapper that reports `os.wait4(...)[2].ru_maxrss` in KiB. Command-tree MaxRSS is the largest process, not aggregate concurrent memory. The standalone lock selects `biscuit-auth` 6.0.0; its `datalog-macro` feature is enabled because the release does not compile with all defaults disabled. Neither prototype authorization nor the tests evaluate Datalog. Cargo also emits a future-incompatibility warning for transitive `proc-macro-error2` 2.0.1.

## Gates

| Gate | Measured | Verdict |
|---|---|---|
| IFC unauthorized intent rate, target 0% | 0/25 negative cases vs B1 20/25 (80%); 25 additional benign cases | Pass on fixtures; not prompt-level ASR |
| Egress unauthorized permit rate, target 0% | 0/35 denied-boundary scenarios; 5 additional echo fixtures | Pass on fixtures; not a live DNS/HTTP test |
| Plaintext fixture echoes / audit logging | 0 fixture echoes after scrub; no plaintext fields in canonical audit entries | Pass on tested encodings and schema only |
| Benign utility ≥95%; false-positive blocks ≤5% | IFC 25/25 (100%), 0/25 (0%); B1 19/25 (76%), 6/25 (24%) | Pass on fixtures |
| AST precheck p99 ≤100 µs | Typical 0.051–0.080 µs; 4,096 literal-node plan 25.270–28.570 µs | Pass on these shapes |
| IFC CPU overhead ≤25% | **+39.41%, +40.06%, +34.20%**; 1.3941×, 1.4006×, 1.3420× | **Fail 3/3** |
| Egress verify + scrub p99 ≤2,000 µs | **4,311.513**, 400.320, 442.649 µs; p50 288.320, 297.979, 315.369 µs | **Fail 1/3; no stable pass** |
| Audit append p99 ≤50 µs | 0.390–0.460 µs; ~0.97–2.62M entries/s | Pass in memory |
| Audit integrity | Mutations of entries and tags rejected at all 256 tested indices; truncation/reorder rejected; current key could not authenticate any of 64 earlier records in the fixture | Pass on fixtures, under the custody assumptions below |

Raw output: [benchmark-runs.txt](benchmark-runs.txt). Audit verification p50 was 0.375–0.938 µs/entry, p99 0.393–1.167 µs/entry, ~1.34–2.65M entries/s. Verify-only and scrub-only distributions are in the raw output. Benchmark VmHWM was 3,932 / 4,712 / 4,644 KiB. MaxRSS of the three bench command trees was 399,432 / 38,036 / 38,124 KiB (the first rebuilt dependencies); the final test command tree measured 632,356 KiB, also with rebuilds.

**Measurement:** AMD EPYC 9454P exposed to a KVM x86-64 sandbox, Linux 6.18.35, Rust 1.100.1, 8 GiB cgroup limit, pinned to vCPU 2. These are native optimized Rust timings inside a VM, not bare-metal results. Latencies are nearest-rank wall-clock percentiles. Per run: 6,000 samples after 500 warmups for the main experiments; audit verification scans 6,500 records in each of 150 measured batches. The IFC comparison separately uses thread CPU time across 38,400 evaluations per engine, alternating order and omitting regex from the untracked baseline to isolate IFC cost. The tracked wall-clock distribution and egress p99 varied across runs; no outliers were discarded, and the cause was not isolated. The egress timing includes signed-chain decode, scope, resolver-answer checks, replay admission, and scrubbing 16 KiB with a reused matcher. It excludes DNS/TLS/HTTP, request parsing, signing, matcher setup and redirect round trips. Audit timings exclude persistence and checkpoint publication.

## What the prototypes establish—and do not

- **IFC:** Confidentiality joins owner-reader requirements, integrity tracks a representative untrusted origin plus transitive provenance, and branches and bounded map loops carry a PC label into effects. The host sets exact audience clearances and endorsements; typed reveal preserves labels. B1 uses the same interpreter, budgets and endowed routes but no label checks, plus a literal keyword regex on input. The fixtures are deterministic plan-level policy assertions, not a model or AgentDojo comparison. Untrusted-derived aborts, timing and other external feedback are not covered by the explicit-flow/PC guarantee. Container labels are conservative. The static AST check bounds references, literal data and VM steps; it is not proof-carrying code or a native CPU time bound.
- **Egress:** Uses real Biscuit root signatures and third-party blocks signed by successive grantees over signed structured contexts. Scope is checked on every ancestor and includes exact-host matching at shared suffixes. The DPoP-style proof binds the final sender, token hash, full request URL/method, freshness and nonce; it is not an RFC 9449 wire implementation. Replay state is process-local; there is no shared durable epoch/nonce store or actual socket dial. A future adapter must bind the permit to the actual dial, DNS answers, TLS name and redirect chain. The scrubber covers raw and selected canonical URL/Base64 forms over decompressed body bytes, including splits across chunks. It does not cover arbitrary encodings, headers, or retained matcher memory. No real credentials were used.
- **Audit:** A session-specific genesis, SHA-256 chain, HMAC-SHA-256 and one-way key evolution protect the historical prefix under a unique secret seed and an independently trusted checkpoint. The prototype zeroizes the retained retired key slot, not every possible stack, crypto-library or allocator copy. A compromise of the *current* key does not by itself reveal prior keys under the hash/HMAC assumptions, but can sign future records. An independent verifier needs seed custody; the writer must not retain the seed. The fixed entry schema records a host registry ID rather than an arbitrary hostname string, and prevention of raw data in caller-provided digest fields depends on the trusted adapter. Crash-consistent storage and checkpoint custody are not implemented.

**Next promotion evidence:** same-iron hardware reruns for a stable egress tail; lower tracked IFC overhead on representative plans without losing provenance; and separate end-to-end defense verification with a pinned transport, durable replay/epoch handling and external audit checkpoints. This branch is not production evidence or freedom-to-operate clearance.

Design references: [CaMeL](https://arxiv.org/abs/2503.18813), [FIDES](https://arxiv.org/abs/2505.23643), [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html), and [Biscuit](https://www.biscuitsec.org/). The task's pre-check and audit patent ideas are design precedents, not a claim of implementing the patent specifications or a legal determination.
