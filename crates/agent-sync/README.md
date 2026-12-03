# agent-sync

Generation-scoped permission-filtered pull for rows and rollups, independent of
HTTP, storage and cryptography.

- The host authenticates the exact tenant, view and session through
  `ForwardProof`. Every effective grant change advances a durable generation.
  The wire ETag is only a cache validator, never authority.
- A stale generation receives a single 64 B reset. The client clears the
  entire view and advances its generation before accepting further deltas.
  A fresh authenticated pull is required for a replacement snapshot.
- The source delivers a stable checkpoint and its latest coalesced commit
  through `AtmsPprSource`. This crate neither pushes speculative data nor
  implements the proof verifier, graph, or incremental view store.
- Keep authority transitions, source reads and final writer admission under
  one fence. Do not retain evaluated bytes for later emission. Abort partial
  replies and apply only complete, authenticated responses. Data accepted by
  a transport before revocation cannot be recalled.

See [reproducible benchmarks](BENCHMARK.md) for the exact measurement boundary.
