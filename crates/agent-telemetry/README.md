# agent-telemetry

One bounded JSON event per observed operation, with W3C Trace Context and no application payloads. Install a subscriber in the host; libraries do not write to stdout or change the global subscriber on their own.

~~~rust
use agent_telemetry::{Completion, LayerConfig, Operation, WideEventLayer};
use tracing_subscriber::prelude::*;

# #[tokio::main]
# async fn main() {
let runtime = tokio::runtime::Handle::current();
let (layer, stats, worker) = WideEventLayer::stdout(LayerConfig::default(), &runtime);
let subscriber = tracing::Dispatch::new(tracing_subscriber::registry().with(layer));
tracing::dispatcher::with_default(&subscriber, || {
    Operation::start("example", "work").finish(Completion::OK);
});
drop(subscriber);
worker.await.unwrap(); // drains pending events
assert_eq!(stats.written(), 1);
# }
~~~

Use a global subscriber or carry the dispatch into spawned tasks (an operation's scope carries both dispatch and correlation). For stdout-framed protocols, select a separate sink. The optional HTTP sink delivers plain, uncompressed JSON arrays to an explicitly trusted origin with a per-attempt timeout and no redirects. Implement WideEventSink for other transports, including a collector-specific OTLP mapping.

Accept a remote parent only at a host-authenticated boundary. Normalized inbound events carry typed correlation; scope downstream work under it. Outbound delivery requests carry context separately from provider headers. The adapter can inject it only against the final URL and an explicit scheme/host/port allowlist; do not forward on redirects. Request IDs equal the trace ID in lowercase hex. They are never authority.

Application fields are static labels, opaque numeric dimensions, bounded child-call summaries, or finite measurements, not user text. Supply host-specific markers or exact known credentials to the scrubber when using custom static labels. The subscriber ignores normal tracing fields and messages; do not run a separate unredacted logger over sensitive fields. Observe sink counters for overflow, lost exports, entropy or encoding failures, and intentional sampling. Errors and slow tails bypass sampling, not queue and transport limits.

Run the saturated producer benchmark with: cargo bench -p agent-telemetry --bench hot_path --locked.
