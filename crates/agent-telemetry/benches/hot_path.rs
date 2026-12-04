use agent_telemetry::{Completion, LayerConfig, Operation, WideEventLayer, WideEventSink};
use std::{hint::black_box, io, time::Instant};
use tracing_subscriber::prelude::*;

struct Discard;
#[async_trait::async_trait]
impl WideEventSink for Discard {
    async fn write_batch(&mut self, _: &[String]) -> io::Result<()> {
        Ok(())
    }
}

fn main() {
    // The local current-thread consumer cannot run during publication: this
    // measures the saturated/drop-oldest path without scheduling or network noise.
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let (layer, stats, worker) = WideEventLayer::new(LayerConfig::default(), Discard, rt.handle());
    let dispatch = tracing::Dispatch::new(tracing_subscriber::registry().with(layer));
    let mut measurements = Vec::new();
    tracing::dispatcher::with_default(&dispatch, || {
        let publish = || {
            let mut op = Operation::start(black_box("agent-channels"), "outbound.deliver");
            assert!(op.details().metric("payload_size", 256.0));
            op.finish(Completion::error("provider_refused"));
        };
        for _ in 0..10_000 {
            publish();
        }
        for _ in 0..25_000 {
            let start = Instant::now();
            publish();
            measurements.push(start.elapsed().as_nanos());
        }
    });
    drop(dispatch);
    rt.block_on(worker).unwrap();
    measurements.sort_unstable();
    let p50 = measurements[measurements.len() / 2];
    let p99 = measurements[measurements.len() * 99 / 100];
    println!(
        "wide_event_publish n={} p50_ns={p50} p99_ns={p99} dropped={} drained={}",
        measurements.len(),
        stats.dropped(),
        stats.written()
    );
    assert_eq!(stats.overflow() + stats.written(), 35_000);
    assert!(p99 < 5_000, "p99 hot path exceeds 5 µs: {p99}ns");
}
