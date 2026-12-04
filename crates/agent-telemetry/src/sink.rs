use crate::{MAX_EVENT_BYTES, OperationData, Sampling, Scrubber, WideEvent};
use crossbeam_queue::ArrayQueue;
use futures::task::AtomicWaker;
use std::{
    cell::RefCell,
    io,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
};
use tokio::{runtime::Handle, task::JoinHandle};
use tracing::Subscriber;
use tracing_subscriber::{Layer, layer::Context};

const TARGET: &str = "agent_telemetry::wide_event";
const BATCH_MAX: usize = 64;

/// Only the consumer awaits the sink. Events are already scrubbed and encoded;
/// each string is one compact JSON object, without a line terminator.
#[async_trait::async_trait]
pub trait WideEventSink: Send + 'static {
    async fn write_batch(&mut self, events: &[String]) -> io::Result<()>;
}

/// Default transport. Use a separate sink for programs with a stdout protocol.
#[derive(Default)]
pub struct StdoutJsonl;
#[async_trait::async_trait]
impl WideEventSink for StdoutJsonl {
    async fn write_batch(&mut self, events: &[String]) -> io::Result<()> {
        let mut data = events.join("\n");
        data.push('\n');
        tokio::task::spawn_blocking(move || {
            use std::io::Write;
            let mut out = io::stdout().lock();
            out.write_all(data.as_bytes())?;
            out.flush()
        })
        .await
        .map_err(io::Error::other)?
    }
}

/// Plain JSON array transport. Custom sinks can implement other protocols
/// (including OTLP). Disable redirects and bound the whole attempt, including
/// connect and response headers; no retries or recursive exporter logging.
#[cfg(feature = "http")]
pub struct HttpJsonBatch {
    client: ureq::Agent,
    destination: url::Url,
}
#[cfg(feature = "http")]
impl HttpJsonBatch {
    pub fn new(
        destination: url::Url,
        first_party: &crate::FirstPartyOrigins,
        timeout: std::time::Duration,
    ) -> io::Result<Self> {
        if !first_party.contains(&destination)
            || destination.query().is_some()
            || destination.fragment().is_some()
            || timeout.is_zero()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid exporter configuration",
            ));
        }
        let client = ureq::Agent::config_builder()
            .max_redirects(0)
            .timeout_global(Some(timeout))
            .proxy(None)
            .build()
            .into();
        Ok(Self {
            client,
            destination,
        })
    }
}
#[cfg(feature = "http")]
#[async_trait::async_trait]
impl WideEventSink for HttpJsonBatch {
    async fn write_batch(&mut self, events: &[String]) -> io::Result<()> {
        let payload = format!("[{}]", events.join(","));
        let destination = self.destination.clone();
        let client = self.client.clone();
        tokio::task::spawn_blocking(move || {
            let response = client
                .post(destination.as_str())
                .content_type("application/json")
                .send(payload.as_bytes())
                .map_err(|_| io::Error::other("wide-event export failed"))?;
            if !response.status().is_success() {
                return Err(io::Error::other("wide-event export refused"));
            }
            Ok(())
        })
        .await
        .map_err(io::Error::other)?
    }
}

#[derive(Clone, Default)]
pub struct SinkStats(Arc<Counters>);
#[derive(Default)]
struct Counters {
    overflow: AtomicU64,
    export_lost: AtomicU64,
    encode_lost: AtomicU64,
    entropy: AtomicU64,
    sampled_out: AtomicU64,
    written: AtomicU64,
    worker_stopped: AtomicBool,
}
impl SinkStats {
    pub fn dropped(&self) -> u64 {
        self.overflow() + self.export_lost() + self.encode_lost() + self.entropy_failures()
    }
    pub fn overflow(&self) -> u64 {
        self.0.overflow.load(Relaxed)
    }
    pub fn export_lost(&self) -> u64 {
        self.0.export_lost.load(Relaxed)
    }
    pub fn encode_lost(&self) -> u64 {
        self.0.encode_lost.load(Relaxed)
    }
    pub fn entropy_failures(&self) -> u64 {
        self.0.entropy.load(Relaxed)
    }
    pub fn sampled_out(&self) -> u64 {
        self.0.sampled_out.load(Relaxed)
    }
    pub fn written(&self) -> u64 {
        self.0.written.load(Relaxed)
    }
    pub fn worker_stopped(&self) -> bool {
        self.0
            .worker_stopped
            .load(std::sync::atomic::Ordering::Acquire)
    }
}

pub struct LayerConfig {
    pub capacity: NonZeroUsize,
    pub release_sha: Option<String>,
    pub scrubber: Scrubber,
    pub sampling: Sampling,
}
impl Default for LayerConfig {
    fn default() -> Self {
        Self {
            capacity: NonZeroUsize::new(1024).expect("nonzero constant"),
            release_sha: None,
            scrubber: Scrubber::default(),
            sampling: Sampling::default(),
        }
    }
}

struct Queue {
    items: ArrayQueue<WideEvent>,
    closed: AtomicBool,
    ready: AtomicWaker,
    stats: SinkStats,
}

/// Only the typed operation signal is accepted. Unstructured third-party
/// events, spans, and their fields are never copied into the JSON stream.
pub struct WideEventLayer {
    queue: Arc<Queue>,
    sampling: Sampling,
    scrubber: Scrubber,
    release_sha: Option<Arc<str>>,
}
impl WideEventLayer {
    /// A single consumer drains on subscriber drop. Await its handle to observe
    /// task failures and ensure the final batch is flushed at graceful shutdown.
    pub fn new(
        config: LayerConfig,
        sink: impl WideEventSink,
        runtime: &Handle,
    ) -> (Self, SinkStats, JoinHandle<()>) {
        let stats = SinkStats::default();
        let queue = Arc::new(Queue {
            items: ArrayQueue::new(config.capacity.get()),
            closed: AtomicBool::new(false),
            ready: AtomicWaker::new(),
            stats: stats.clone(),
        });
        let worker = runtime.spawn(drain(DrainGuard(queue.clone()), sink));
        let release_sha = config.scrubber.release(config.release_sha.as_deref());
        (
            Self {
                queue,
                sampling: config.sampling,
                scrubber: config.scrubber,
                release_sha,
            },
            stats,
            worker,
        )
    }

    pub fn stdout(config: LayerConfig, runtime: &Handle) -> (Self, SinkStats, JoinHandle<()>) {
        Self::new(config, StdoutJsonl, runtime)
    }

    pub(crate) fn entropy_failure(&self) {
        self.queue.stats.0.entropy.fetch_add(1, Relaxed);
    }
}
impl Drop for WideEventLayer {
    fn drop(&mut self) {
        self.queue
            .closed
            .store(true, std::sync::atomic::Ordering::Release);
        self.queue.ready.wake();
    }
}
impl<S: Subscriber> Layer<S> for WideEventLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
        if event.metadata().target() != TARGET {
            return;
        }
        let Some(input) = PENDING.with(|slot| slot.borrow_mut().take()) else {
            return;
        };
        let stats = &self.queue.stats;
        let Some(weight) = self
            .sampling
            .weight(input.correlation, input.elapsed, input.end)
        else {
            stats.0.sampled_out.fetch_add(1, Relaxed);
            return;
        };
        if stats.worker_stopped() {
            stats.0.export_lost.fetch_add(1, Relaxed);
            return;
        }
        let event = self.scrubber.seal(input, self.release_sha.clone(), weight);
        if self.queue.items.force_push(event).is_some() {
            stats.0.overflow.fetch_add(1, Relaxed);
        }
        if stats.worker_stopped() {
            self.queue.discard();
        } else {
            self.queue.ready.wake();
        }
    }
}

thread_local! { static PENDING: RefCell<Option<OperationData>> = const { RefCell::new(None) }; }
struct Pending(Option<OperationData>);
impl Drop for Pending {
    fn drop(&mut self) {
        PENDING.with(|s| {
            s.replace(self.0.take());
        });
    }
}
pub(crate) fn record(dispatch: &tracing::Dispatch, input: OperationData) {
    let _restore = Pending(PENDING.with(|s| s.replace(Some(input))));
    tracing::dispatcher::with_default(
        dispatch,
        || tracing::event!(target: TARGET, tracing::Level::INFO, wide_event = true),
    );
}

impl Queue {
    fn discard(&self) {
        while self.items.pop().is_some() {
            self.stats.0.export_lost.fetch_add(1, Relaxed);
        }
    }
}
struct DrainGuard(Arc<Queue>);
impl Drop for DrainGuard {
    fn drop(&mut self) {
        self.0
            .stats
            .0
            .worker_stopped
            .store(true, std::sync::atomic::Ordering::Release);
        self.0.discard();
    }
}
async fn drain(guard: DrainGuard, mut sink: impl WideEventSink) {
    let queue = &guard.0;
    let mut batch = Vec::with_capacity(BATCH_MAX);
    loop {
        let closed = queue.closed.load(std::sync::atomic::Ordering::Acquire);
        for _ in 0..BATCH_MAX {
            let Some(event) = queue.items.pop() else {
                break;
            };
            match serde_json::to_string(&event) {
                Ok(json) if json.len() <= MAX_EVENT_BYTES => batch.push(json),
                _ => {
                    queue.stats.0.encode_lost.fetch_add(1, Relaxed);
                }
            }
        }
        if !batch.is_empty() {
            let count = batch.len() as u64;
            // Count an interrupted or panicking exporter as well as a reported failure.
            let pending = BatchGuard {
                stats: &queue.stats,
                count,
            };
            if sink.write_batch(&batch).await.is_ok() {
                queue.stats.0.written.fetch_add(count, Relaxed);
                std::mem::forget(pending);
            }
            batch.clear();
        } else if queue.items.is_empty() {
            if closed {
                break;
            }
            std::future::poll_fn(|cx| {
                queue.ready.register(cx.waker());
                if queue.closed.load(std::sync::atomic::Ordering::Acquire)
                    || !queue.items.is_empty()
                {
                    std::task::Poll::Ready(())
                } else {
                    std::task::Poll::Pending
                }
            })
            .await;
        }
        tokio::task::yield_now().await;
    }
}
struct BatchGuard<'a> {
    stats: &'a SinkStats,
    count: u64,
}
impl Drop for BatchGuard<'_> {
    fn drop(&mut self) {
        self.stats.0.export_lost.fetch_add(self.count, Relaxed);
    }
}
