//! Payload-free wide events. Install a [WideEventLayer] once in the host;
//! instrumented libraries never install a global subscriber or write to I/O.

mod context;
mod event;
mod sink;

pub use context::{
    Correlation, FirstPartyOrigins, InvalidTraceParent, REQUEST_ID, TRACEPARENT, TraceParent,
};
pub use event::{
    Completion, Details, DownstreamLeg, MAX_DIMENSIONS, MAX_EVENT_BYTES, MAX_LEGS, MAX_METRICS,
    MAX_TAIL, Outcome, Sampling, Scrubber, WideEvent,
};
#[cfg(feature = "http")]
pub use sink::HttpJsonBatch;
pub use sink::{LayerConfig, SinkStats, StdoutJsonl, WideEventLayer, WideEventSink};

use std::time::{Duration, Instant};

struct OperationData {
    correlation: Correlation,
    parent_span_id: Option<[u8; 8]>,
    service: &'static str,
    route_template: &'static str,
    elapsed: Duration,
    end: Completion,
    details: Details,
}

/// One terminal event, including panic or dropped future. Creating an operation
/// does not enter its scope; use [Self::in_scope] or [Self::scope] for children.
#[must_use]
pub struct Operation {
    service: &'static str,
    route_template: &'static str,
    correlation: Option<Correlation>,
    parent: Option<Correlation>,
    start: Instant,
    dispatch: Option<tracing::Dispatch>,
    details: Details,
}

impl Operation {
    pub fn start(service: &'static str, route_template: &'static str) -> Self {
        Self::with_parent(service, route_template, Correlation::current())
    }

    /// Use explicit None to restart a trace at an untrusted ingress.
    pub fn with_parent(
        service: &'static str,
        route_template: &'static str,
        parent: Option<Correlation>,
    ) -> Self {
        let dispatch =
            tracing::dispatcher::get_default(|d| d.is::<WideEventLayer>().then(|| d.clone()));
        let correlation = match Correlation::advance(parent) {
            Ok(correlation) => Some(correlation),
            Err(_) => {
                if let Some(layer) = dispatch
                    .as_ref()
                    .and_then(|d| d.downcast_ref::<WideEventLayer>())
                {
                    layer.entropy_failure();
                }
                None
            }
        };
        Self {
            service,
            route_template,
            correlation,
            parent,
            start: Instant::now(),
            dispatch,
            details: Details::default(),
        }
    }

    pub fn correlation(&self) -> Option<Correlation> {
        self.correlation
    }
    pub fn details(&mut self) -> &mut Details {
        &mut self.details
    }

    pub fn in_scope<T>(&self, call: impl FnOnce() -> T) -> T {
        Correlation::in_optional_scope(self.correlation, call)
    }

    pub fn scope<F: std::future::Future>(
        &self,
        future: F,
    ) -> impl std::future::Future<Output = F::Output> + use<F> {
        Correlation::optional_scope(self.correlation, self.dispatch.clone(), future)
    }

    pub fn finish(mut self, end: Completion) {
        self.emit(end);
    }

    pub fn result<T, E>(
        self,
        result: Result<T, E>,
        failure: impl FnOnce(&E) -> Completion,
    ) -> Result<T, E> {
        self.finish(result.as_ref().err().map_or(Completion::OK, failure));
        result
    }

    fn emit(&mut self, end: Completion) {
        if let (Some(dispatch), Some(correlation)) = (self.dispatch.take(), self.correlation) {
            sink::record(
                &dispatch,
                OperationData {
                    correlation,
                    parent_span_id: self.parent.map(Correlation::span_id),
                    service: self.service,
                    route_template: self.route_template,
                    elapsed: self.start.elapsed(),
                    end,
                    details: std::mem::take(&mut self.details),
                },
            );
        }
    }
}
impl Drop for Operation {
    fn drop(&mut self) {
        self.emit(if std::thread::panicking() {
            Completion::error("panic")
        } else {
            Completion {
                outcome_class: Outcome::Cancelled,
                error_code: Some("cancelled"),
                ..Completion::OK
            }
        });
    }
}

/// Record a secondary I/O failure when ownership of the primary error cannot
/// be changed (for example during cleanup or Drop). No error text is recorded.
pub fn record_failure(service: &'static str, route_template: &'static str, code: &'static str) {
    Operation::start(service, route_template).finish(Completion::error(code));
}

/// Spawn an owned worker carrying the host dispatcher and current correlation.
pub fn spawn_thread<T: Send + 'static>(
    call: impl FnOnce() -> T + Send + 'static,
) -> std::io::Result<std::thread::JoinHandle<T>> {
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    let parent = Correlation::current();
    std::thread::Builder::new().spawn(move || {
        tracing::dispatcher::with_default(&dispatch, || {
            Correlation::in_optional_scope(parent, call)
        })
    })
}
