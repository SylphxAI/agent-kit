use crate::context::{Correlation, Hex};
use serde::Serialize;

pub const MAX_DIMENSIONS: usize = 8;
pub const MAX_METRICS: usize = 8;
pub const MAX_LEGS: usize = 8;
pub const MAX_TAIL: usize = 8;
pub const MAX_EVENT_BYTES: usize = 8192;

#[derive(Clone, Copy, Debug, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Ok,
    Denied,
    Error,
    Cancelled,
}

/// The error is a static code, never a formatted error or user string.
#[must_use]
#[derive(Clone, Copy, Debug)]
pub struct Completion {
    pub outcome_class: Outcome,
    pub status_code: Option<u16>,
    pub error_code: Option<&'static str>,
    pub invariant_failed: bool,
}
impl Completion {
    pub const OK: Self = Self {
        outcome_class: Outcome::Ok,
        status_code: None,
        error_code: None,
        invariant_failed: false,
    };
    pub const fn error(code: &'static str) -> Self {
        Self {
            outcome_class: Outcome::Error,
            error_code: Some(code),
            ..Self::OK
        }
    }
    pub const fn denied(code: &'static str) -> Self {
        Self {
            outcome_class: Outcome::Denied,
            error_code: Some(code),
            ..Self::OK
        }
    }
    pub const fn http(mut self, status: u16) -> Self {
        self.status_code = Some(status);
        self
    }
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct DownstreamLeg {
    pub service: &'static str,
    pub op: &'static str,
    pub status: Outcome,
    pub latency_ms: f64,
}

/// Only fixed labels, numeric measurements, and opaque counters/IDs can
/// enter this schema. There is deliberately no dynamic string field API.
#[derive(Debug, Default)]
pub struct Details {
    dimensions: Vec<(&'static str, u64)>,
    metrics: Vec<(&'static str, f64)>,
    downstream_legs: Vec<DownstreamLeg>,
    tail: FlightRecorder,
    pub root_cause_span_id: Option<[u8; 8]>,
    pub actuator_action: Option<&'static str>,
}

impl Details {
    /// Overwrites the value for an existing key. Returns false at capacity.
    pub fn dimension(&mut self, name: &'static str, value: u64) -> bool {
        insert(&mut self.dimensions, MAX_DIMENSIONS, name, value)
    }
    pub fn metric(&mut self, name: &'static str, value: f64) -> bool {
        value.is_finite() && insert(&mut self.metrics, MAX_METRICS, name, value)
    }
    pub fn leg(&mut self, leg: DownstreamLeg) -> bool {
        if self.downstream_legs.len() == MAX_LEGS || !valid_latency(leg.latency_ms) {
            return false;
        }
        self.downstream_legs.push(leg);
        true
    }
    pub fn record(&mut self, leg: DownstreamLeg) {
        if valid_latency(leg.latency_ms) {
            self.tail.push(leg);
        }
    }
}

fn valid_latency(value: f64) -> bool {
    value.is_finite() && value >= 0.0
}
fn insert<T>(
    values: &mut Vec<(&'static str, T)>,
    cap: usize,
    name: &'static str,
    value: T,
) -> bool {
    if let Some((_, prior)) = values.iter_mut().find(|(k, _)| *k == name) {
        *prior = value;
    } else if values.len() < cap {
        values.push((name, value));
    } else {
        return false;
    }
    true
}

#[derive(Debug, Default)]
struct FlightRecorder {
    entries: [Option<DownstreamLeg>; MAX_TAIL],
    next: usize,
    len: usize,
}
impl FlightRecorder {
    fn push(&mut self, leg: DownstreamLeg) {
        self.entries[self.next] = Some(leg);
        self.next = (self.next + 1) % MAX_TAIL;
        self.len = (self.len + 1).min(MAX_TAIL);
    }
    fn is_empty(&self) -> bool {
        self.len == 0
    }
    fn clear(&mut self) {
        *self = Self::default();
    }
}
impl Serialize for FlightRecorder {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(
            (0..self.len)
                .filter_map(|i| self.entries[(self.next + MAX_TAIL - self.len + i) % MAX_TAIL]),
        )
    }
}

fn serialize_map<S: serde::Serializer, T: Serialize>(
    values: &[(&str, T)],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_map(values.iter().map(|(k, v)| (*k, v)))
}

#[derive(Serialize)]
pub struct WideEvent {
    schema: &'static str,
    ts_utc: jiff::Timestamp,
    trace_id: Hex<16>,
    span_id: Hex<8>,
    parent_span_id: Option<Hex<8>>,
    request_id: Hex<16>,
    trace_flags: u8,
    service: &'static str,
    release_sha: Option<std::sync::Arc<str>>,
    route_template: &'static str,
    status: Outcome,
    outcome_class: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    status_code: Option<u16>,
    error_code: Option<&'static str>,
    latency_ms: f64,
    weight: f32,
    #[serde(serialize_with = "serialize_map")]
    dimensions: Vec<(&'static str, u64)>,
    #[serde(serialize_with = "serialize_map")]
    metrics: Vec<(&'static str, f64)>,
    downstream_legs: Vec<DownstreamLeg>,
    #[serde(skip_serializing_if = "Option::is_none")]
    root_cause_span_id: Option<Hex<8>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    actuator_action: Option<&'static str>,
    #[serde(skip_serializing_if = "FlightRecorder::is_empty")]
    flight_recorder_tail: FlightRecorder,
}

/// Keep all failures, invariant violations and events above a caller-owned p99
/// threshold. Only healthy traffic uses deterministic span-ID sampling.
#[derive(Clone, Copy)]
pub struct Sampling {
    healthy_one_in: std::num::NonZeroU32,
    slow_after: std::time::Duration,
}
impl Default for Sampling {
    fn default() -> Self {
        Self::new(std::num::NonZeroU32::MIN, std::time::Duration::MAX)
    }
}
impl Sampling {
    pub const fn new(
        healthy_one_in: std::num::NonZeroU32,
        slow_after: std::time::Duration,
    ) -> Self {
        Self {
            healthy_one_in,
            slow_after,
        }
    }
    pub(crate) fn weight(
        self,
        correlation: Correlation,
        elapsed: std::time::Duration,
        end: Completion,
    ) -> Option<f32> {
        if end.outcome_class != Outcome::Ok
            || end.error_code.is_some()
            || end.invariant_failed
            || elapsed > self.slow_after
        {
            return Some(1.0);
        }
        let one_in = self.healthy_one_in.get();
        u64::from_be_bytes(correlation.span_id())
            .is_multiple_of(u64::from(one_in))
            .then_some(one_in as f32)
    }
}

/// Fail closed for non-schema input: no free text, error messages, raw payloads,
/// headers, URLs or dynamic labels are accepted. Masks statically supplied
/// labels containing configured private markers or recognizable credentials.
#[derive(Default)]
pub struct Scrubber {
    markers: Vec<String>,
}
impl Scrubber {
    pub fn new(markers: impl IntoIterator<Item = String>) -> Self {
        Self {
            markers: markers
                .into_iter()
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase())
                .collect(),
        }
    }
    fn allows(&self, label: &str) -> bool {
        let b = label.as_bytes();
        !b.is_empty() && b.len() <= 64
            && b.iter().all(|c| c.is_ascii_alphanumeric() || b"_./-{}:".contains(c))
            && !b.starts_with(b"/") // not a raw URL path; use template identifiers
            && !b.windows(2).any(|p| p == b"//")
            && !["bearer", "authorization", "api_key", "apikey", "password", "secret", "cookie", "prompt", "message_body", "raw_body", "token_value", "ghp_", "github_pat_", "sk-", "xoxb-", "eyJ"]
                .iter().any(|marker| contains_ascii(b, marker.as_bytes()))
            && !self.markers.iter().any(|marker| contains_ascii(b, marker.as_bytes()))
    }
    fn label(&self, label: &'static str) -> &'static str {
        if self.allows(label) {
            label
        } else {
            "redacted"
        }
    }
    fn leg(&self, leg: &mut DownstreamLeg) {
        leg.service = self.label(leg.service);
        leg.op = self.label(leg.op);
    }
    pub(crate) fn release(&self, value: Option<&str>) -> Option<std::sync::Arc<str>> {
        value
            .filter(|v| {
                matches!(v.len(), 40 | 64)
                    && v.bytes()
                        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
                    && self.allows(v)
            })
            .map(Into::into)
    }
    pub(crate) fn seal(
        &self,
        input: crate::OperationData,
        release_sha: Option<std::sync::Arc<str>>,
        weight: f32,
    ) -> WideEvent {
        let crate::OperationData {
            correlation,
            parent_span_id,
            service,
            route_template,
            elapsed,
            end,
            mut details,
        } = input;
        details.dimensions.retain(|(k, _)| self.allows(k));
        details.metrics.retain(|(k, _)| self.allows(k));
        for leg in &mut details.downstream_legs {
            self.leg(leg);
        }
        if matches!(end.outcome_class, Outcome::Error | Outcome::Cancelled) {
            for leg in details.tail.entries.iter_mut().flatten() {
                self.leg(leg);
            }
        } else {
            details.tail.clear();
        }
        WideEvent {
            schema: "wide_event.v1",
            ts_utc: jiff::Timestamp::now(),
            trace_id: Hex(correlation.trace_id()),
            span_id: Hex(correlation.span_id()),
            parent_span_id: parent_span_id.map(Hex),
            request_id: Hex(correlation.trace_id()),
            trace_flags: correlation.trace_flags(),
            service: self.label(service),
            release_sha,
            route_template: self.label(route_template),
            status: end.outcome_class,
            outcome_class: end.outcome_class,
            status_code: end.status_code,
            error_code: end.error_code.map(|s| self.label(s)),
            latency_ms: elapsed.as_secs_f64() * 1000.0,
            weight,
            dimensions: details.dimensions,
            metrics: details.metrics,
            downstream_legs: details.downstream_legs,
            root_cause_span_id: details.root_cause_span_id.map(Hex),
            actuator_action: details.actuator_action.map(|s| self.label(s)),
            flight_recorder_tail: details.tail,
        }
    }
}
fn contains_ascii(value: &[u8], needle: &[u8]) -> bool {
    // Avoid a substring scan when its initial character isn't present.
    value
        .windows(needle.len())
        .any(|part| part.eq_ignore_ascii_case(needle))
}
