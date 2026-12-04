use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{cell::Cell, fmt, future::Future, pin::pin, str::FromStr};
use url::{Origin, Url};

pub const TRACEPARENT: &str = "traceparent";
pub const REQUEST_ID: &str = "x-request-id";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TraceParent {
    trace_id: [u8; 16],
    span_id: [u8; 8],
    flags: u8,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct InvalidTraceParent;

impl fmt::Display for InvalidTraceParent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid traceparent")
    }
}
impl std::error::Error for InvalidTraceParent {}

fn decode<const N: usize>(raw: &[u8]) -> Option<[u8; N]> {
    fn digit(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        }
    }
    if raw.len() != N * 2 {
        return None;
    }
    let mut result = [0; N];
    for (out, pair) in result.iter_mut().zip(raw.as_chunks::<2>().0) {
        *out = digit(pair[0])? * 16 + digit(pair[1])?;
    }
    Some(result)
}

pub(crate) fn hex(bytes: &[u8], f: &mut fmt::Formatter<'_>) -> fmt::Result {
    for b in bytes {
        write!(f, "{b:02x}")?;
    }
    Ok(())
}

impl FromStr for TraceParent {
    type Err = InvalidTraceParent;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let b = raw.as_bytes();
        if !(55..=512).contains(&b.len()) || b[2] != b'-' || b[35] != b'-' || b[52] != b'-' {
            return Err(InvalidTraceParent);
        }
        let [version] = decode(&b[..2]).ok_or(InvalidTraceParent)?;
        if version == 255
            || (version == 0 && b.len() != 55)
            || (b.len() > 55 && b[55] != b'-')
            || b.iter().any(|b| !b.is_ascii_graphic() || *b == b',')
        {
            return Err(InvalidTraceParent);
        }
        let trace_id = decode(&b[3..35]).ok_or(InvalidTraceParent)?;
        let span_id = decode(&b[36..52]).ok_or(InvalidTraceParent)?;
        let [flags] = decode(&b[53..55]).ok_or(InvalidTraceParent)?;
        if trace_id == [0; 16] || span_id == [0; 8] {
            return Err(InvalidTraceParent);
        }
        Ok(Self {
            trace_id,
            span_id,
            flags,
        })
    }
}

impl fmt::Display for TraceParent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("00-")?;
        hex(&self.trace_id, f)?;
        f.write_str("-")?;
        hex(&self.span_id, f)?;
        write!(f, "-{:02x}", self.flags)
    }
}
impl Serialize for TraceParent {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}
impl<'de> Deserialize<'de> for TraceParent {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

/// Validated, payload-free propagation. Request ID is the trace ID in hex, so
/// hops cannot accidentally fork request correlation from trace correlation.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Correlation {
    traceparent: TraceParent,
}
impl Correlation {
    pub fn from_traceparent(value: &str) -> Result<Self, InvalidTraceParent> {
        Ok(Self {
            traceparent: value.parse()?,
        })
    }

    /// Only call at a trusted boundary. Duplicate values never win by order.
    pub fn extract<'a>(headers: impl IntoIterator<Item = (&'a str, &'a str)>) -> Option<Self> {
        let mut values = headers
            .into_iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(TRACEPARENT));
        let value = values.next()?.1;
        if values.next().is_some() {
            return None;
        }
        Self::from_traceparent(value).ok()
    }

    pub fn traceparent(self) -> TraceParent {
        self.traceparent
    }
    pub fn trace_id(self) -> [u8; 16] {
        self.traceparent.trace_id
    }
    pub fn span_id(self) -> [u8; 8] {
        self.traceparent.span_id
    }
    pub fn trace_flags(self) -> u8 {
        self.traceparent.flags
    }
    pub fn request_id(self) -> String {
        Hex(self.trace_id()).to_string()
    }

    pub(crate) fn advance(parent: Option<Self>) -> Result<Self, getrandom::Error> {
        // One OS call per unit of work. No weaker ID fallback if entropy fails.
        let mut bytes = [0; 24];
        loop {
            getrandom::fill(&mut bytes)?;
            let trace_id = parent.map_or_else(|| std::array::from_fn(|i| bytes[i]), Self::trace_id);
            let span_id = std::array::from_fn(|i| bytes[16 + i]);
            if trace_id != [0; 16]
                && span_id != [0; 8]
                && parent.is_none_or(|p| p.span_id() != span_id)
            {
                let flags = parent.map_or(0, |p| p.trace_flags() & 1);
                return Ok(Self {
                    traceparent: TraceParent {
                        trace_id,
                        span_id,
                        flags,
                    },
                });
            }
        }
    }

    /// Invokes the writer only on an exact first-party origin. The caller must
    /// disable redirects or rerun this check after removing both headers.
    pub fn inject(
        self,
        destination: &Url,
        first_party: &FirstPartyOrigins,
        mut write: impl FnMut(&'static str, String),
    ) -> bool {
        if !first_party.contains(destination) {
            return false;
        }
        write(TRACEPARENT, self.traceparent.to_string());
        write(REQUEST_ID, self.request_id());
        true
    }

    pub fn current() -> Option<Self> {
        CURRENT.get()
    }

    /// Bind correlation for this synchronous call, restoring it even on unwind.
    pub fn in_scope<T>(self, call: impl FnOnce() -> T) -> T {
        Self::in_optional_scope(Some(self), call)
    }

    pub(crate) fn in_optional_scope<T>(correlation: Option<Self>, call: impl FnOnce() -> T) -> T {
        let _restore = Restore(CURRENT.replace(correlation));
        call()
    }

    /// Bind correlation only while the future is polled, never across a yield.
    pub async fn scope<F: Future>(self, future: F) -> F::Output {
        Self::optional_scope(Some(self), None, future).await
    }

    pub(crate) async fn optional_scope<F: Future>(
        correlation: Option<Self>,
        dispatch: Option<tracing::Dispatch>,
        future: F,
    ) -> F::Output {
        let mut future = pin!(future);
        std::future::poll_fn(|cx| {
            Self::in_optional_scope(correlation, || match &dispatch {
                Some(dispatch) => {
                    tracing::dispatcher::with_default(dispatch, || future.as_mut().poll(cx))
                }
                None => future.as_mut().poll(cx),
            })
        })
        .await
    }
}

thread_local! { static CURRENT: Cell<Option<Correlation>> = const { Cell::new(None) }; }
struct Restore(Option<Correlation>);
impl Drop for Restore {
    fn drop(&mut self) {
        CURRENT.set(self.0);
    }
}

#[derive(Clone, Default)]
pub struct FirstPartyOrigins(Vec<Origin>);
impl FirstPartyOrigins {
    pub fn new(origins: impl IntoIterator<Item = Url>) -> Self {
        Self(
            origins
                .into_iter()
                .filter(valid_http)
                .map(|url| url.origin())
                .collect(),
        )
    }
    pub fn contains(&self, destination: &Url) -> bool {
        valid_http(destination) && self.0.contains(&destination.origin())
    }
}
fn valid_http(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https")
        && url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
}

pub(crate) struct Hex<const N: usize>(pub [u8; N]);
impl<const N: usize> fmt::Display for Hex<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        hex(&self.0, f)
    }
}
impl<const N: usize> Serialize for Hex<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}
