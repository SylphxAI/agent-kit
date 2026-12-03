//! Authenticated, generation-scoped client pull. See the crate README for the
//! authority fence, final-writer contract, and wire/ETag rules.
#![forbid(unsafe_code)]

mod client;
mod wire;

pub use client::{Applied, ClientError, Materialized};
pub use wire::{Cursor, ETAG_BYTES, RESET_BYTES, ScopeReset};

use std::{io, mem::size_of, sync::Mutex};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Dataset {
    pub tenant: u64,
    pub view: u64,
}

/// One independently resettable subscription. Identifiers must not be reused
/// with an older generation, including after server restart.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Scope {
    pub dataset: Dataset,
    pub session: u64,
}

/// Authenticated result supplied by the existing authority. `None` from the
/// port means unauthenticated/unknown, not permission to learn a generation.
pub struct Access<G> {
    pub generation: u64,
    /// `None` is an authenticated tombstone: old cursors may receive a reset,
    /// but no source read or fresh data is authorized.
    pub grant: Option<G>,
}

/// Bridge to the existing ForwardProof verifier; this crate issues no grants.
/// The result must authenticate the exact tenant, view and session, live at
/// emission, and use a durable, strictly increasing permission generation.
/// Every change of effective subscription grant must advance that generation.
/// For a change within one generation, `can_read` on the before image also
/// authorizes its ID and grouping keys as a retraction, never its body.
pub trait ForwardProof {
    type Proof: ?Sized;
    type Grant;

    fn verify(&self, proof: &Self::Proof, scope: Scope) -> Option<Access<Self::Grant>>;
    fn can_read(&self, grant: &Self::Grant, image: Image<'_>) -> bool;
}

/// An authoritative source image, including source-owned grouping membership.
/// An adapter may interpret `payload` for authorization; only this payload and
/// the row ID are serialized as row data. Rollup keys must be unique per image.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Image<'a> {
    pub dataset: Dataset,
    pub id: u64,
    pub payload: &'a [u8],
    pub rollups: &'a [u64],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Change<'a> {
    pub before: Option<Image<'a>>,
    pub after: Option<Image<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Head {
    pub position: u64,
    pub previous: Option<u64>,
}

/// Adapter for an existing ATMS/PPR checkpoint and its latest commit. Reads
/// are stable within the fence, and checkpoints are complete. Changes are
/// coalesced, at most one before/after pair per ID, with complete before and
/// after images. No graph, incremental view engine, or checkpoint store here.
/// Both visitors must propagate errors and stop visiting upon error.
pub trait AtmsPprSource {
    fn head(&self, dataset: Dataset) -> Result<Head, PullError>;

    fn latest_changes(
        &self,
        dataset: Dataset,
        visit: &mut dyn FnMut(Change<'_>) -> Result<(), PullError>,
    ) -> Result<(), PullError>;

    fn snapshot(
        &self,
        dataset: Dataset,
        visit: &mut dyn FnMut(Image<'_>) -> Result<(), PullError>,
    ) -> Result<(), PullError>;
}

/// Queue this metadata (and request credential), never an authorized plan or
/// encoded body. The cursor is a cache validator, not a credential.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pull {
    pub scope: Scope,
    pub cursor: Option<Cursor>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reply {
    Reset(ScopeReset),
    NotModified(Cursor),
    /// `base == None` denotes a complete replacement snapshot. Otherwise this
    /// is the delta from that exact base. The HTTP ETag is always `next`.
    Data {
        base: Option<Cursor>,
        next: Cursor,
    },
}

#[derive(Debug)]
pub enum PullError {
    Denied,
    CursorMismatch,
    Poisoned,
    Source,
    ForeignImage,
    InvalidImage,
    RollupCapacity,
    Output(io::Error),
}

impl std::fmt::Display for PullError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Output(e) => write!(f, "sync output: {e}"),
            other => write!(f, "sync pull: {other:?}"),
        }
    }
}

impl std::error::Error for PullError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Output(error) => Some(error),
            _ => None,
        }
    }
}

/// Trusted final writer, invoked synchronously under the authority fence. It
/// may not queue or retain bytes for a later write or reenter the service. It
/// should be bounded/nonblocking. On any failure after `begin`, the transport
/// must abort the response, not finish a partial body. Bytes accepted before a
/// transition (including in-flight network bytes) cannot be recalled.
pub trait FinalWriter {
    fn begin(&mut self, reply: Reply) -> io::Result<()>;
    fn write(&mut self, bytes: &[u8]) -> io::Result<()>;
    fn finish(&mut self) -> io::Result<()>;
    fn abort(&mut self);
}

/// Process-local authority/source fence; retains no per-scope hot state. All
/// external changes relevant to verification and source reads must share this
/// fence or provide equivalent stronger serialization in the adapter itself.
pub struct SyncService<A, S> {
    state: Mutex<(A, S)>,
}

impl<A: ForwardProof, S: AtmsPprSource> SyncService<A, S> {
    pub fn new(authority: A, source: S) -> Self {
        Self {
            state: Mutex::new((authority, source)),
        }
    }

    /// Integration-owner method, not a request API. Commit authority/source
    /// transitions here. Poisoning fails closed, including on subsequent pulls.
    pub fn update<R>(&self, update: impl FnOnce(&mut A, &mut S) -> R) -> Result<R, PullError> {
        let mut state = self.state.lock().map_err(|_| PullError::Poisoned)?;
        let (authority, source) = &mut *state;
        Ok(update(authority, source))
    }

    pub fn emit(
        &self,
        pull: Pull,
        proof: &A::Proof,
        writer: &mut impl FinalWriter,
    ) -> Result<Reply, PullError> {
        if pull.cursor.is_some_and(|tag| tag.scope != pull.scope) {
            return Err(PullError::CursorMismatch);
        }
        let state = self.state.lock().map_err(|_| PullError::Poisoned)?;
        let (authority, source) = &*state;
        let Access { generation, grant } = authority
            .verify(proof, pull.scope)
            .ok_or(PullError::Denied)?;
        if let Some(tag) = pull.cursor {
            if tag.generation < generation {
                let reset = ScopeReset {
                    scope: pull.scope,
                    generation,
                };
                let reply = Reply::Reset(reset);
                return respond(writer, reply, |writer| {
                    writer.write(&reset.encode()).map_err(PullError::Output)
                });
            }
            if tag.generation > generation {
                return Err(PullError::CursorMismatch);
            }
        }
        let grant = grant.ok_or(PullError::Denied)?;
        let dataset = pull.scope.dataset;
        let head = source.head(dataset)?;
        if head.previous.is_some_and(|p| p >= head.position) {
            return Err(PullError::Source);
        }
        let next = Cursor {
            scope: pull.scope,
            generation,
            position: head.position,
        };
        if let Some(tag) = pull.cursor {
            if tag.position > head.position {
                return Err(PullError::CursorMismatch);
            }
            if tag == next {
                let reply = Reply::NotModified(next);
                return respond(writer, reply, |_| Ok(()));
            }
        }
        let base = pull
            .cursor
            .filter(|tag| Some(tag.position) == head.previous);
        let reply = Reply::Data { base, next };
        respond(writer, reply, |writer| {
            let mut encoder = wire::Encoder::new(writer);
            if base.is_some() {
                source.latest_changes(dataset, &mut |change| {
                    if let Some(image) = change.before {
                        check_image(dataset, image)?;
                    }
                    if let Some(image) = change.after {
                        check_image(dataset, image)?;
                    }
                    if let (Some(a), Some(b)) = (change.before, change.after)
                        && a.id != b.id
                    {
                        return Err(PullError::InvalidImage);
                    }
                    if change.before != change.after {
                        if let Some(image) =
                            change.before.filter(|&i| authority.can_read(&grant, i))
                        {
                            encoder.remove(image)?;
                        }
                        if let Some(image) = change.after.filter(|&i| authority.can_read(&grant, i))
                        {
                            encoder.put(image)?;
                        }
                    }
                    Ok(())
                })?;
            } else {
                source.snapshot(dataset, &mut |image| {
                    check_image(dataset, image)?;
                    if authority.can_read(&grant, image) {
                        encoder.put(image)?;
                    }
                    Ok(())
                })?;
            }
            encoder.end()
        })
    }
}

fn respond<W: FinalWriter>(
    writer: &mut W,
    reply: Reply,
    body: impl FnOnce(&mut W) -> Result<(), PullError>,
) -> Result<Reply, PullError> {
    let result = writer
        .begin(reply)
        .map_err(PullError::Output)
        .and_then(|()| body(writer))
        .and_then(|()| writer.finish().map_err(PullError::Output));
    if result.is_err() {
        writer.abort();
    }
    result.map(|()| reply)
}

fn check_image(dataset: Dataset, image: Image<'_>) -> Result<(), PullError> {
    if image.dataset == dataset {
        Ok(())
    } else {
        Err(PullError::ForeignImage)
    }
}

/// Engine-owned active payload buffers: fixed rollup scratch, frame header and
/// reset frame, charged together conservatively although reset is a separate
/// path. Does not include app authority/source, writer or client cache.
pub const ACTIVE_BUFFER_BYTES: usize = size_of::<wire::Scratch>() + RESET_BYTES;

/// No per-scope allocation, routing table, queued payload or cursor on server.
pub const IDLE_HOT_BYTES_PER_SCOPE: usize = 0;
