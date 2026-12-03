use agent_sync::*;
use std::{
    io,
    sync::{
        Arc, Barrier,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
};

const A: Scope = Scope {
    dataset: Dataset {
        tenant: 10,
        view: 5,
    },
    session: 8,
};
const B: Scope = Scope {
    dataset: Dataset {
        tenant: 20,
        view: 5,
    },
    session: 8,
};
const OTHER_VIEW: Scope = Scope {
    dataset: Dataset {
        tenant: 10,
        view: 6,
    },
    session: 8,
};
const OTHER_SESSION: Scope = Scope {
    dataset: A.dataset,
    session: 9,
};
const OLD: Cursor = Cursor {
    scope: A,
    generation: 1,
    position: 0,
};

struct Authority {
    generation: u64,
    full: bool,
    restricted: bool,
}
impl ForwardProof for Authority {
    type Proof = Scope;
    type Grant = bool;

    fn verify(&self, proof: &Scope, scope: Scope) -> Option<Access<bool>> {
        (*proof == scope).then(|| {
            if scope == A {
                Access {
                    generation: self.generation,
                    grant: self.full.then_some(self.restricted),
                }
            } else {
                Access {
                    generation: 1,
                    grant: Some(false),
                }
            }
        })
    }

    fn can_read(&self, restricted: &bool, image: Image<'_>) -> bool {
        !restricted || image.id != 10
    }
}

struct Source {
    position: u64,
    reads: Arc<AtomicUsize>,
    inject_foreign: bool,
}
impl Source {
    fn image(&self, dataset: Dataset, id: u64) -> Image<'static> {
        Image {
            dataset,
            id,
            payload: match (dataset.tenant, id) {
                (20, 10) => b"tenant B private",
                (_, 10) => b"retained secret",
                (_, 20) if self.position >= 1 => b"after image",
                _ => &[b'x'; 200], // also exercise the non-inline client storage
            },
            rollups: if id == 10 { &[0, 100] } else { &[0, 200] },
        }
    }
}

impl AtmsPprSource for Source {
    fn head(&self, _: Dataset) -> Result<Head, PullError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Ok(Head {
            position: self.position,
            previous: self.position.checked_sub(1),
        })
    }
    fn latest_changes(
        &self,
        dataset: Dataset,
        visit: &mut dyn FnMut(Change<'_>) -> Result<(), PullError>,
    ) -> Result<(), PullError> {
        let before = Image {
            payload: &[b'x'; 200],
            ..self.image(dataset, 20)
        };
        let after = self.image(
            if self.inject_foreign {
                B.dataset
            } else {
                dataset
            },
            20,
        );
        visit(Change {
            before: Some(before),
            after: Some(after),
        })
    }
    fn snapshot(
        &self,
        dataset: Dataset,
        visit: &mut dyn FnMut(Image<'_>) -> Result<(), PullError>,
    ) -> Result<(), PullError> {
        visit(self.image(
            if self.inject_foreign {
                B.dataset
            } else {
                dataset
            },
            10,
        ))?;
        visit(self.image(dataset, 20))
    }
}

fn service() -> SyncService<Authority, Source> {
    SyncService::new(
        Authority {
            generation: 1,
            full: true,
            restricted: false,
        },
        Source {
            position: 0,
            reads: Arc::new(AtomicUsize::new(0)),
            inject_foreign: false,
        },
    )
}

#[derive(Default)]
struct Capture {
    reply: Option<Reply>,
    body: Vec<u8>,
    writes: usize,
    complete: bool,
    aborted: bool,
}
impl FinalWriter for Capture {
    fn begin(&mut self, reply: Reply) -> io::Result<()> {
        assert!(self.reply.replace(reply).is_none());
        Ok(())
    }
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.writes += 1;
        self.body.extend_from_slice(bytes);
        Ok(())
    }
    fn finish(&mut self) -> io::Result<()> {
        self.complete = true;
        Ok(())
    }
    fn abort(&mut self) {
        self.aborted = true;
    }
}

fn pull(service: &SyncService<Authority, Source>, scope: Scope, cursor: Option<Cursor>) -> Capture {
    let mut capture = Capture::default();
    service
        .emit(Pull { scope, cursor }, &scope, &mut capture)
        .unwrap();
    assert!(capture.complete);
    capture
}

fn apply(cache: &mut Materialized, capture: &Capture) -> Result<Applied, ClientError> {
    assert!(capture.complete);
    cache.apply(capture.reply.unwrap(), &capture.body)
}

#[test]
fn full_revoke_invalidates_queued_pull_and_erases_entire_scope() {
    let service = service();
    let mut a = Materialized::new(A);
    let mut b = Materialized::new(B);
    let initial = pull(&service, A, None);
    assert_eq!(apply(&mut a, &initial), Ok(Applied::Data));
    assert_eq!(a.row_count(), 2);
    assert_eq!(a.rollup_count(), 3);
    assert_eq!(a.rollup(0), 2);
    assert_eq!(a.row(20), Some(&[b'x'; 200][..]));
    apply(&mut b, &pull(&service, B, None)).unwrap();
    let queued = Pull {
        scope: A,
        cursor: a.cursor(),
    };
    service.update(|_, s| s.position = 1).unwrap();
    let delayed = pull(&service, A, queued.cursor);
    assert!(delayed.body.windows(11).any(|s| s == b"after image"));
    let reads = service
        .update(|auth, source| {
            auth.generation = 2;
            auth.full = false;
            source.reads.clone()
        })
        .unwrap();
    let before = reads.load(Ordering::SeqCst);
    let mut capture = Capture::default();
    let expected = ScopeReset {
        scope: A,
        generation: 2,
    };
    assert_eq!(
        service.emit(queued, &A, &mut capture).unwrap(),
        Reply::Reset(expected)
    );
    assert_eq!(capture.writes, 1);
    assert_eq!(capture.body, expected.encode());
    assert_eq!(capture.body.len(), 64);
    assert_eq!(reads.load(Ordering::SeqCst), before);
    assert_eq!(apply(&mut a, &capture), Ok(Applied::Reset));
    assert_eq!(
        (a.row_count(), a.rollup_count(), a.cursor(), a.generation()),
        (0, 0, None, Some(2))
    );
    for id in [10, 20] {
        assert_eq!(a.row(id), None);
    }
    for key in [0, 100, 200] {
        assert_eq!(a.rollup(key), 0);
    }
    for replay in [&capture, &initial, &delayed] {
        assert_eq!(apply(&mut a, replay), Ok(Applied::Ignored));
    }
    assert_eq!((a.row_count(), a.rollup_count()), (0, 0));
    assert_eq!(apply(&mut b, &capture), Err(ClientError::WrongScope));
    assert_eq!(b.row(10), Some(&b"tenant B private"[..]));
    assert_eq!((b.row_count(), b.rollup_count(), b.rollup(0)), (2, 3, 2));
    let mut denied = Capture::default();
    assert!(matches!(
        service.emit(
            Pull {
                scope: A,
                cursor: None
            },
            &A,
            &mut denied
        ),
        Err(PullError::Denied)
    ));
    assert!(denied.reply.is_none() && denied.body.is_empty());
    assert_eq!(reads.load(Ordering::SeqCst), before);
}

#[test]
fn partial_revoke_rebuilds_only_on_new_pull_and_reordered_reset_cannot_erase_new_data() {
    let service = service();
    let mut a = Materialized::new(A);
    let mut another = Materialized::new(OTHER_SESSION);
    apply(&mut a, &pull(&service, A, None)).unwrap();
    apply(&mut another, &pull(&service, OTHER_SESSION, None)).unwrap();
    service
        .update(|p, _| {
            p.generation += 1;
            p.restricted = true;
        })
        .unwrap();
    let reset = pull(&service, A, a.cursor());
    assert_eq!(apply(&mut another, &reset), Err(ClientError::WrongScope));
    assert_eq!(another.row_count(), 2);
    let fresh = pull(&service, A, None);
    assert_eq!(apply(&mut a, &fresh), Ok(Applied::Data));
    assert_eq!(apply(&mut a, &reset), Ok(Applied::Ignored));
    assert_eq!(
        (a.row_count(), a.rollup_count(), a.rollup(0), a.rollup(100)),
        (1, 2, 1, 0)
    );
    assert!(a.row(10).is_none() && a.row(20).is_some());
    let mut reset_first = Materialized::new(A);
    assert_eq!(apply(&mut reset_first, &reset), Ok(Applied::Reset));
    assert_eq!(apply(&mut reset_first, &fresh), Ok(Applied::Data));
    assert_eq!(reset_first.row_count(), 1);
}

#[test]
fn cursor_is_bound_and_never_authenticates_or_changes_watermark() {
    let service = service();
    let etag = OLD.to_etag();
    assert_eq!(Cursor::from_etag(&etag), Some(OLD));
    for invalid in [b"*".as_slice(), &etag[..83], &[etag, etag].concat()] {
        assert_eq!(Cursor::from_etag(invalid), None);
    }
    for (scope, credential, cursor) in [
        (B, B, OLD),
        (OTHER_VIEW, OTHER_VIEW, OLD),
        (OTHER_SESSION, OTHER_SESSION, OLD),
        (A, B, OLD),
        (
            A,
            A,
            Cursor {
                generation: 2,
                ..OLD
            },
        ),
        (A, A, Cursor { position: 1, ..OLD }),
    ] {
        let mut capture = Capture::default();
        assert!(
            service
                .emit(
                    Pull {
                        scope,
                        cursor: Some(cursor)
                    },
                    &credential,
                    &mut capture
                )
                .is_err()
        );
        assert!(capture.reply.is_none() && capture.body.is_empty());
    }
    let mut client = Materialized::new(A);
    let unchanged = pull(&service, A, Some(OLD));
    assert_eq!(apply(&mut client, &unchanged), Ok(Applied::Ignored));
    assert_eq!((client.cursor(), client.generation()), (None, None));
}

#[test]
fn delta_replay_missing_base_and_truncation_are_atomic() {
    let service = service();
    let initial = pull(&service, A, None);
    let mut client = Materialized::new(A);
    apply(&mut client, &initial).unwrap();
    service.update(|_, s| s.position = 1).unwrap();
    let delta = pull(&service, A, Some(OLD));
    let mut other = Materialized::new(A);
    assert_eq!(apply(&mut other, &delta), Err(ClientError::MissingBase));
    let malformed = &delta.body[..delta.body.len() - 1];
    assert_eq!(
        client.apply(delta.reply.unwrap(), malformed),
        Err(ClientError::InvalidBody)
    );
    assert_eq!(client.cursor(), Some(OLD));
    assert_eq!(client.row(20), Some(&[b'x'; 200][..]));
    assert_eq!(client.rollup(0), 2);
    assert_eq!(apply(&mut client, &delta), Ok(Applied::Data));
    assert_eq!(apply(&mut client, &delta), Ok(Applied::Ignored));
    assert_eq!(apply(&mut client, &initial), Ok(Applied::Ignored));
    assert_eq!(client.row(20), Some(&b"after image"[..]));
    service.update(|_, s| s.position = 3).unwrap();
    let gap = pull(&service, A, client.cursor());
    assert!(matches!(gap.reply, Some(Reply::Data { base: None, .. })));
    assert_eq!(apply(&mut client, &gap), Ok(Applied::Data));
}

#[test]
fn cross_tenant_source_records_never_reach_writer_and_abort_response() {
    let service = service();
    service
        .update(|_, s| {
            s.inject_foreign = true;
            s.position = 1;
        })
        .unwrap();
    for cursor in [None, Some(OLD)] {
        let mut capture = Capture::default();
        assert!(matches!(
            service.emit(Pull { scope: A, cursor }, &A, &mut capture),
            Err(PullError::ForeignImage)
        ));
        assert!(capture.body.is_empty() && !capture.complete && capture.aborted);
    }
}

#[test]
fn final_writer_and_revocation_commit_share_a_fence() {
    struct Paused {
        entered: Arc<Barrier>,
        release: Arc<Barrier>,
        pause: bool,
    }
    impl FinalWriter for Paused {
        fn begin(&mut self, _: Reply) -> io::Result<()> {
            Ok(())
        }
        fn write(&mut self, _: &[u8]) -> io::Result<()> {
            if self.pause {
                self.pause = false;
                self.entered.wait();
                self.release.wait();
            }
            Ok(())
        }
        fn finish(&mut self) -> io::Result<()> {
            Ok(())
        }
        fn abort(&mut self) {
            panic!("unexpected abort");
        }
    }
    let service = service();
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let (commit_tx, commit_rx) = mpsc::channel();
    let (attempt_tx, attempt_rx) = mpsc::channel();
    thread::scope(|s| {
        s.spawn(|| {
            let mut writer = Paused {
                entered: entered.clone(),
                release: release.clone(),
                pause: true,
            };
            service
                .emit(
                    Pull {
                        scope: A,
                        cursor: None,
                    },
                    &A,
                    &mut writer,
                )
                .unwrap();
        });
        entered.wait();
        let service = &service;
        s.spawn(move || {
            attempt_tx.send(()).unwrap();
            service
                .update(|a, _| {
                    a.generation = 2;
                    a.full = false;
                })
                .unwrap();
            commit_tx.send(()).unwrap();
        });
        attempt_rx.recv().unwrap();
        let blocked = commit_rx.try_recv().is_err();
        release.wait();
        assert!(blocked);
        commit_rx.recv().unwrap();
    });
    let reset = pull(&service, A, Some(OLD));
    assert_eq!(reset.body.len(), 64);
    assert!(matches!(reset.reply, Some(Reply::Reset(_))));
}
