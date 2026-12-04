use agent_telemetry::{
    Completion, Correlation, Details, DownstreamLeg, FirstPartyOrigins, LayerConfig,
    MAX_DIMENSIONS, MAX_TAIL, Operation, Outcome, Sampling, Scrubber, TraceParent, WideEventLayer,
    WideEventSink,
};
use std::{
    io,
    num::{NonZeroU32, NonZeroUsize},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::Notify;
use tracing_subscriber::prelude::*;
use url::Url;

const HEADER: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

#[test]
fn trace_context_and_origin_boundary() {
    let parsed = HEADER.parse::<TraceParent>().unwrap();
    assert_eq!(parsed.to_string(), HEADER);
    for invalid in [
        HEADER.to_ascii_uppercase(),
        HEADER.replace("00-", "ff-"),
        format!("{HEADER}-extra"),
        HEADER.replace(
            "4bf92f3577b34da6a3ce929d0e0e4736",
            "00000000000000000000000000000000",
        ),
        HEADER.replace("00f067aa0ba902b7", "0000000000000000"),
    ] {
        assert!(invalid.parse::<TraceParent>().is_err(), "{invalid}");
    }
    assert_eq!(
        format!("01{}-future", &HEADER[2..])
            .parse::<TraceParent>()
            .unwrap(),
        parsed
    );
    let parent = Correlation::extract([("tRaCePaReNt", HEADER)]).unwrap();
    assert!(Correlation::extract([("TRACEPARENT", HEADER), ("traceparent", HEADER)]).is_none());
    let first_party =
        FirstPartyOrigins::new([Url::parse("https://example.test/collector").unwrap()]);
    let mut headers = Vec::new();
    assert!(parent.inject(
        &Url::parse("https://example.test:443/any").unwrap(),
        &first_party,
        |k, v| headers.push((k, v))
    ));
    assert_eq!(headers[0].1, HEADER);
    assert_eq!(headers[1].1, &HEADER[3..35]);
    for url in [
        "http://example.test/",
        "https://example.test:444/",
        concat!("https://example.test", "@", "offline.invalid/"),
        "https://offline.invalid/",
        concat!("https", "://", "user", "@", "example.test/"),
    ] {
        assert!(
            !parent.inject(&Url::parse(url).unwrap(), &first_party, |_, _| panic!(
                "unexpected egress"
            ))
        );
    }
}

#[derive(Clone, Default)]
struct Capturing(Arc<Mutex<Vec<serde_json::Value>>>);
#[async_trait::async_trait]
impl WideEventSink for Capturing {
    async fn write_batch(&mut self, events: &[String]) -> io::Result<()> {
        self.0.lock().unwrap().extend(
            events
                .iter()
                .map(|line| serde_json::from_str(line).unwrap()),
        );
        Ok(())
    }
}

#[tokio::test]
async fn only_sealed_fields_and_error_tail_reach_json() {
    let sink = Capturing::default();
    let (layer, stats, worker) = WideEventLayer::new(
        LayerConfig {
            scrubber: Scrubber::new(["private_cluster".into(), "demoCredential".into()]),
            release_sha: Some("a".repeat(40)),
            ..LayerConfig::default()
        },
        sink.clone(),
        &tokio::runtime::Handle::current(),
    );
    let dispatch = tracing::Dispatch::new(tracing_subscriber::registry().with(layer));
    tracing::dispatcher::with_default(&dispatch, || {
        tracing::error!(target: "agent_telemetry::wide_event", body = "raw message", token = "fake credential");
        let mut op = Operation::with_parent(
            "private_cluster",
            "run",
            Some(Correlation::from_traceparent(HEADER).unwrap()),
        );
        let details = op.details();
        fn fill(details: &mut Details) {
            for i in 0..(MAX_TAIL + 2) {
                details.record(DownstreamLeg {
                    service: "demoCredential",
                    op: "read",
                    status: Outcome::Error,
                    latency_ms: i as f64,
                });
            }
            for (i, label) in [
                "prompt",
                "api_key",
                "token_value",
                "message_body",
                "metric4",
                "metric5",
                "metric6",
                "opaque_id",
            ]
            .into_iter()
            .enumerate()
            {
                assert!(details.dimension(label, i as u64));
            }
            assert_eq!(MAX_DIMENSIONS, 8);
            assert!(!details.dimension("over_budget", 1));
            assert!(!details.metric("not_finite", f64::NAN));
            assert!(details.leg(DownstreamLeg {
                service: "store",
                op: "get",
                status: Outcome::Ok,
                latency_ms: 0.9
            }));
        }
        fill(details);
        details.actuator_action = Some("Bearer fake credential");
        op.finish(Completion::error("sk-fixture-value"));
        let mut ok = Operation::start("service", "healthy");
        fill(ok.details());
        ok.finish(Completion::OK);
        drop(Operation::start("service", "cancelled"));
    });
    drop(dispatch);
    worker.await.unwrap();
    let seen = sink.0.lock().unwrap();
    assert_eq!(seen.len(), 3);
    let err = &seen[0];
    assert_eq!(err["schema"], "wide_event.v1");
    assert_eq!(err["trace_id"], &HEADER[3..35]);
    assert_eq!(err["request_id"], err["trace_id"]);
    assert_eq!(err["parent_span_id"], &HEADER[36..52]);
    assert_eq!(err["service"], "redacted");
    assert_eq!(err["error_code"], "redacted");
    assert_eq!(err["weight"], 1.0);
    assert!(err["latency_ms"].as_f64().unwrap() >= 0.0);
    assert_eq!(err["downstream_legs"][0]["op"], "get");
    assert_eq!(err["dimensions"]["opaque_id"], 7);
    assert_eq!(
        err["flight_recorder_tail"].as_array().unwrap().len(),
        MAX_TAIL
    );
    assert_eq!(err["flight_recorder_tail"][0]["latency_ms"], 2.0);
    assert!(
        !seen[1]
            .as_object()
            .unwrap()
            .contains_key("flight_recorder_tail")
    );
    assert_eq!(seen[2]["status"], "cancelled");
    let json = serde_json::to_string(&*seen).unwrap();
    for secret in [
        "raw message",
        "fake credential",
        "private_cluster",
        "demoCredential",
        "sk-fixture-value",
        "prompt",
        "message_body",
        "api_key",
        "token_value",
    ] {
        assert!(!json.contains(secret), "leaked {secret}");
    }
    assert_eq!(stats.dropped(), 0);
}

struct Stall {
    entered: Arc<Notify>,
    unstall: Arc<Notify>,
    output: Capturing,
    first: bool,
}
#[async_trait::async_trait]
impl WideEventSink for Stall {
    async fn write_batch(&mut self, events: &[String]) -> io::Result<()> {
        if self.first {
            self.first = false;
            self.entered.notify_one();
            self.unstall.notified().await;
            return Err(io::Error::other("collector unreachable"));
        }
        self.output.write_batch(events).await
    }
}

#[tokio::test]
async fn stall_retains_newest_and_recovers_without_producer_wait() {
    let entered = Arc::new(Notify::new());
    let unstall = Arc::new(Notify::new());
    let output = Capturing::default();
    let (layer, stats, worker) = WideEventLayer::new(
        LayerConfig {
            capacity: NonZeroUsize::new(2).unwrap(),
            ..LayerConfig::default()
        },
        Stall {
            entered: entered.clone(),
            unstall: unstall.clone(),
            output: output.clone(),
            first: true,
        },
        &tokio::runtime::Handle::current(),
    );
    let dispatch = tracing::Dispatch::new(tracing_subscriber::registry().with(layer));
    tracing::dispatcher::with_default(&dispatch, || {
        Operation::start("test", "first").finish(Completion::OK)
    });
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .unwrap();
    let producer = tokio::task::spawn_blocking(move || {
        tracing::dispatcher::with_default(&dispatch, || {
            for tag in ["second", "third", "fourth", "fifth"] {
                Operation::start("test", tag).finish(Completion::OK);
            }
        })
    });
    tokio::time::timeout(Duration::from_secs(2), producer)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stats.overflow(), 2);
    unstall.notify_one();
    tokio::time::timeout(Duration::from_secs(2), worker)
        .await
        .unwrap()
        .unwrap();
    let seen = output.0.lock().unwrap();
    assert_eq!(seen[0]["route_template"], "fourth");
    assert_eq!(seen[1]["route_template"], "fifth");
    assert_eq!(stats.export_lost(), 1);
    assert_eq!(stats.written(), 2);
}

#[tokio::test]
async fn failures_and_slow_tail_override_sampling() {
    let sink = Capturing::default();
    let (layer, stats, worker) = WideEventLayer::new(
        LayerConfig {
            sampling: Sampling::new(NonZeroU32::MAX, Duration::from_secs(1)),
            ..LayerConfig::default()
        },
        sink.clone(),
        &tokio::runtime::Handle::current(),
    );
    let dispatch = tracing::Dispatch::new(tracing_subscriber::registry().with(layer));
    tracing::dispatcher::with_default(&dispatch, || {
        Operation::start("test", "failed").finish(Completion::error("failed"));
        Operation::start("test", "invariant").finish(Completion {
            invariant_failed: true,
            ..Completion::OK
        });
        for _ in 0..64 {
            Operation::start("test", "fast").finish(Completion::OK);
        }
    });
    drop(dispatch);
    worker.await.unwrap();
    let seen = sink.0.lock().unwrap();
    assert_eq!(seen[0]["weight"], 1.0);
    assert_eq!(seen[1]["weight"], 1.0);
    assert!(stats.sampled_out() > 0);
}

#[cfg(feature = "http")]
#[tokio::test]
async fn http_export_times_out_and_next_batch_arrives_as_plain_json() {
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let destination =
        Url::parse(&format!("http://{}/events", listener.local_addr().unwrap())).unwrap();
    let origins = FirstPartyOrigins::new([destination.clone()]);
    let (observed, got_request) = tokio::sync::oneshot::channel();
    let server = std::thread::spawn(move || {
        let (stalled, _) = listener.accept().unwrap();
        let (mut recovered, _) = listener.accept().unwrap();
        drop(stalled);
        recovered
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut bytes = Vec::new();
        let (head, len) = loop {
            let mut chunk = [0; 1024];
            let n = recovered.read(&mut chunk).unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&chunk[..n]);
            if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&bytes[..end]).to_ascii_lowercase();
                assert!(head.contains("content-type: application/json"));
                assert!(!head.contains("content-encoding"));
                let len = head
                    .lines()
                    .find_map(|s| s.strip_prefix("content-length: "))
                    .unwrap()
                    .parse::<usize>()
                    .unwrap();
                break (end + 4, len);
            }
        };
        while bytes.len() < head + len {
            let mut chunk = [0; 1024];
            let n = recovered.read(&mut chunk).unwrap();
            assert_ne!(n, 0);
            bytes.extend_from_slice(&chunk[..n]);
        }
        let body: serde_json::Value = serde_json::from_slice(&bytes[head..head + len]).unwrap();
        assert_eq!(body[0]["route_template"], "recovered");
        recovered
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .unwrap();
        observed.send(()).unwrap();
    });
    let sink =
        agent_telemetry::HttpJsonBatch::new(destination, &origins, Duration::from_millis(150))
            .unwrap();
    let (layer, stats, worker) = WideEventLayer::new(
        LayerConfig::default(),
        sink,
        &tokio::runtime::Handle::current(),
    );
    let dispatch = tracing::Dispatch::new(tracing_subscriber::registry().with(layer));
    tracing::dispatcher::with_default(&dispatch, || {
        Operation::start("test", "first").finish(Completion::OK)
    });
    tokio::time::timeout(Duration::from_secs(3), async {
        while stats.export_lost() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    tracing::dispatcher::with_default(&dispatch, || {
        Operation::start("test", "recovered").finish(Completion::OK)
    });
    drop(dispatch);
    tokio::time::timeout(Duration::from_secs(3), got_request)
        .await
        .unwrap()
        .unwrap();
    worker.await.unwrap();
    server.join().unwrap();
    assert_eq!((stats.export_lost(), stats.written()), (1, 1));
}
