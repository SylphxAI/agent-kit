#![cfg(unix)]

use agent_channels::connector::{
    ChannelConnector, ChannelKind, ChannelTransport, Connector, DeliveryContext, DeliveryError,
    DeliveryRequest, DeliveryResponse, OutboundAuth, OutboundMessage, Secret,
    normalize_discord_gateway_message,
};
use agent_ingress::{
    ChatType, InMemoryIngressBlockStore, IngressBlockStore, IngressDecision, SenderIdentity,
    SenderRelationship,
};
use agent_memory::protocol::{
    Client, Reply, Request, Status, decode_correlated_request, encode_reply,
};
use agent_telemetry::{Correlation, FirstPartyOrigins, LayerConfig, WideEventLayer, WideEventSink};
use agent_tools::code_mode::{ToolCallRequest, ToolRegistry};
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, BufReader, Write},
    os::unix::net::UnixListener,
    sync::{Arc, Mutex},
    time::Duration,
};
use tracing_subscriber::prelude::*;

#[derive(Clone, Default)]
struct Capturing(Arc<Mutex<Vec<Value>>>);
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

struct Provider;
#[async_trait::async_trait]
impl ChannelTransport for Provider {
    async fn post(&self, mut request: DeliveryRequest) -> Result<DeliveryResponse, DeliveryError> {
        assert_eq!(request.correlation, Correlation::current());
        assert!(request.correlation.is_some());
        assert!(!request.inject_correlation(
            &url::Url::parse("https://offline.invalid/").unwrap(),
            &FirstPartyOrigins::new([url::Url::parse("https://example.test/").unwrap()])
        ));
        assert!(
            !request
                .headers
                .iter()
                .any(|(key, _)| *key == "traceparent" || *key == "x-request-id")
        );
        Ok(DeliveryResponse {
            status: 403,
            retry_after: None,
            body: br#"{"message":"fixture provider response"}"#.to_vec(),
        })
    }
}

#[tokio::test]
async fn channel_ingress_tool_memory_and_delivery_share_a_payload_free_trace() {
    const BODY: &str = "fixture raw message body";
    const TOKEN: &str = "fixtureCredentialNotForLogging";
    const TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let root = Correlation::extract([("traceparent", TRACEPARENT)]).unwrap();
    let sink = Capturing::default();
    let (layer, stats, worker) = WideEventLayer::new(
        LayerConfig::default(),
        sink.clone(),
        &tokio::runtime::Handle::current(),
    );
    let dispatch = tracing::Dispatch::new(tracing_subscriber::registry().with(layer));
    let event = tracing::dispatcher::with_default(&dispatch, || {
        root.in_scope(|| {
        normalize_discord_gateway_message(&serde_json::to_vec(&json!({"op": 0, "t": "MESSAGE_CREATE", "d": {"id":"1", "channel_id":"2", "author":{"id":"3"}, "content":BODY}})).unwrap()).unwrap().unwrap()
    })
    });
    let event: agent_channels::connector::InboundEvent =
        serde_json::from_value(serde_json::to_value(event).unwrap()).unwrap();
    let correlation = event.correlation.unwrap();
    let operation = tracing::dispatcher::with_default(&dispatch, || {
        agent_telemetry::Operation::with_parent("test-host", "turn", Some(correlation))
    });
    let turn = operation.correlation().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("memory.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = tracing::dispatcher::with_default(&dispatch, || {
        agent_telemetry::spawn_thread(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&stream).read_line(&mut line).unwrap();
            let (request, parent) = decode_correlated_request(&line).unwrap();
            assert_eq!(request, Request::Status);
            let op = agent_telemetry::Operation::with_parent("memory-fixture", "status", parent);
            stream
                .write_all(
                    encode_reply(&Ok(Reply::Status {
                        status: Status::default(),
                    }))
                    .unwrap()
                    .as_bytes(),
                )
                .unwrap();
            op.finish(agent_telemetry::Completion::OK);
        })
        .unwrap()
    });
    operation
        .scope(async {
            let decision = InMemoryIngressBlockStore::new()
                .is_blocked(
                    &SenderIdentity {
                        channel: "discord".into(),
                        sender_id: "3".into(),
                        chat_id: Some("2".into()),
                        username: None,
                        display_name: None,
                        chat_type: ChatType::Group,
                        relationship: SenderRelationship::Stranger,
                    },
                    42,
                )
                .await
                .unwrap();
            assert_eq!(decision, IngressDecision::Allow);
            let tool = agent_tools::code_mode::FnNamespaceHandler::new(
                "memory",
                &["status"],
                move |_, _| {
                    let socket = socket.clone();
                    async move {
                        tokio::task::yield_now().await;
                        Client::new(socket, Duration::from_secs(2))
                            .call(&Request::Status)
                            .map_err(agent_tools::code_mode::ToolError::Execution)?;
                        Ok(json!("ok"))
                    }
                },
            );
            let dispatcher = ToolRegistry::new()
                .with_namespace(Arc::new(tool))
                .into_dispatcher();
            let request =
                ToolCallRequest::new(1_u64, "memory", "status", json!({"raw_prompt": BODY}));
            let request = serde_json::from_slice(&serde_json::to_vec(&request).unwrap()).unwrap();
            assert!(dispatcher.dispatch_one(request).await.ok);
        })
        .await;
    operation.finish(agent_telemetry::Completion::OK);
    let outbound = tracing::dispatcher::with_default(&dispatch, || {
        agent_telemetry::Operation::with_parent("test-host", "reply", Some(turn))
    });
    let connector = Connector::new(
        ChannelKind::Discord,
        None,
        Some(OutboundAuth::Discord {
            bot_token: Secret::new(TOKEN),
        }),
    )
    .unwrap();
    let message = OutboundMessage {
        correlation: Some(turn),
        address: event.address,
        content: event.content,
    };
    assert_eq!(
        outbound
            .scope(connector.deliver(
                &Provider,
                &message,
                DeliveryContext {
                    delivery_id: "fixture-delivery",
                    unix_seconds: 10
                }
            ))
            .await,
        Err(DeliveryError::Permanent)
    );
    outbound.finish(agent_telemetry::Completion::OK);
    server.join().unwrap();
    drop(dispatch);
    worker.await.unwrap();
    let events = sink.0.lock().unwrap();
    let lookup = |service: &str| events.iter().find(|row| row["service"] == service).unwrap();
    let channel = events
        .iter()
        .find(|row| row["route_template"] == "gateway.message_create")
        .unwrap();
    let delivered = events
        .iter()
        .find(|row| row["route_template"] == "deliver")
        .unwrap();
    assert_eq!(events.len(), 8);
    assert_eq!(channel["parent_span_id"], &TRACEPARENT[36..52]);
    assert_eq!(lookup("test-host")["parent_span_id"], channel["span_id"]);
    assert_eq!(
        lookup("agent-ingress")["parent_span_id"],
        lookup("test-host")["span_id"]
    );
    assert_eq!(
        lookup("agent-tools")["parent_span_id"],
        lookup("test-host")["span_id"]
    );
    assert_eq!(
        lookup("agent-memory")["parent_span_id"],
        lookup("agent-tools")["span_id"]
    );
    assert_eq!(
        lookup("memory-fixture")["parent_span_id"],
        lookup("agent-memory")["span_id"]
    );
    assert_eq!(delivered["status_code"], 403);
    assert_eq!(delivered["error_code"], "provider_refused");
    for row in events.iter() {
        assert_eq!(row["trace_id"], &TRACEPARENT[3..35]);
        assert_eq!(row["request_id"], row["trace_id"]);
    }
    let json = serde_json::to_string(&*events).unwrap();
    for payload in [BODY, TOKEN, "fixture provider response"] {
        assert!(!json.contains(payload));
    }
    assert_eq!(stats.dropped(), 0);
}
