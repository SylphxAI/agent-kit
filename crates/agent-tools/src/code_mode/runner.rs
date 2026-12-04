//! Sandbox-side Programmatic Code Mode execution engines:
//! - [`CodeModeRunner::execute_batch`]: pure-Rust concurrent `Promise.all` batch execution
//! - [`CodeModeRunner::execute_js_stdio`]: host-free VM isolate over NDJSON stdio (Node / Bun / Deno)
//! - [`CodeModeRunner::serve_http_rpc`]: loopback/sandbox HTTP JSON-RPC 2.0 single & batch bridge
//! - [`CodeModeRunner::execute_in_sandbox`]: executes JS/TS strictly inside a remote [`WorkspaceBackend`]

use agent_telemetry::{Completion, Operation, record_failure};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
    net::SocketAddr,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{net::TcpListener, sync::oneshot, task::JoinSet};

use crate::{
    code_mode::{
        console::collect_console,
        contract::{CodeLimits, code_timeout_message, diagnose, truncate_json_output},
        protocol::{
            CodeExecRequest, CodeExecResult, JsonRpcPayload, JsonRpcResponse,
            JsonRpcResponsePayload, ToolCallRequest, ToolCallResponse,
        },
        registry::ToolDispatcher,
        sdk::SANDBOX_WORKER_JS,
        taint,
    },
    workspace::WorkspaceBackend,
};

/// Detected JavaScript/TypeScript sandbox runtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsRuntimeKind {
    Bun,
    Node,
    Deno,
}

/// Detect an available sandbox JS/TS runtime (`bun`, `node`, or `deno`) on `PATH`.
pub fn detect_js_runtime() -> Result<(PathBuf, JsRuntimeKind), String> {
    let candidates: &[(&str, JsRuntimeKind)] = &[
        ("bun", JsRuntimeKind::Bun),
        ("node", JsRuntimeKind::Node),
        ("deno", JsRuntimeKind::Deno),
    ];
    let path_env = std::env::var_os("PATH").unwrap_or_default();
    for (bin, kind) in candidates {
        for dir in std::env::split_paths(&path_env) {
            let candidate = dir.join(bin);
            if candidate.is_file() {
                return Ok((candidate, *kind));
            }
        }
    }
    Err("no supported JS/TS runtime (`bun`, `node`, or `deno`) found on PATH".into())
}

/// Unified sandbox-side Programmatic Code Mode runner.
#[derive(Clone, Debug)]
pub struct CodeModeRunner {
    dispatcher: ToolDispatcher,
    limits: CodeLimits,
}

impl CodeModeRunner {
    pub fn new(dispatcher: ToolDispatcher) -> Self {
        Self {
            dispatcher,
            limits: CodeLimits::default(),
        }
    }

    pub fn with_limits(mut self, limits: CodeLimits) -> Self {
        self.limits = limits;
        self
    }

    pub fn dispatcher(&self) -> &ToolDispatcher {
        &self.dispatcher
    }

    pub fn limits(&self) -> CodeLimits {
        self.limits
    }

    /// Evaluate a typed plan before dispatching any of its effects. Route keys
    /// bind a host-authorized sink and audience to exactly one mounted tool.
    /// Responses are for the trusted host only; they do not carry IFC labels.
    /// Effect admission is atomic; effects already dispatched cannot roll back.
    pub async fn execute_typed_plan(
        &self,
        plan: &taint::Expr,
        inputs: &[taint::Input],
        plan_label: taint::Label,
        policy: &taint::Policy,
        routes: &taint::Routes,
    ) -> Result<CodeExecResult, taint::Error> {
        self.execute_typed_plan_with_prechecker(
            plan,
            inputs,
            plan_label,
            policy,
            routes,
            &taint::DefaultPrechecker,
        )
        .await
    }

    /// Run the same typed boundary with a trusted host's structural checker.
    pub async fn execute_typed_plan_with_prechecker(
        &self,
        plan: &taint::Expr,
        inputs: &[taint::Input],
        plan_label: taint::Label,
        policy: &taint::Policy,
        routes: &taint::Routes,
        checker: &(dyn taint::StructuralPrechecker + Sync),
    ) -> Result<CodeExecResult, taint::Error> {
        let validated =
            taint::evaluate_labeled_with_prechecker(plan, inputs, policy, plan_label, checker)?;
        let cap = self.limits.resolve_tool_calls(None);
        if validated.intents.len() > cap {
            return Err(taint::Error::Budget);
        }
        let mut calls = Vec::with_capacity(validated.intents.len());
        for (index, intent) in validated.intents.into_iter().enumerate() {
            let route = routes
                .get(&intent.sink)
                .and_then(|destinations| destinations.get(&intent.destination))
                .ok_or(taint::Error::Capability)?;
            let handler = self
                .dispatcher
                .registry()
                .get(&route.namespace)
                .ok_or(taint::Error::Capability)?;
            if !handler
                .methods()
                .iter()
                .any(|method| method == &route.method)
            {
                return Err(taint::Error::Capability);
            }
            calls.push(ToolCallRequest::new(
                index as u64,
                &route.namespace,
                &route.method,
                intent.payload,
            ));
        }
        Ok(self.execute_batch(calls, None, None, None).await)
    }

    /// Pure-Rust concurrent `Promise.all` batch executor.
    ///
    /// Executes all calls in `calls` concurrently within `timeout_ms`, preserves
    /// deterministic input ordering, isolates per-call failures, and bounds output
    /// serialization strictly to `max_output_bytes`.
    pub async fn execute_batch(
        &self,
        calls: Vec<ToolCallRequest>,
        timeout_ms: Option<u64>,
        max_output_bytes: Option<usize>,
        max_tool_calls: Option<usize>,
    ) -> CodeExecResult {
        let started = Instant::now();
        let effective_timeout = self.limits.resolve_timeout_ms(timeout_ms);
        let effective_output = self.limits.resolve_output_bytes(max_output_bytes);
        let effective_calls = self.limits.resolve_tool_calls(max_tool_calls);
        let counter = Arc::new(AtomicUsize::new(0));

        let fut = self
            .dispatcher
            .dispatch_batch(calls, effective_calls, Some(&counter));

        match tokio::time::timeout(Duration::from_millis(effective_timeout), fut).await {
            Ok(responses) => {
                let raw_val = serde_json::to_value(&responses).unwrap_or(Value::Null);
                let bounded = truncate_json_output(raw_val, effective_output);
                let all_ok = responses.iter().all(|r| r.ok);
                CodeExecResult {
                    ok: all_ok,
                    result: bounded.value,
                    logs: Vec::new(),
                    log_artifact: None,
                    logs_incomplete: false,
                    duration_ms: started.elapsed().as_millis() as u64,
                    truncated: bounded.truncated,
                    original_bytes: bounded.original_bytes,
                    tool_calls: counter.load(Ordering::SeqCst),
                    error: if all_ok {
                        None
                    } else {
                        Some("one or more batched tool calls failed".into())
                    },
                    fix: None,
                }
            }
            Err(_) => CodeExecResult {
                ok: false,
                result: Value::Null,
                logs: Vec::new(),
                log_artifact: None,
                logs_incomplete: false,
                duration_ms: started.elapsed().as_millis() as u64,
                truncated: false,
                original_bytes: 0,
                tool_calls: counter.load(Ordering::SeqCst),
                error: Some(code_timeout_message(
                    effective_timeout,
                    timeout_ms,
                    self.limits.max_ms,
                )),
                fix: None,
            },
        }
    }

    /// Execute a JS/TS snippet in a host-free sandboxed isolate over NDJSON stdio.
    ///
    /// - Clears child environment (`env_clear()`).
    /// - Scrubs `process`, `require`, `Bun`, `Deno`, `fetch`, and `WebSocket` inside VM.
    /// - Dispatches `Promise.all` batches concurrently through [`ToolDispatcher`].
    /// - Enforces wall-time timeout (killing the entire Unix process group on expiry),
    ///   max tool call cap, and bounded UTF-8 output truncation.
    pub async fn execute_js_stdio(&self, request: CodeExecRequest) -> CodeExecResult {
        let started = Instant::now();
        let timeout_ms = self.limits.resolve_timeout_ms(request.timeout_ms);
        let max_output_bytes = self.limits.resolve_output_bytes(request.max_output_bytes);
        let max_tool_calls = self.limits.resolve_tool_calls(request.max_tool_calls);

        let (runtime_bin, kind) = match detect_js_runtime() {
            Ok(rt) => rt,
            Err(err) => {
                return CodeExecResult {
                    ok: false,
                    result: Value::Null,
                    logs: Vec::new(),
                    log_artifact: None,
                    logs_incomplete: false,
                    duration_ms: 0,
                    truncated: false,
                    original_bytes: 0,
                    tool_calls: 0,
                    error: Some(err),
                    fix: None,
                };
            }
        };

        let spool = match tempfile::Builder::new()
            .prefix("agent-code-console-")
            .tempfile()
        {
            Ok(file) => file,
            Err(err) => {
                return error_result(
                    started,
                    &format!("failed to create console log spool: {err}"),
                    0,
                );
            }
        };
        let mut cmd = Command::new(&runtime_bin);
        cmd.env_clear()
            .env("AGENT_CODE_CONSOLE_FILE", spool.path())
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .env("NODE_NO_WARNINGS", "1");
        if let Some(home) = std::env::var_os("HOME") {
            cmd.env("HOME", home);
        }
        match kind {
            JsRuntimeKind::Node => {
                cmd.arg("--no-warnings").arg("-e").arg(SANDBOX_WORKER_JS);
            }
            JsRuntimeKind::Bun => {
                cmd.arg("-e").arg(SANDBOX_WORKER_JS);
            }
            JsRuntimeKind::Deno => {
                cmd.args(["eval", "--no-prompt", SANDBOX_WORKER_JS]);
            }
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;
            cmd.process_group(0);
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                return CodeExecResult {
                    ok: false,
                    result: Value::Null,
                    logs: Vec::new(),
                    log_artifact: None,
                    logs_incomplete: false,
                    duration_ms: started.elapsed().as_millis() as u64,
                    truncated: false,
                    original_bytes: 0,
                    tool_calls: 0,
                    error: Some(format!(
                        "failed to spawn JS isolate ({}): {e}",
                        runtime_bin.display()
                    )),
                    fix: None,
                };
            }
        };

        let Some(mut child_stdin) = child.stdin.take() else {
            return error_result(started, "isolate stdin unavailable", 0);
        };
        let Some(child_stdout) = child.stdout.take() else {
            return error_result(started, "isolate stdout unavailable", 0);
        };
        let Some(child_stderr) = child.stderr.take() else {
            return error_result(started, "isolate stderr unavailable", 0);
        };
        let mut child_guard = ChildGroupGuard { child: Some(child) };

        let specs = self.dispatcher.specs();
        let start_frame = json!({
            "type": "start",
            "code": request.code,
            "namespaces": specs,
        });
        let Ok(mut line) = serde_json::to_vec(&start_frame) else {
            return error_result(started, "failed to serialize start frame", 0);
        };
        line.push(b'\n');
        if let Err(e) = child_stdin
            .write_all(&line)
            .and_then(|()| child_stdin.flush())
        {
            return error_result(started, &format!("failed sending code to isolate: {e}"), 0);
        }

        let shared_stdin = Arc::new(Mutex::new(child_stdin));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let reader = agent_telemetry::spawn_thread(move || {
            for line in BufReader::new(child_stdout).lines() {
                let frame = line.map_err(|_| "isolate_stdout_failed").and_then(|line| {
                    serde_json::from_str::<Value>(&line).map_err(|_| "isolate_frame_invalid")
                });
                let failed = frame.is_err();
                if tx.send(frame).is_err() || failed {
                    break;
                }
            }
        });
        if reader.is_err() {
            return error_result(started, "cannot spawn isolate frame reader", 0);
        }
        let stderr_handle = agent_telemetry::spawn_thread(move || {
            use std::io::Read as _;
            let mut buf = Vec::new();
            child_stderr.take(16 * 1024).read_to_end(&mut buf)?;
            Ok::<_, std::io::Error>(String::from_utf8_lossy(&buf).into_owned())
        });
        let Ok(stderr_handle) = stderr_handle else {
            return error_result(started, "cannot spawn isolate diagnostic reader", 0);
        };

        let call_counter = Arc::new(AtomicUsize::new(0));
        let mut in_flight = JoinSet::new();
        let dispatcher = self.dispatcher.clone();
        let operation = Operation::start("agent-tools", "isolate.execute");

        let drive = async {
            loop {
                let msg = tokio::select! {
                    msg = rx.recv() => msg.ok_or("isolate_closed")?.inspect_err(|code| record_failure("agent-tools", "isolate.read", code))?,
                    result = in_flight.join_next(), if !in_flight.is_empty() => {
                        if !matches!(result, Some(Ok(Ok(())))) {
                            record_failure("agent-tools", "isolate.reply", "isolate_reply_failed");
                            return Err("failed delivering tool reply to the code isolate".to_owned());
                        }
                        continue;
                    }
                };
                let (mut calls, single) = match msg.get("type").and_then(Value::as_str) {
                    Some("batch") => (
                        serde_json::from_value::<Vec<ToolCallRequest>>(
                            msg.get("calls").cloned().unwrap_or(Value::Null),
                        )
                        .map_err(|_| "invalid isolate batch")?,
                        false,
                    ),
                    Some("call") => (
                        vec![
                            serde_json::from_value::<ToolCallRequest>(msg)
                                .map_err(|_| "invalid isolate call")?,
                        ],
                        true,
                    ),
                    Some("done") => return Ok(msg),
                    _ => return Err("invalid isolate frame kind".into()),
                };
                // The sandbox serializes intent, not trusted host context.
                for call in &mut calls {
                    call.correlation = operation.correlation();
                }
                let d = dispatcher.clone();
                let counter = Arc::clone(&call_counter);
                let stdin_ref = Arc::clone(&shared_stdin);
                in_flight.spawn(operation.scope(async move {
                    let mut replies = d.dispatch_batch(calls, max_tool_calls, Some(&counter)).await;
                    let frame = if single {
                        let reply = replies.pop().ok_or_else(|| std::io::Error::other("missing tool reply"))?;
                        json!({"type":"reply", "id":reply.id, "ok":reply.ok, "result":reply.result, "error":reply.error})
                    } else { json!({"type":"batch_reply", "replies":replies}) };
                    let mut guard = stdin_ref.lock().map_err(|_| std::io::Error::other("isolate pipe unavailable"))?;
                    writeln!(guard, "{frame}")?;
                    guard.flush()
                }));
            }
        };

        let outcome =
            tokio::time::timeout(Duration::from_millis(timeout_ms), operation.scope(drive)).await;
        operation.finish(match &outcome {
            Ok(Ok(reply)) if reply.get("ok").and_then(Value::as_bool) == Some(true) => {
                Completion::OK
            }
            Ok(Ok(_)) => Completion::error("code_execution_failed"),
            Ok(Err(_)) => Completion::error("isolate_protocol_failed"),
            Err(_) => Completion::error("isolate_timeout"),
        });
        in_flight.abort_all();
        // Drop stdin before stopping child so well-behaved runtimes see EOF cleanly.
        drop(shared_stdin);

        let total_calls = call_counter.load(Ordering::SeqCst);
        child_guard.stop();
        let interrupted = !matches!(outcome, Ok(Ok(_)));
        let (mut result, log_error) = match outcome {
            Ok(Ok(done_msg)) => {
                let log_error = done_msg
                    .get("logError")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let ok = done_msg.get("ok").and_then(Value::as_bool).unwrap_or(false);
                let result = if ok {
                    let raw = done_msg.get("result").cloned().unwrap_or(Value::Null);
                    let bounded = truncate_json_output(raw, max_output_bytes);
                    CodeExecResult {
                        ok: true,
                        result: bounded.value,
                        logs: Vec::new(),
                        log_artifact: None,
                        logs_incomplete: false,
                        duration_ms: started.elapsed().as_millis() as u64,
                        truncated: bounded.truncated,
                        original_bytes: bounded.original_bytes,
                        tool_calls: total_calls,
                        error: None,
                        fix: None,
                    }
                } else {
                    let err = done_msg
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown code execution error");
                    let compile = done_msg.get("phase").and_then(Value::as_str) == Some("compile");
                    let mut result = error_result(started, err, total_calls);
                    result.fix = diagnose(&request.code, err, compile, &specs);
                    result
                };
                (result, log_error)
            }
            Ok(Err(err)) => {
                let stderr = match stderr_handle.join() {
                    Ok(Ok(stderr)) => stderr,
                    _ => {
                        record_failure("agent-tools", "isolate.stderr", "diagnostic_read_failed");
                        String::new()
                    }
                };
                let full_err = if stderr.trim().is_empty() {
                    err
                } else {
                    format!("{err}: {}", stderr.trim())
                };
                (error_result(started, &full_err, total_calls), None)
            }
            Err(_) => (
                error_result(
                    started,
                    &code_timeout_message(timeout_ms, request.timeout_ms, self.limits.max_ms),
                    total_calls,
                ),
                None,
            ),
        };

        let mut capture_error = log_error;
        match collect_console(spool, max_output_bytes) {
            Ok(capture) => {
                result.logs = capture.logs;
                result.log_artifact = capture.artifact;
                if capture.partial_record && !interrupted && capture_error.is_none() {
                    capture_error = Some("console log spool ended with a partial record".into());
                }
            }
            Err(err) => {
                let message = format!("failed to read or retain console log spool: {err}");
                capture_error = Some(match capture_error {
                    Some(first) => format!("{first}; {message}"),
                    None => message,
                });
            }
        }
        result.logs_incomplete = interrupted || capture_error.is_some();
        if let Some(message) = capture_error {
            result.ok = false;
            result.error = Some(match result.error.take() {
                Some(err) => format!("{err}; {message}"),
                None => message,
            });
        }
        result
    }

    /// Execute a JS/TS snippet strictly **inside** the target [`WorkspaceBackend`]
    /// (for Docker / RemoteSandbox backends, running the JS runtime inside the
    /// remote sandbox container rather than on the coordinator host).
    ///
    /// Note: this mode passes the snippet directly to the sandbox's runtime via
    /// `WorkspaceBackend::exec` against a sandbox-reachable `rpc_endpoint` (or
    /// pure compute if no RPC endpoint is supplied), never reading coordinator
    /// host files.
    pub async fn execute_in_sandbox(
        &self,
        backend: Arc<dyn WorkspaceBackend>,
        rpc_endpoint: Option<(String, String)>,
        request: CodeExecRequest,
    ) -> CodeExecResult {
        let started = Instant::now();
        let timeout_ms = self.limits.resolve_timeout_ms(request.timeout_ms);
        let max_output_bytes = self.limits.resolve_output_bytes(request.max_output_bytes);
        let specs = self.dispatcher.specs();
        let script = build_sandbox_exec_script(&request.code, rpc_endpoint.as_ref(), &specs);
        let encoded = crate::encoding::base64_encode(script.as_bytes());
        let cmd = format!(
            "RT=$(command -v bun || command -v node || command -v deno); \
             if [ -z \"$RT\" ]; then echo 'no js runtime in sandbox' >&2; exit 127; fi; \
             printf '%s' '{encoded}' | base64 -d | \"$RT\" -"
        );

        let res = tokio::task::spawn_blocking(move || backend.exec(&cmd, None, Some(timeout_ms)))
            .await
            .map_err(|e| format!("sandbox exec task failed: {e}"))
            .and_then(|r| r);

        match res {
            Ok(out) => {
                if out.exit_code != 0 {
                    let msg = if out.stderr.trim().is_empty() {
                        format!("sandbox runtime exited with status {}", out.exit_code)
                    } else {
                        out.stderr.trim().to_owned()
                    };
                    return error_result(started, &msg, 0);
                }
                let parsed: Value = serde_json::from_str(out.stdout.trim()).unwrap_or_else(
                    |_| json!({ "ok": true, "result": out.stdout.trim(), "logs": [] }),
                );
                let ok = parsed.get("ok").and_then(Value::as_bool).unwrap_or(true);
                let logs = parsed
                    .get("logs")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                if !ok {
                    let err = parsed
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("sandbox execution error")
                        .to_owned();
                    return CodeExecResult {
                        ok: false,
                        result: Value::Null,
                        logs,
                        log_artifact: None,
                        logs_incomplete: false,
                        duration_ms: started.elapsed().as_millis() as u64,
                        truncated: false,
                        original_bytes: 0,
                        tool_calls: 0,
                        error: Some(err),
                        fix: None,
                    };
                }
                let raw_val = parsed.get("result").cloned().unwrap_or(Value::Null);
                let bounded = truncate_json_output(raw_val, max_output_bytes);
                CodeExecResult {
                    ok: true,
                    result: bounded.value,
                    logs,
                    log_artifact: None,
                    logs_incomplete: false,
                    duration_ms: started.elapsed().as_millis() as u64,
                    truncated: bounded.truncated,
                    original_bytes: bounded.original_bytes,
                    tool_calls: 0,
                    error: None,
                    fix: None,
                }
            }
            Err(err) => error_result(started, &err, 0),
        }
    }

    /// Start a sandbox loopback HTTP JSON-RPC 2.0 server (`POST /rpc`) authenticated
    /// with a per-session bearer token, supporting both single calls and concurrent
    /// `Promise.all` JSON-RPC 2.0 array batches.
    pub async fn serve_http_rpc(&self, bind_addr: SocketAddr) -> Result<RpcHttpServer, String> {
        let token = format!("rpc_{}", uuid::Uuid::now_v7());
        let state = Arc::new(HttpRpcState {
            dispatcher: self.dispatcher.clone(),
            token: token.clone(),
            max_batch_calls: self.limits.max_tool_calls,
        });
        let app = Router::new()
            .route("/rpc", post(handle_http_rpc))
            .with_state(state);
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| format!("failed to bind sandbox HTTP RPC on {bind_addr}: {e}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("failed reading bound socket addr: {e}"))?;
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server = Operation::start("agent-tools", "rpc.serve");
        tokio::spawn(async move {
            let result = server
                .scope(async move {
                    axum::serve(listener, app)
                        .with_graceful_shutdown(async move {
                            match shutdown_rx.await {
                                Ok(()) | Err(_) => {}
                            }
                        })
                        .await
                })
                .await;
            server.finish(if result.is_ok() {
                Completion::OK
            } else {
                Completion::error("rpc_server_failed")
            });
        });
        Ok(RpcHttpServer {
            addr: local_addr,
            token,
            shutdown: Some(shutdown_tx),
        })
    }
}

/// Running loopback/sandbox HTTP JSON-RPC 2.0 server handle.
#[derive(Debug)]
pub struct RpcHttpServer {
    addr: SocketAddr,
    token: String,
    shutdown: Option<oneshot::Sender<()>>,
}

impl RpcHttpServer {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn endpoint_url(&self) -> String {
        format!("http://{}/rpc", self.addr)
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn shutdown(&mut self) {
        // A closed receiver means the server is already stopped.
        if let Some(tx) = self.shutdown.take() {
            match tx.send(()) {
                Ok(()) | Err(()) => {}
            }
        }
    }
}

impl Drop for RpcHttpServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct HttpRpcState {
    dispatcher: ToolDispatcher,
    token: String,
    max_batch_calls: usize,
}

async fn handle_http_rpc(
    State(state): State<Arc<HttpRpcState>>,
    headers: HeaderMap,
    Json(payload): Json<JsonRpcPayload>,
) -> Result<Json<JsonRpcResponsePayload>, (StatusCode, String)> {
    let expected = format!("Bearer {}", state.token);
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if auth != expected {
        return Err((StatusCode::UNAUTHORIZED, "invalid bearer token".into()));
    }

    match payload {
        JsonRpcPayload::Single(req) => {
            let resp = match ToolCallRequest::from_compound(req.id.clone(), &req.method, req.params)
            {
                Ok(call) => state.dispatcher.dispatch_one(call).await,
                Err(err) => ToolCallResponse::err(req.id, err),
            };
            Ok(Json(JsonRpcResponsePayload::Single(resp.into())))
        }
        JsonRpcPayload::Batch(reqs) => {
            if reqs.len() > state.max_batch_calls {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!(
                        "batch size {} exceeds limit {}",
                        reqs.len(),
                        state.max_batch_calls
                    ),
                ));
            }
            let mut valid_calls = Vec::new();
            let mut slot_map: Vec<Result<usize, ToolCallResponse>> = Vec::with_capacity(reqs.len());
            for req in reqs {
                match ToolCallRequest::from_compound(req.id.clone(), &req.method, req.params) {
                    Ok(call) => {
                        slot_map.push(Ok(valid_calls.len()));
                        valid_calls.push(call);
                    }
                    Err(err) => slot_map.push(Err(ToolCallResponse::err(req.id, err))),
                }
            }
            let dispatched = state
                .dispatcher
                .dispatch_batch(valid_calls, state.max_batch_calls, None)
                .await;
            let mut dispatched_opts: Vec<Option<ToolCallResponse>> =
                dispatched.into_iter().map(Some).collect();
            let responses: Vec<JsonRpcResponse> = slot_map
                .into_iter()
                .map(|slot| match slot {
                    Ok(i) => dispatched_opts[i].take().expect("unique batch slot").into(),
                    Err(err_resp) => err_resp.into(),
                })
                .collect();
            Ok(Json(JsonRpcResponsePayload::Batch(responses)))
        }
    }
}

fn build_sandbox_exec_script(
    user_code: &str,
    rpc: Option<&(String, String)>,
    specs: &[crate::code_mode::registry::NamespaceSpec],
) -> String {
    let endpoint_json =
        serde_json::to_string(&rpc.map(|(u, _)| u.as_str())).unwrap_or("null".into());
    let token_json = serde_json::to_string(&rpc.map(|(_, t)| t.as_str())).unwrap_or("null".into());
    let specs_json = serde_json::to_string(specs).unwrap_or("[]".into());
    let code_json = serde_json::to_string(user_code).unwrap_or("\"\"".into());
    format!(
        r#"
(async () => {{
  const endpoint = {endpoint_json};
  const token = {token_json};
  const specs = {specs_json};
  const logs = [];
  let nextId = 1;
  let queue = [];
  let scheduled = false;

  async function flush() {{
    scheduled = false;
    const batch = queue;
    queue = [];
    if (batch.length === 0) return;
    if (!endpoint) {{
      for (const item of batch) item.reject(new Error("no sandbox RPC endpoint configured"));
      return;
    }}
    const payload = batch.length === 1
      ? {{ jsonrpc: "2.0", id: batch[0].id, method: batch[0].method, params: batch[0].params }}
      : batch.map((c) => ({{ jsonrpc: "2.0", id: c.id, method: c.method, params: c.params }}));
    try {{
      const resp = await fetch(endpoint, {{
        method: "POST",
        headers: {{
          "content-type": "application/json",
          ...(token ? {{ authorization: `Bearer ${{token}}` }} : {{}}),
        }},
        body: JSON.stringify(payload),
      }});
      const data = await resp.json();
      const replies = Array.isArray(data) ? data : [data];
      const byId = new Map(replies.map((r) => [r.id, r]));
      for (const item of batch) {{
        const reply = byId.get(item.id);
        if (!reply) item.reject(new Error(`missing reply for id ${{item.id}}`));
        else if (reply.error) item.reject(new Error(reply.error.message || JSON.stringify(reply.error)));
        else item.resolve(reply.result);
      }}
    }} catch (err) {{
      for (const item of batch) item.reject(err);
    }}
  }}

  const invoke = (ns, method, params) => new Promise((resolve, reject) => {{
    const id = nextId++;
    queue.push({{ id, method: `${{ns}}.${{method}}`, params: params ?? {{}}, resolve, reject }});
    if (!scheduled) {{
      scheduled = true;
      queueMicrotask(flush);
    }}
  }});

  const tools = {{ call: invoke }};
  for (const spec of specs) {{
    const nsObj = {{}};
    for (const m of spec.methods) {{
      nsObj[m] = (params) => invoke(spec.namespace, m, params ?? {{}});
    }}
    tools[spec.namespace] = Object.freeze(nsObj);
    globalThis[spec.namespace] = tools[spec.namespace];
  }}
  globalThis.tools = Object.freeze(tools);
  const userConsole = {{
    log: (...a) => logs.push(a.map(String).join(" ")),
    info: (...a) => logs.push("[info] " + a.map(String).join(" ")),
    warn: (...a) => logs.push("[warn] " + a.map(String).join(" ")),
    error: (...a) => logs.push("[error] " + a.map(String).join(" ")),
  }};

  try {{
    const fn = new Function("tools", "console", "return (async () => {{\n" + {code_json} + "\n}})();");
    const result = await fn(globalThis.tools, userConsole);
    process.stdout.write(JSON.stringify({{ ok: true, result: result === undefined ? null : result, logs }}) + "\n");
  }} catch (err) {{
    process.stdout.write(JSON.stringify({{ ok: false, error: err && err.stack ? String(err.stack) : String(err), logs }}) + "\n");
  }}
}})();
"#
    )
}

fn error_result(started: Instant, message: &str, tool_calls: usize) -> CodeExecResult {
    CodeExecResult {
        ok: false,
        result: Value::Null,
        logs: Vec::new(),
        log_artifact: None,
        logs_incomplete: false,
        duration_ms: started.elapsed().as_millis() as u64,
        truncated: false,
        original_bytes: 0,
        tool_calls,
        error: Some(message.to_owned()),
        fix: None,
    }
}

struct ChildGroupGuard {
    child: Option<Child>,
}

impl ChildGroupGuard {
    fn stop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        #[cfg(unix)]
        {
            if let Ok(pgid) = i32::try_from(child.id())
                && pgid > 0
            {
                // SAFETY: sending signals to the process group created for this child.
                unsafe {
                    libc::kill(-pgid, libc::SIGTERM);
                }
                let deadline = Instant::now() + Duration::from_millis(250);
                while Instant::now() < deadline {
                    if let Ok(Some(_)) = child.try_wait() {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                unsafe {
                    libc::kill(-pgid, libc::SIGKILL);
                }
            }
        }
        if let Err(error) = child.kill()
            && error.kind() != std::io::ErrorKind::InvalidInput
        {
            record_failure("agent-tools", "isolate.stop", "child_kill_failed");
        }
        if child.wait().is_err() {
            record_failure("agent-tools", "isolate.stop", "child_wait_failed");
        }
    }
}

impl Drop for ChildGroupGuard {
    fn drop(&mut self) {
        self.stop();
    }
}
