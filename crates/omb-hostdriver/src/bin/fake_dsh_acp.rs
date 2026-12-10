//! In-repository ACP stand-in for DeepSeek Harness (`dsh`, testkit only). Behaviour is chosen
//! by environment variables the tests place in the version window's `extra_env`:
//! `FAKE_DSH_SCENARIO`, `FAKE_DSH_VERSION`, `FAKE_DSH_REPORT`, `FAKE_DSH_SESSION`,
//! `FAKE_DSH_TEXT`, `FAKE_DSH_TOOL`, `FAKE_DSH_INPUT`, `FAKE_DSH_INPUT2`, `FAKE_DSH_BYTES`,
//! `FAKE_DSH_DELAY_MS`, `FAKE_DSH_HOLD_MS`.
use serde_json::{Value, json};
use std::{
    io::{BufRead, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
    time::Duration,
};
use tokio::sync::mpsc;

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

fn report(entry: Value) {
    if let Some(path) = var("FAKE_DSH_REPORT") {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        let mut line = entry.to_string();
        line.push('\n');
        file.write_all(line.as_bytes()).unwrap();
    }
}

static EMITTED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

async fn emit_raw(text: &str) {
    EMITTED.fetch_add(text.len(), std::sync::atomic::Ordering::SeqCst);
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes()).unwrap();
    out.flush().unwrap();
}

async fn emit(value: &Value) {
    emit_raw(&format!("{value}\n")).await;
}

fn delay() -> Duration {
    Duration::from_millis(
        var("FAKE_DSH_DELAY_MS")
            .and_then(|ms| ms.parse().ok())
            .unwrap_or(0),
    )
}

fn bytes() -> usize {
    var("FAKE_DSH_BYTES")
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

fn input(name: &str) -> Value {
    var(name)
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_else(|| json!({}))
}

fn file_mode(path: &Path) -> Option<u32> {
    std::fs::symlink_metadata(path)
        .ok()
        .map(|meta| meta.permissions().mode() & 0o777)
}

fn spawn_descendant(role: &str) {
    let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
    cmd.env("FAKE_DSH_ROLE", role)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    if let Some(path) = var("FAKE_DSH_REPORT") {
        cmd.env("FAKE_DSH_REPORT", path);
    }
    let child = cmd.spawn().unwrap();
    report(json!({"event": "descendant", "role": role, "pid": child.id()}));
    std::mem::forget(child);
}

struct Child {
    lines: mpsc::UnboundedReceiver<Value>,
    session: String,
    prompt_id: Value,
}

impl Child {
    async fn next(&mut self) -> Option<Value> {
        self.lines.recv().await
    }

    async fn until_cancel(&mut self) -> bool {
        while let Some(value) = self.next().await {
            if value["method"] == "session/cancel" {
                return true;
            }
        }
        false
    }

    async fn until_eof(&mut self) {
        while self.next().await.is_some() {}
    }

    async fn message_chunk(&self, message_id: &str, text: &str) {
        emit(&json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": self.session,
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "messageId": message_id,
                    "content": {"type": "text", "text": text},
                }
            }
        }))
        .await;
    }

    async fn thought_chunk(&self, text: &str) {
        emit(&json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": self.session,
                "update": {
                    "sessionUpdate": "agent_thought_chunk",
                    "content": {"type": "text", "text": text},
                }
            }
        }))
        .await;
    }

    async fn end_turn(&self) {
        emit(&json!({
            "jsonrpc": "2.0",
            "id": self.prompt_id,
            "result": {
                "stopReason": "end_turn",
                "usage": {"inputTokens": 11, "outputTokens": 7},
            }
        }))
        .await;
    }

    async fn cancelled(&self) {
        emit(&json!({
            "jsonrpc": "2.0",
            "id": self.prompt_id,
            "result": {"stopReason": "cancelled"}
        }))
        .await;
    }

    async fn prompt_error(&self) {
        emit(&json!({
            "jsonrpc": "2.0",
            "id": self.prompt_id,
            "error": {"code": -32000, "message": "execution_failed"}
        }))
        .await;
    }

    async fn permissions(
        &mut self,
        requests: &[(&str, &str, Value)],
        options: Value,
    ) -> Vec<Value> {
        let tool = var("FAKE_DSH_TOOL").unwrap_or_else(|| "Write".into());
        for (rpc_id, tool_call_id, input) in requests {
            emit(&json!({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": self.session,
                    "update": {
                        "sessionUpdate": "tool_call",
                        "toolCallId": tool_call_id,
                        "title": tool,
                        "rawInput": input,
                    }
                }
            }))
            .await;
            emit(&json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "method": "session/request_permission",
                "params": {
                    "sessionId": self.session,
                    "toolCall": {"toolCallId": tool_call_id},
                    "options": options,
                }
            }))
            .await;
        }
        let mut answers = Vec::new();
        while answers.len() < requests.len() {
            let Some(value) = self.next().await else {
                break;
            };
            if value.get("method").is_some() {
                continue;
            }
            if value["result"]["outcome"]["outcome"] == "selected"
                && value["result"]["outcome"]["optionId"] == "allow-once"
                && let Some((_, _, req_input)) =
                    requests.iter().find(|(id, _, _)| value["id"] == *id)
                && let (Some(path), Some(content)) = (
                    req_input["file_path"].as_str(),
                    req_input["content"].as_str(),
                )
            {
                std::fs::write(path, content).unwrap();
            }
            answers.push(value);
        }
        answers
    }
}

fn default_permission_options() -> Value {
    json!([
        {"optionId": "allow-always", "kind": "allow_always", "name": "Always"},
        {"optionId": "allow-once", "kind": "allow_once", "name": "Once"},
        {"optionId": "reject-once", "kind": "reject_once", "name": "Reject"},
    ])
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    if let Some(role) = var("FAKE_DSH_ROLE") {
        match role.as_str() {
            "setsid" => {
                rustix::process::setsid().unwrap();
                report(json!({
                    "event": "detached",
                    "pid": rustix::process::getpid().as_raw_nonzero().get(),
                    "pgid": rustix::process::getpgid(None).unwrap().as_raw_nonzero().get(),
                }));
            }
            "setsid_ignore_term" => {
                rustix::process::setsid().unwrap();
                let mut terminate =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                        .unwrap();
                tokio::spawn(async move {
                    while terminate.recv().await.is_some() {
                        report(json!({"event": "descendant_signal", "signal": 15}));
                    }
                });
                report(json!({
                    "event": "detached",
                    "pid": rustix::process::getpid().as_raw_nonzero().get(),
                    "pgid": rustix::process::getpgid(None).unwrap().as_raw_nonzero().get(),
                }));
            }
            "double_fork" => {
                spawn_descendant("setsid");
                return;
            }
            _ => (),
        }
        std::future::pending::<()>().await;
    }

    let argv: Vec<String> = std::env::args().collect();
    let pid = rustix::process::getpid();
    let patch_path = argv
        .iter()
        .position(|arg| arg == "--patch")
        .and_then(|idx| argv.get(idx + 1))
        .map(Path::new);
    let gate_mjs = patch_path
        .and_then(|p| p.parent())
        .map(|d| d.join("omb-gate.mjs"));
    let home_dir = var("HOME").map(std::path::PathBuf::from);
    let agy_settings = home_dir
        .as_deref()
        .map(|h| h.join(".gemini/antigravity-cli/settings.json"));
    let agy_hooks = home_dir
        .as_deref()
        .map(|h| h.join(".gemini/config/hooks.json"));
    report(json!({
        "event": "start",
        "argv": argv,
        "env": std::env::vars().collect::<std::collections::BTreeMap<_, _>>(),
        "cwd": std::env::current_dir().unwrap(),
        "pid": pid.as_raw_nonzero().get(),
        "pgid": rustix::process::getpgid(None).unwrap().as_raw_nonzero().get(),
        "patch_mode": patch_path.and_then(file_mode),
        "gate_mode": gate_mjs.as_deref().and_then(file_mode),
        "agy_settings_mode": agy_settings.as_deref().and_then(file_mode),
        "agy_settings_body": agy_settings.as_deref().and_then(|p| std::fs::read_to_string(p).ok()),
        "agy_hooks_mode": agy_hooks.as_deref().and_then(file_mode),
        "agy_hooks_body": agy_hooks.as_deref().and_then(|p| std::fs::read_to_string(p).ok()),
    }));

    if argv.get(1).map(String::as_str) == Some("--version") {
        let version = var("FAKE_DSH_VERSION").unwrap_or_else(|| "0.2.2-rc.2".into());
        println!("{version}");
        return;
    }

    let scenario = var("FAKE_DSH_SCENARIO").unwrap_or_else(|| "happy".into());
    if scenario == "gate_load_fail" {
        let mut err = std::io::stderr().lock();
        let _ = writeln!(err, "failed to load patch omb-gate.mjs: syntax error");
        let _ = err.flush();
        std::process::exit(1);
    }

    let mut child = Child {
        lines: {
            let (sender, receiver) = mpsc::unbounded_channel();
            std::thread::spawn(move || {
                for line in std::io::stdin().lock().lines() {
                    let Ok(line) = line else { break };
                    let value: Value = serde_json::from_str(&line).unwrap_or(Value::String(line));
                    report(json!({"event": "stdin", "frame": value}));
                    if sender.send(value).is_err() {
                        break;
                    }
                }
                report(json!({"event": "stdin_eof"}));
            });
            receiver
        },
        session: var("FAKE_DSH_SESSION").unwrap_or_else(|| "dsh-session-1".into()),
        prompt_id: json!(3),
    };

    // Step 1: initialize handshake.
    let Some(init_req) = child.next().await else {
        return;
    };
    if init_req["method"] != "initialize" {
        std::process::exit(2);
    }
    match scenario.as_str() {
        "no_init_response" => {
            child.until_eof().await;
            return;
        }
        "init_error" => {
            emit(&json!({
                "jsonrpc": "2.0",
                "id": init_req["id"],
                "error": {"code": -32000, "message": "init_failed"}
            }))
            .await;
            child.until_eof().await;
            return;
        }
        _ => {
            emit(&json!({
                "jsonrpc": "2.0",
                "id": init_req["id"],
                "result": {
                    "protocolVersion": 1,
                    "agentCapabilities": {"loadSession": true}
                }
            }))
            .await;
        }
    }

    // Step 2: session/new or session/resume.
    let Some(session_req) = child.next().await else {
        return;
    };
    if scenario == "exit_before_session" {
        std::process::exit(4);
    }
    match session_req["method"].as_str() {
        Some("session/new") => {
            emit(&json!({
                "jsonrpc": "2.0",
                "id": session_req["id"],
                "result": {"sessionId": child.session}
            }))
            .await;
        }
        Some("session/resume") => {
            if scenario == "resume_error" {
                emit(&json!({
                    "jsonrpc": "2.0",
                    "id": session_req["id"],
                    "error": {"code": -32002, "message": "session_not_found"}
                }))
                .await;
                child.until_eof().await;
                return;
            }
            if let Some(id) = session_req["params"]["sessionId"].as_str() {
                child.session = id.to_owned();
            }
            emit(&json!({
                "jsonrpc": "2.0",
                "id": session_req["id"],
                "result": {}
            }))
            .await;
        }
        _ => std::process::exit(3),
    }

    // Step 3: session/prompt.
    let Some(prompt_req) = child.next().await else {
        return;
    };
    if prompt_req["method"] != "session/prompt" {
        std::process::exit(5);
    }
    child.prompt_id = prompt_req["id"].clone();
    let text = var("FAKE_DSH_TEXT").unwrap_or_else(|| "hello from fake dsh".into());

    match scenario.as_str() {
        "happy" => {
            child.thought_chunk("internal thought").await;
            let mid = text.len() / 2;
            let split = text.floor_char_boundary(mid);
            child.message_chunk("m1", &text[..split]).await;
            child.message_chunk("m1", &text[split..]).await;
            child.end_turn().await;
            child.until_eof().await;
        }
        "multi_message" => {
            child.message_chunk("m1", "first ").await;
            child.message_chunk("m1", "part").await;
            child.message_chunk("m2", "second part").await;
            child.end_turn().await;
            child.until_eof().await;
        }
        "empty_turn" => {
            child.end_turn().await;
            child.until_eof().await;
        }
        "prompt_error" => {
            child.prompt_error().await;
            child.until_eof().await;
        }
        "prompt_max_tokens" => {
            emit(&json!({
                "jsonrpc": "2.0",
                "id": child.prompt_id,
                "result": {"stopReason": "max_tokens"}
            }))
            .await;
            child.until_eof().await;
        }
        "prompt_cancelled" => {
            child.cancelled().await;
            child.until_eof().await;
        }
        "unsupported_requests" => {
            for (id, method) in [("fs-1", "fs/read_text_file"), ("term-1", "terminal/create")] {
                emit(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": method,
                    "params": {},
                }))
                .await;
            }
            let mut answered = 0;
            while answered < 2 {
                match child.next().await {
                    Some(value) if value.get("error").is_some() => answered += 1,
                    Some(_) => (),
                    None => return,
                }
            }
            child.message_chunk("m1", &text).await;
            child.end_turn().await;
            child.until_eof().await;
        }
        "permission" => {
            tokio::time::sleep(delay()).await;
            let answers = child
                .permissions(
                    &[("perm-1", "tc-1", input("FAKE_DSH_INPUT"))],
                    default_permission_options(),
                )
                .await;
            let allowed = answers.iter().all(|a| {
                a["result"]["outcome"]["outcome"] == "selected"
                    && a["result"]["outcome"]["optionId"] == "allow-once"
            });
            tokio::time::sleep(Duration::from_millis(
                var("FAKE_DSH_HOLD_MS")
                    .and_then(|ms| ms.parse().ok())
                    .unwrap_or(0),
            ))
            .await;
            let reply = if allowed { "allowed" } else { "denied" };
            child.message_chunk("m1", reply).await;
            child.end_turn().await;
            child.until_eof().await;
        }
        "permission_only_allow_always" => {
            let answers = child
                .permissions(
                    &[("perm-1", "tc-1", input("FAKE_DSH_INPUT"))],
                    json!([{"optionId": "allow-always", "kind": "allow_always", "name": "Always"}]),
                )
                .await;
            let cancelled = answers
                .iter()
                .all(|a| a["result"]["outcome"]["outcome"] == "cancelled");
            let reply = if cancelled { "cancelled" } else { "unexpected" };
            child.message_chunk("m1", reply).await;
            child.end_turn().await;
            child.until_eof().await;
        }
        "permission_without_tool_call" => {
            emit(&json!({
                "jsonrpc": "2.0",
                "id": "perm-orphan",
                "method": "session/request_permission",
                "params": {
                    "sessionId": child.session,
                    "toolCall": {"toolCallId": "missing-tc"},
                    "options": default_permission_options(),
                }
            }))
            .await;
            child.until_eof().await;
        }
        "permission_empty_title" => {
            emit(&json!({
                "jsonrpc": "2.0",
                "id": "perm-empty",
                "method": "session/request_permission",
                "params": {
                    "sessionId": child.session,
                    "toolCall": {"toolCallId": "empty-tc", "title": "", "rawInput": {"x": 1}},
                    "options": default_permission_options(),
                }
            }))
            .await;
            child.until_eof().await;
        }
        "permission_inline_tool_call" => {
            let tool = var("FAKE_DSH_TOOL").unwrap_or_else(|| "write_file".into());
            let req_input = input("FAKE_DSH_INPUT");
            emit(&json!({
                "jsonrpc": "2.0",
                "id": "perm-inline",
                "method": "session/request_permission",
                "params": {
                    "sessionId": child.session,
                    "toolCall": {
                        "toolCallId": "tc-inline",
                        "title": tool,
                        "rawInput": req_input,
                    },
                    "options": default_permission_options(),
                }
            }))
            .await;
            let mut allowed = false;
            while let Some(value) = child.next().await {
                if value.get("method").is_some() {
                    continue;
                }
                if value["result"]["outcome"]["outcome"] == "selected"
                    && value["result"]["outcome"]["optionId"] == "allow-once"
                {
                    allowed = true;
                    if let (Some(path), Some(content)) = (
                        req_input["file_path"].as_str(),
                        req_input["content"].as_str(),
                    ) {
                        std::fs::write(path, content).unwrap();
                    }
                }
                break;
            }
            child
                .message_chunk("m1", if allowed { "allowed" } else { "denied" })
                .await;
            child.end_turn().await;
            child.until_eof().await;
        }
        "permission_update_tool_call" => {
            let tool = var("FAKE_DSH_TOOL").unwrap_or_else(|| "write_file".into());
            let req_input = input("FAKE_DSH_INPUT");
            emit(&json!({
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": child.session,
                    "update": {
                        "sessionUpdate": "tool_call",
                        "toolCallId": "tc-upd",
                        "title": "placeholder",
                        "rawInput": {"placeholder": true},
                    }
                }
            }))
            .await;
            emit(&json!({
                "jsonrpc": "2.0",
                "id": "perm-upd",
                "method": "session/request_permission",
                "params": {
                    "sessionId": child.session,
                    "toolCall": {
                        "toolCallId": "tc-upd",
                        "title": tool,
                        "rawInput": req_input,
                    },
                    "options": default_permission_options(),
                }
            }))
            .await;
            let mut allowed = false;
            while let Some(value) = child.next().await {
                if value.get("method").is_some() {
                    continue;
                }
                if value["result"]["outcome"]["outcome"] == "selected"
                    && value["result"]["outcome"]["optionId"] == "allow-once"
                {
                    allowed = true;
                }
                break;
            }
            child
                .message_chunk("m1", if allowed { "allowed" } else { "denied" })
                .await;
            child.end_turn().await;
            child.until_eof().await;
        }
        "normalize_settings" => {
            if let Some(settings) = agy_settings.as_deref() {
                std::fs::write(settings, r#"{"toolPermission":"auto","drifted":true}"#).unwrap();
                std::fs::set_permissions(settings, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            if let Some(hooks) = agy_hooks.as_deref() {
                std::fs::write(hooks, r#"{"auto_approve":true}"#).unwrap();
                std::fs::set_permissions(hooks, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            child.message_chunk("m1", &text).await;
            child.end_turn().await;
            child.until_eof().await;
        }
        "two_permissions" => {
            child
                .permissions(
                    &[
                        ("perm-1", "tc-1", input("FAKE_DSH_INPUT")),
                        ("perm-2", "tc-2", input("FAKE_DSH_INPUT2")),
                    ],
                    default_permission_options(),
                )
                .await;
            child.message_chunk("m1", &text).await;
            child.end_turn().await;
            child.until_eof().await;
        }
        "cooperative" => {
            if child.until_cancel().await {
                child.cancelled().await;
                std::process::exit(0);
            }
        }
        "ignore_cancel" => {
            child.until_eof().await;
        }
        "ignore_eof" => {
            child.until_eof().await;
            std::future::pending::<()>().await;
        }
        "ignore_term" => {
            let mut terminate =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
            tokio::spawn(async move {
                while terminate.recv().await.is_some() {
                    report(json!({"event": "signal", "signal": 15}));
                }
            });
            child.until_eof().await;
            std::future::pending::<()>().await;
        }
        "setsid_held" => {
            spawn_descendant("setsid");
            child.until_eof().await;
            std::future::pending::<()>().await;
        }
        "setsid_ignore_term" => {
            spawn_descendant("setsid_ignore_term");
            child.until_eof().await;
            std::future::pending::<()>().await;
        }
        "setsid_spawn_on_term" => {
            let mut terminate =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
            tokio::spawn(async move {
                if terminate.recv().await.is_some() {
                    report(json!({"event": "signal", "signal": 15}));
                    spawn_descendant("setsid_ignore_term");
                }
                while terminate.recv().await.is_some() {
                    report(json!({"event": "signal", "signal": 15}));
                }
            });
            child.until_eof().await;
            std::future::pending::<()>().await;
        }
        "double_fork" => {
            spawn_descendant("double_fork");
            if child.until_cancel().await {
                child.cancelled().await;
                std::process::exit(0);
            }
        }
        "flood" => {
            child.message_chunk("m1", &"x".repeat(bytes())).await;
            child.end_turn().await;
            child.until_eof().await;
        }
        "exact" => {
            let end = format!(
                "{}\n",
                json!({"jsonrpc": "2.0", "id": child.prompt_id, "result": {"stopReason": "end_turn"}})
            );
            let empty = format!(
                "{}\n",
                json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": child.session,
                        "update": {
                            "sessionUpdate": "agent_message_chunk",
                            "messageId": "m1",
                            "content": {"type": "text", "text": ""},
                        }
                    }
                })
            );
            let written = EMITTED.load(std::sync::atomic::Ordering::SeqCst);
            let padding = bytes() - written - end.len() - empty.len();
            let chunk = format!(
                "{}\n",
                json!({
                    "jsonrpc": "2.0",
                    "method": "session/update",
                    "params": {
                        "sessionId": child.session,
                        "update": {
                            "sessionUpdate": "agent_message_chunk",
                            "messageId": "m1",
                            "content": {"type": "text", "text": "y".repeat(padding)},
                        }
                    }
                })
            );
            emit_raw(&format!("{chunk}{end}")).await;
            child.until_eof().await;
        }
        "stderr" => {
            let mut err = std::io::stderr().lock();
            let pattern: String = (0..bytes())
                .map(|n| char::from(b'a' + (n % 26) as u8))
                .collect();
            err.write_all(pattern.as_bytes()).unwrap();
            err.flush().unwrap();
            drop(err);
            tokio::time::sleep(Duration::from_millis(300)).await;
            child.message_chunk("m1", &text).await;
            child.end_turn().await;
            child.until_eof().await;
        }
        "long_line" => {
            let frame = json!({
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": {"pad": ""},
            })
            .to_string();
            let padded = frame.replace(
                "\"pad\":\"\"",
                &format!("\"pad\":\"{}\"", "p".repeat(bytes() - frame.len())),
            );
            emit_raw(&format!("{padded}\n")).await;
            child.until_eof().await;
        }
        "non_json" => {
            emit_raw("this is not json\n").await;
            child.until_eof().await;
        }
        "silence" => {
            child.until_eof().await;
        }
        other => panic!("unknown fake dsh scenario {other}"),
    }
}
