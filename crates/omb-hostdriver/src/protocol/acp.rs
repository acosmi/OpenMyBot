//! ACP over stdio (JSON-RPC 2.0) protocol subset for ACP hosts (`dsh`, `agy`).
use super::{LineError, bounded, line};
use omb_store::KEY_MAX;
use serde_json::{Map, Value, json};

pub(crate) const INIT_REQUEST_ID: u64 = 1;
pub(crate) const SESSION_REQUEST_ID: u64 = 2;
pub(crate) const PROMPT_REQUEST_ID: u64 = 3;

pub(crate) const METHOD_UNSUPPORTED: &str = "method_unsupported";
const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PermissionOption {
    pub(crate) option_id: String,
    pub(crate) kind: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum AcpUpdate {
    AgentMessageChunk {
        message_id: Option<String>,
        text: String,
    },
    ToolCall {
        tool_call_id: String,
        title: String,
        raw_input: Value,
    },
    ToolCallUpdate {
        tool_call_id: String,
        title: Option<String>,
        raw_input: Option<Value>,
        completed: bool,
    },
    Other,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum AcpFrame {
    Response {
        id: Value,
        result: Result<Value, Value>,
    },
    Update {
        session_id: Option<String>,
        update: AcpUpdate,
    },
    RequestPermission {
        rpc_id: Value,
        native_request_id: String,
        session_id: Option<String>,
        tool_call_id: String,
        title: Option<String>,
        raw_input: Option<Value>,
        options: Vec<PermissionOption>,
    },
    /// Any other JSON-RPC request from child -> answer `method_unsupported`.
    Refuse { rpc_id: Value },
    /// Any other JSON-RPC notification from child -> ignore and count.
    Notification,
}

fn rpc_id_string(id: &Value) -> Result<String, LineError> {
    match id {
        Value::String(_) => bounded(id),
        Value::Number(number) => {
            let text = number.to_string();
            (!text.is_empty() && text.len() <= KEY_MAX)
                .then_some(text)
                .ok_or(LineError::Protocol)
        }
        _ => Err(LineError::Protocol),
    }
}

fn optional_string(map: &Map<String, Value>, key: &str) -> Result<Option<String>, LineError> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        _ => Err(LineError::Protocol),
    }
}

fn parse_update(params: &Value) -> Result<AcpFrame, LineError> {
    let params = params.as_object().ok_or(LineError::Protocol)?;
    let session_id = optional_string(params, "sessionId")?;
    let update = params
        .get("update")
        .and_then(Value::as_object)
        .ok_or(LineError::Protocol)?;
    let kind = update
        .get("sessionUpdate")
        .and_then(Value::as_str)
        .ok_or(LineError::Protocol)?;
    let parsed = match kind {
        "agent_message_chunk" => {
            let message_id = optional_string(update, "messageId")?;
            let content = update
                .get("content")
                .and_then(Value::as_object)
                .ok_or(LineError::Protocol)?;
            match content.get("type").and_then(Value::as_str) {
                Some("text") => {
                    let text = content
                        .get("text")
                        .and_then(Value::as_str)
                        .ok_or(LineError::Protocol)?
                        .to_owned();
                    AcpUpdate::AgentMessageChunk { message_id, text }
                }
                Some(_) => AcpUpdate::Other,
                None => return Err(LineError::Protocol),
            }
        }
        "tool_call" => {
            let tool_call_id = update
                .get("toolCallId")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
                .ok_or(LineError::Protocol)?
                .to_owned();
            let title = update
                .get("title")
                .and_then(Value::as_str)
                .filter(|title| !title.is_empty())
                .ok_or(LineError::Protocol)?
                .to_owned();
            let raw_input = match update.get("rawInput") {
                None | Some(Value::Null) => Value::Object(Map::new()),
                Some(other) => other.clone(),
            };
            AcpUpdate::ToolCall {
                tool_call_id,
                title,
                raw_input,
            }
        }
        "tool_call_update" => {
            let tool_call_id = update
                .get("toolCallId")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
                .ok_or(LineError::Protocol)?
                .to_owned();
            let title = optional_string(update, "title")?.filter(|title| !title.is_empty());
            let raw_input = update.get("rawInput").filter(|v| !v.is_null()).cloned();
            let completed = matches!(
                update.get("status").and_then(Value::as_str),
                Some("completed" | "failed")
            );
            AcpUpdate::ToolCallUpdate {
                tool_call_id,
                title,
                raw_input,
                completed,
            }
        }
        _ => AcpUpdate::Other,
    };
    Ok(AcpFrame::Update {
        session_id,
        update: parsed,
    })
}

fn parse_request_permission(
    rpc_id: Value,
    native_request_id: String,
    params: &Value,
) -> Result<AcpFrame, LineError> {
    let params = params.as_object().ok_or(LineError::Protocol)?;
    let session_id = optional_string(params, "sessionId")?;
    let tool_call = params
        .get("toolCall")
        .and_then(Value::as_object)
        .ok_or(LineError::Protocol)?;
    let tool_call_id = tool_call
        .get("toolCallId")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or(LineError::Protocol)?
        .to_owned();
    let title = optional_string(tool_call, "title")?.filter(|title| !title.is_empty());
    let raw_input = tool_call.get("rawInput").filter(|v| !v.is_null()).cloned();
    let options = params
        .get("options")
        .and_then(Value::as_array)
        .ok_or(LineError::Protocol)?
        .iter()
        .map(|entry| {
            let entry = entry.as_object().ok_or(LineError::Protocol)?;
            let option_id = entry
                .get("optionId")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
                .ok_or(LineError::Protocol)?
                .to_owned();
            let kind = optional_string(entry, "kind")?;
            Ok(PermissionOption { option_id, kind })
        })
        .collect::<Result<Vec<_>, LineError>>()?;
    Ok(AcpFrame::RequestPermission {
        rpc_id,
        native_request_id,
        session_id,
        tool_call_id,
        title,
        raw_input,
        options,
    })
}

/// Parses one JSON-RPC 2.0 stdout line, excluding its newline.
pub(crate) fn parse_line(line_bytes: &[u8], line_max: usize) -> Result<AcpFrame, LineError> {
    if line_bytes.len() > line_max {
        return Err(LineError::LineLimit);
    }
    let value: Value = serde_json::from_slice(line_bytes).map_err(|_| LineError::Protocol)?;
    let object = value.as_object().ok_or(LineError::Protocol)?;
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(LineError::Protocol);
    }
    let method = match object.get("method") {
        None => None,
        Some(Value::String(method)) => Some(method.as_str()),
        Some(_) => return Err(LineError::Protocol),
    };
    let id = object.get("id");
    match (method, id) {
        (Some(method), Some(rpc_id)) => {
            let native_request_id = rpc_id_string(rpc_id)?;
            if method == "session/request_permission" {
                parse_request_permission(
                    rpc_id.clone(),
                    native_request_id,
                    object.get("params").unwrap_or(&Value::Null),
                )
            } else {
                Ok(AcpFrame::Refuse {
                    rpc_id: rpc_id.clone(),
                })
            }
        }
        (Some("session/update"), None) => {
            parse_update(object.get("params").unwrap_or(&Value::Null))
        }
        (Some(_), None) => Ok(AcpFrame::Notification),
        (None, Some(rpc_id)) => {
            let _ = rpc_id_string(rpc_id)?;
            match (object.get("result"), object.get("error")) {
                (Some(result), None) => Ok(AcpFrame::Response {
                    id: rpc_id.clone(),
                    result: Ok(result.clone()),
                }),
                (None, Some(error)) => Ok(AcpFrame::Response {
                    id: rpc_id.clone(),
                    result: Err(error.clone()),
                }),
                _ => Err(LineError::Protocol),
            }
        }
        (None, None) => Err(LineError::Protocol),
    }
}

/// ACP `initialize`: declares neither `fs` nor `terminal` capabilities.
pub(crate) fn initialize() -> Vec<u8> {
    line(json!({
        "jsonrpc": "2.0",
        "id": INIT_REQUEST_ID,
        "method": "initialize",
        "params": {
            "protocolVersion": 1,
            "clientCapabilities": {},
            "clientInfo": {
                "name": "openmybot",
                "version": env!("CARGO_PKG_VERSION"),
            }
        }
    }))
}

pub(crate) fn session_new(cwd: &str, mcp_servers: &[Value]) -> Vec<u8> {
    line(json!({
        "jsonrpc": "2.0",
        "id": SESSION_REQUEST_ID,
        "method": "session/new",
        "params": {
            "cwd": cwd,
            "mcpServers": mcp_servers,
        }
    }))
}

pub(crate) fn session_resume(session_id: &str, cwd: &str, mcp_servers: &[Value]) -> Vec<u8> {
    line(json!({
        "jsonrpc": "2.0",
        "id": SESSION_REQUEST_ID,
        "method": "session/resume",
        "params": {
            "sessionId": session_id,
            "cwd": cwd,
            "mcpServers": mcp_servers,
        }
    }))
}

pub(crate) fn session_prompt(session_id: &str, text: &str) -> Vec<u8> {
    line(json!({
        "jsonrpc": "2.0",
        "id": PROMPT_REQUEST_ID,
        "method": "session/prompt",
        "params": {
            "sessionId": session_id,
            "prompt": [{"type": "text", "text": text}],
        }
    }))
}

pub(crate) fn session_cancel(session_id: &str) -> Vec<u8> {
    line(json!({
        "jsonrpc": "2.0",
        "method": "session/cancel",
        "params": {
            "sessionId": session_id,
        }
    }))
}

pub(crate) fn permission_selected(rpc_id: &Value, option_id: &str) -> Vec<u8> {
    line(json!({
        "jsonrpc": "2.0",
        "id": rpc_id,
        "result": {
            "outcome": {
                "outcome": "selected",
                "optionId": option_id,
            }
        }
    }))
}

pub(crate) fn permission_cancelled(rpc_id: &Value) -> Vec<u8> {
    line(json!({
        "jsonrpc": "2.0",
        "id": rpc_id,
        "result": {
            "outcome": {
                "outcome": "cancelled",
            }
        }
    }))
}

pub(crate) fn method_unsupported(rpc_id: &Value) -> Vec<u8> {
    line(json!({
        "jsonrpc": "2.0",
        "id": rpc_id,
        "error": {
            "code": JSONRPC_METHOD_NOT_FOUND,
            "message": METHOD_UNSUPPORTED,
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<AcpFrame, LineError> {
        parse_line(text.as_bytes(), crate::CC_LINE_MAX)
    }
    fn decoded(bytes: Vec<u8>) -> Value {
        assert_eq!(bytes.last(), Some(&b'\n'));
        assert_eq!(bytes.iter().filter(|b| **b == b'\n').count(), 1);
        serde_json::from_slice(&bytes).unwrap()
    }

    #[test]
    fn outgoing_acp_frames_match_wire_contract() {
        let init = decoded(initialize());
        assert_eq!(init["jsonrpc"], "2.0");
        assert_eq!(init["id"], 1);
        assert_eq!(init["method"], "initialize");
        assert_eq!(init["params"]["protocolVersion"], 1);
        assert_eq!(init["params"]["clientCapabilities"], json!({}));
        assert!(init["params"]["clientCapabilities"].get("fs").is_none());
        assert!(
            init["params"]["clientCapabilities"]
                .get("terminal")
                .is_none()
        );

        assert_eq!(
            decoded(session_new("/work", &[])),
            json!({"jsonrpc":"2.0","id":2,"method":"session/new","params":{"cwd":"/work","mcpServers":[]}})
        );
        assert_eq!(
            decoded(session_resume("s-1", "/work", &[])),
            json!({"jsonrpc":"2.0","id":2,"method":"session/resume","params":{"sessionId":"s-1","cwd":"/work","mcpServers":[]}})
        );
        assert_eq!(
            decoded(session_prompt("s-1", "hello")),
            json!({"jsonrpc":"2.0","id":3,"method":"session/prompt","params":{"sessionId":"s-1","prompt":[{"type":"text","text":"hello"}]}})
        );
        let cancel = decoded(session_cancel("s-1"));
        assert_eq!(
            cancel,
            json!({"jsonrpc":"2.0","method":"session/cancel","params":{"sessionId":"s-1"}})
        );
        assert!(cancel.get("id").is_none());
        assert_eq!(
            decoded(permission_selected(&json!(10), "allow-once")),
            json!({"jsonrpc":"2.0","id":10,"result":{"outcome":{"outcome":"selected","optionId":"allow-once"}}})
        );
        assert_eq!(
            decoded(permission_cancelled(&json!("p-1"))),
            json!({"jsonrpc":"2.0","id":"p-1","result":{"outcome":{"outcome":"cancelled"}}})
        );
        assert_eq!(
            decoded(method_unsupported(&json!("fs-1"))),
            json!({"jsonrpc":"2.0","id":"fs-1","error":{"code":-32601,"message":"method_unsupported"}})
        );
    }

    #[test]
    fn parses_responses_updates_permission_requests_and_refusals() {
        assert_eq!(
            parse(r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1}}"#),
            Ok(AcpFrame::Response {
                id: json!(1),
                result: Ok(json!({"protocolVersion": 1})),
            })
        );
        assert_eq!(
            parse(r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":"nope"}}"#),
            Ok(AcpFrame::Response {
                id: json!(2),
                result: Err(json!({"code": -32000, "message": "nope"})),
            })
        );
        assert_eq!(
            parse(
                r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s1","update":{"sessionUpdate":"agent_message_chunk","messageId":"m1","content":{"type":"text","text":"hi"}}}}"#
            ),
            Ok(AcpFrame::Update {
                session_id: Some("s1".into()),
                update: AcpUpdate::AgentMessageChunk {
                    message_id: Some("m1".into()),
                    text: "hi".into(),
                },
            })
        );
        assert_eq!(
            parse(
                r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s1","update":{"sessionUpdate":"tool_call","toolCallId":"tc-1","title":"Write","rawInput":{"file_path":"a.txt"}}}}"#
            ),
            Ok(AcpFrame::Update {
                session_id: Some("s1".into()),
                update: AcpUpdate::ToolCall {
                    tool_call_id: "tc-1".into(),
                    title: "Write".into(),
                    raw_input: json!({"file_path": "a.txt"}),
                },
            })
        );
        assert_eq!(
            parse(
                r#"{"jsonrpc":"2.0","id":7,"method":"session/request_permission","params":{"sessionId":"s1","toolCall":{"toolCallId":"tc-1"},"options":[{"optionId":"allow-once","kind":"allow_once"},{"optionId":"reject-once","kind":"reject_once"}]}}"#
            ),
            Ok(AcpFrame::RequestPermission {
                rpc_id: json!(7),
                native_request_id: "7".into(),
                session_id: Some("s1".into()),
                tool_call_id: "tc-1".into(),
                title: None,
                raw_input: None,
                options: vec![
                    PermissionOption {
                        option_id: "allow-once".into(),
                        kind: Some("allow_once".into()),
                    },
                    PermissionOption {
                        option_id: "reject-once".into(),
                        kind: Some("reject_once".into()),
                    },
                ],
            })
        );
        assert_eq!(
            parse(
                r#"{"jsonrpc":"2.0","id":8,"method":"session/request_permission","params":{"sessionId":"s1","toolCall":{"toolCallId":"tc-2","title":"write_file","rawInput":{"file_path":"b.txt"}},"options":[{"optionId":"allow-once","kind":"allow_once"}]}}"#
            ),
            Ok(AcpFrame::RequestPermission {
                rpc_id: json!(8),
                native_request_id: "8".into(),
                session_id: Some("s1".into()),
                tool_call_id: "tc-2".into(),
                title: Some("write_file".into()),
                raw_input: Some(json!({"file_path": "b.txt"})),
                options: vec![PermissionOption {
                    option_id: "allow-once".into(),
                    kind: Some("allow_once".into()),
                }],
            })
        );
        assert_eq!(
            parse(r#"{"jsonrpc":"2.0","id":"fs-1","method":"fs/read_text_file","params":{}}"#),
            Ok(AcpFrame::Refuse {
                rpc_id: json!("fs-1"),
            })
        );
        assert_eq!(
            parse(r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{}}"#),
            Ok(AcpFrame::Notification)
        );
    }

    #[test]
    fn rejects_invalid_jsonrpc_and_overlong_lines() {
        for bad in [
            "not json",
            "{}",
            r#"{"jsonrpc":"1.0","id":1,"result":{}}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":{},"error":{}}"#,
            r#"{"jsonrpc":"2.0","id":1}"#,
            r#"{"jsonrpc":"2.0","id":null,"result":{}}"#,
            r#"{"jsonrpc":"2.0","method":"session/update","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"session/request_permission","params":{"toolCall":{},"options":[]}}"#,
        ] {
            assert_eq!(parse(bad), Err(LineError::Protocol), "{bad}");
        }
        let long_id = "r".repeat(129);
        assert_eq!(
            parse(&format!(
                r#"{{"jsonrpc":"2.0","id":"{long_id}","method":"fs/read_text_file"}}"#
            )),
            Err(LineError::Protocol)
        );
        assert_eq!(
            parse_line(b"{\"jsonrpc\":\"2.0\",\"method\":\"x\"}", 10),
            Err(LineError::LineLimit)
        );
    }
}
