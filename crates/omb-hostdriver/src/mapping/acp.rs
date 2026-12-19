//! Translation of ACP JSON-RPC 2.0 frames (`dsh`, `agy`) into engine provider events and
//! session row updates.
use super::{Mapped, PermissionRequest};
use crate::{
    permission::PermissionReplyTarget,
    protocol::{
        acp::{
            self, AcpFrame, AcpUpdate, INIT_REQUEST_ID, PROMPT_REQUEST_ID, PermissionOption,
            SESSION_REQUEST_ID,
        },
        bounded,
    },
};
use openmybot_application::{ProviderEvent, ProviderOutputKind, ProviderUsage};
use serde_json::{Value, json};
use std::collections::HashMap;

enum Phase {
    AwaitingInitialize { resuming: Option<String> },
    AwaitingSession { resuming: Option<String> },
    Prompting { session_id: String },
    Done,
}

fn is_allow_always(option: &PermissionOption) -> bool {
    option.kind.as_deref() == Some("allow_always")
        || option.option_id == "allow-always"
        || option.option_id == "allow_always"
}

fn select_allow_once(options: &[PermissionOption]) -> Option<String> {
    options
        .iter()
        .find(|opt| !is_allow_always(opt) && opt.kind.as_deref() == Some("allow_once"))
        .or_else(|| {
            options.iter().find(|opt| {
                !is_allow_always(opt)
                    && (opt.option_id == "allow-once" || opt.option_id == "allow_once")
            })
        })
        .map(|opt| opt.option_id.clone())
}

fn select_reject_once(options: &[PermissionOption]) -> Option<String> {
    options
        .iter()
        .find(|opt| opt.kind.as_deref() == Some("reject_once"))
        .or_else(|| {
            options
                .iter()
                .find(|opt| opt.option_id == "reject-once" || opt.option_id == "reject_once")
        })
        .map(|opt| opt.option_id.clone())
}

/// Per-run ACP mapping state; counters and tool-call cache stay in this process.
pub(crate) struct Mapper {
    pub(crate) seq: u64,
    pub(crate) tool_uses: u64,
    pub(crate) tool_names: Vec<String>,
    pub(crate) tool_results: u64,
    pub(crate) ignored: u64,
    phase: Phase,
    next_index: u32,
    message_indices: HashMap<String, u32>,
    anonymous_index: Option<u32>,
    text_seen: bool,
    accumulated_text: String,
    tool_calls: HashMap<String, (Option<String>, Value)>,
}
impl Mapper {
    pub(crate) fn new(resuming: Option<String>) -> Self {
        Self {
            seq: 0,
            tool_uses: 0,
            tool_names: Vec::new(),
            tool_results: 0,
            ignored: 0,
            phase: Phase::AwaitingInitialize { resuming },
            next_index: 0,
            message_indices: HashMap::new(),
            anonymous_index: None,
            text_seen: false,
            accumulated_text: String::new(),
            tool_calls: HashMap::new(),
        }
    }
    pub(crate) fn is_session_initialized(&self) -> bool {
        matches!(self.phase, Phase::Prompting { .. } | Phase::Done)
    }
    pub(crate) fn session_id(&self) -> Option<&str> {
        match &self.phase {
            Phase::Prompting { session_id } => Some(session_id.as_str()),
            _ => None,
        }
    }
    fn push_text(&mut self, message_id: Option<String>, text: String) -> Vec<ProviderEvent> {
        let mut events = Vec::new();
        let index = match message_id {
            Some(id) => {
                self.anonymous_index = None;
                if let Some(&existing) = self.message_indices.get(&id) {
                    existing
                } else {
                    let idx = self.next_index;
                    self.next_index += 1;
                    self.message_indices.insert(id, idx);
                    events.push(ProviderEvent::OutputItemAdded {
                        index: idx,
                        kind: ProviderOutputKind::Message,
                    });
                    idx
                }
            }
            None => match self.anonymous_index {
                Some(existing) => existing,
                None => {
                    let idx = self.next_index;
                    self.next_index += 1;
                    self.anonymous_index = Some(idx);
                    events.push(ProviderEvent::OutputItemAdded {
                        index: idx,
                        kind: ProviderOutputKind::Message,
                    });
                    idx
                }
            },
        };
        self.text_seen |= !text.trim().is_empty();
        self.accumulated_text.push_str(&text);
        events.push(ProviderEvent::TextDelta { index, delta: text });
        events
    }

    pub(crate) fn map(&mut self, frame: AcpFrame) -> Mapped {
        self.seq += 1;
        if let AcpFrame::Refuse { rpc_id } = frame {
            return Mapped::Refuse(acp::method_unsupported(&rpc_id));
        }
        if let AcpFrame::Notification = frame {
            self.ignored += 1;
            return Mapped::Events(Vec::new());
        }
        match &self.phase {
            Phase::AwaitingInitialize { resuming } => match frame {
                AcpFrame::Response { id, result } if id == json!(INIT_REQUEST_ID) => match result {
                    Ok(_) => {
                        let resuming = resuming.clone();
                        self.phase = Phase::AwaitingSession { resuming };
                        Mapped::AcpInitialized
                    }
                    Err(_) => Mapped::AcpInitError,
                },
                _ => Mapped::Violation,
            },
            Phase::AwaitingSession { resuming } => match frame {
                AcpFrame::Response { id, result } if id == json!(SESSION_REQUEST_ID) => {
                    let resuming = resuming.clone();
                    match result {
                        Ok(value) => {
                            let session_id = match resuming {
                                Some(existing) => existing,
                                None => match bounded(&value["sessionId"]) {
                                    Ok(id) => id,
                                    Err(_) => return Mapped::Violation,
                                },
                            };
                            self.phase = Phase::Prompting {
                                session_id: session_id.clone(),
                            };
                            Mapped::Init {
                                event: ProviderEvent::ResponseStarted {
                                    response_id: session_id.clone(),
                                },
                                session_id,
                            }
                        }
                        Err(_) => {
                            if resuming.is_some() {
                                Mapped::ResumeError
                            } else {
                                Mapped::ResultError
                            }
                        }
                    }
                }
                _ => Mapped::Violation,
            },
            Phase::Prompting { session_id } => {
                let active_session = session_id.clone();
                match frame {
                    AcpFrame::Update {
                        session_id: update_sid,
                        update,
                    } => {
                        if update_sid
                            .as_deref()
                            .is_some_and(|sid| sid != active_session.as_str())
                        {
                            return Mapped::Violation;
                        }
                        match update {
                            AcpUpdate::AgentMessageChunk { message_id, text } => {
                                Mapped::Events(self.push_text(message_id, text))
                            }
                            AcpUpdate::ToolCall {
                                tool_call_id,
                                title,
                                raw_input,
                            } => {
                                self.tool_uses += 1;
                                self.tool_names.push(title.clone());
                                self.anonymous_index = None;
                                self.tool_calls
                                    .insert(tool_call_id, (Some(title), raw_input));
                                Mapped::Events(Vec::new())
                            }
                            AcpUpdate::ToolCallUpdate {
                                tool_call_id,
                                title,
                                raw_input,
                                completed,
                            } => {
                                let (cached_title, cached_input) =
                                    self.tool_calls.entry(tool_call_id).or_insert_with(|| {
                                        (None, Value::Object(serde_json::Map::new()))
                                    });
                                if let Some(title) = title {
                                    *cached_title = Some(title);
                                }
                                if let Some(raw_input) = raw_input {
                                    *cached_input = raw_input;
                                }
                                if completed {
                                    self.tool_results += 1;
                                }
                                Mapped::Events(Vec::new())
                            }
                            AcpUpdate::Other => {
                                self.ignored += 1;
                                Mapped::Events(Vec::new())
                            }
                        }
                    }
                    AcpFrame::RequestPermission {
                        rpc_id,
                        native_request_id,
                        session_id: req_sid,
                        tool_call_id,
                        title,
                        raw_input,
                        options,
                    } => {
                        if req_sid
                            .as_deref()
                            .is_some_and(|sid| sid != active_session.as_str())
                        {
                            return Mapped::Violation;
                        }
                        let existing = self.tool_calls.get(&tool_call_id);
                        let resolved_title =
                            title.or_else(|| existing.and_then(|(cached, _)| cached.clone()));
                        let Some(tool_name) = resolved_title else {
                            return Mapped::Violation;
                        };
                        let input = raw_input
                            .or_else(|| existing.map(|(_, cached)| cached.clone()))
                            .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
                        self.tool_calls
                            .insert(tool_call_id, (Some(tool_name.clone()), input.clone()));
                        let allow_option_id = select_allow_once(&options);
                        let reject_option_id = select_reject_once(&options);
                        Mapped::Permission(PermissionRequest {
                            native_request_id,
                            reply_target: PermissionReplyTarget::Acp {
                                rpc_id,
                                allow_option_id,
                                reject_option_id,
                            },
                            tool_name,
                            input,
                        })
                    }
                    AcpFrame::Response { id, result } if id == json!(PROMPT_REQUEST_ID) => {
                        self.phase = Phase::Done;
                        match result {
                            Ok(value) => match value["stopReason"].as_str() {
                                Some("end_turn") => {
                                    let mut events = Vec::new();
                                    if !self.text_seen {
                                        let fallback = value["text"]
                                            .as_str()
                                            .or_else(|| value["result"].as_str())
                                            .filter(|text| !text.trim().is_empty())
                                            .map(str::to_owned);
                                        match fallback {
                                            Some(text) => {
                                                events.extend(self.push_text(None, text));
                                            }
                                            None => return Mapped::Violation,
                                        }
                                    }
                                    let usage = value["usage"]["inputTokens"]
                                        .as_u64()
                                        .zip(value["usage"]["outputTokens"].as_u64())
                                        .or_else(|| {
                                            value["usage"]["input_tokens"]
                                                .as_u64()
                                                .zip(value["usage"]["output_tokens"].as_u64())
                                        });
                                    if let Some((input_tokens, output_tokens)) = usage {
                                        events.push(ProviderEvent::Usage(ProviderUsage {
                                            input_tokens,
                                            output_tokens,
                                            total_tokens: input_tokens
                                                .saturating_add(output_tokens),
                                            cached_input_tokens: None,
                                            cache_creation_input_tokens: None,
                                        }));
                                    }
                                    let summary = (!self.accumulated_text.is_empty())
                                        .then(|| self.accumulated_text.replace('\0', ""));
                                    Mapped::Success { events, summary }
                                }
                                Some("cancelled") => Mapped::Cancelled,
                                Some(_) => Mapped::ResultError,
                                None => Mapped::Violation,
                            },
                            Err(_) => Mapped::ResultError,
                        }
                    }
                    _ => Mapped::Violation,
                }
            }
            Phase::Done => {
                self.ignored += 1;
                Mapped::Events(Vec::new())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::acp::parse_line;

    fn feed(mapper: &mut Mapper, line: &str) -> Mapped {
        mapper.map(parse_line(line.as_bytes(), crate::CC_LINE_MAX).unwrap())
    }

    const INIT_OK: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1}}"#;
    const NEW_OK: &str = r#"{"jsonrpc":"2.0","id":2,"result":{"sessionId":"s-1"}}"#;
    const RESUME_OK: &str = r#"{"jsonrpc":"2.0","id":2,"result":{}}"#;

    #[test]
    fn message_id_accumulates_chunks_into_one_output_item_and_splits_new_message_ids() {
        let mut mapper = Mapper::new(None);
        assert_eq!(feed(&mut mapper, INIT_OK), Mapped::AcpInitialized);
        assert_eq!(
            feed(&mut mapper, NEW_OK),
            Mapped::Init {
                session_id: "s-1".into(),
                event: ProviderEvent::ResponseStarted {
                    response_id: "s-1".into()
                }
            }
        );
        assert_eq!(
            feed(
                &mut mapper,
                r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s-1","update":{"sessionUpdate":"agent_message_chunk","messageId":"m1","content":{"type":"text","text":"hel"}}}}"#
            ),
            Mapped::Events(vec![
                ProviderEvent::OutputItemAdded {
                    index: 0,
                    kind: ProviderOutputKind::Message,
                },
                ProviderEvent::TextDelta {
                    index: 0,
                    delta: "hel".into(),
                },
            ])
        );
        assert_eq!(
            feed(
                &mut mapper,
                r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s-1","update":{"sessionUpdate":"agent_message_chunk","messageId":"m1","content":{"type":"text","text":"lo"}}}}"#
            ),
            Mapped::Events(vec![ProviderEvent::TextDelta {
                index: 0,
                delta: "lo".into(),
            }])
        );
        assert_eq!(
            feed(
                &mut mapper,
                r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s-1","update":{"sessionUpdate":"agent_message_chunk","messageId":"m2","content":{"type":"text","text":" world"}}}}"#
            ),
            Mapped::Events(vec![
                ProviderEvent::OutputItemAdded {
                    index: 1,
                    kind: ProviderOutputKind::Message,
                },
                ProviderEvent::TextDelta {
                    index: 1,
                    delta: " world".into(),
                },
            ])
        );
        assert_eq!(
            feed(
                &mut mapper,
                r#"{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn","usage":{"inputTokens":5,"outputTokens":8}}}"#
            ),
            Mapped::Success {
                events: vec![ProviderEvent::Usage(ProviderUsage {
                    input_tokens: 5,
                    output_tokens: 8,
                    total_tokens: 13,
                    cached_input_tokens: None,
                    cache_creation_input_tokens: None,
                })],
                summary: Some("hello world".into()),
            }
        );
    }

    #[test]
    fn resume_reuses_requested_session_id_and_resume_error_maps_to_resume_error() {
        let mut ok = Mapper::new(Some("prev-1".into()));
        assert_eq!(feed(&mut ok, INIT_OK), Mapped::AcpInitialized);
        assert_eq!(
            feed(&mut ok, RESUME_OK),
            Mapped::Init {
                session_id: "prev-1".into(),
                event: ProviderEvent::ResponseStarted {
                    response_id: "prev-1".into(),
                },
            }
        );

        let mut fail = Mapper::new(Some("prev-1".into()));
        assert_eq!(feed(&mut fail, INIT_OK), Mapped::AcpInitialized);
        assert_eq!(
            feed(
                &mut fail,
                r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32002,"message":"missing"}}"#
            ),
            Mapped::ResumeError
        );
    }

    #[test]
    fn permission_requires_preceding_tool_call_and_never_selects_allow_always() {
        let mut mapper = Mapper::new(None);
        feed(&mut mapper, INIT_OK);
        feed(&mut mapper, NEW_OK);
        // Without a prior `tool_call`, `session/request_permission` is a protocol violation.
        assert_eq!(
            feed(
                &mut mapper,
                r#"{"jsonrpc":"2.0","id":9,"method":"session/request_permission","params":{"sessionId":"s-1","toolCall":{"toolCallId":"missing"},"options":[{"optionId":"allow-once","kind":"allow_once"}]}}"#
            ),
            Mapped::Violation
        );
        // With a prior `tool_call`, cached `(title, rawInput)` is used and `allow-always` is skipped.
        assert_eq!(
            feed(
                &mut mapper,
                r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s-1","update":{"sessionUpdate":"tool_call","toolCallId":"tc-1","title":"Write","rawInput":{"file_path":"a.txt","content":"x"}}}}"#
            ),
            Mapped::Events(Vec::new())
        );
        let mapped = feed(
            &mut mapper,
            r#"{"jsonrpc":"2.0","id":10,"method":"session/request_permission","params":{"sessionId":"s-1","toolCall":{"toolCallId":"tc-1"},"options":[{"optionId":"allow-always","kind":"allow_always"},{"optionId":"allow-once","kind":"allow_once"},{"optionId":"reject-once","kind":"reject_once"}]}}"#,
        );
        assert_eq!(
            mapped,
            Mapped::Permission(PermissionRequest {
                native_request_id: "10".into(),
                reply_target: PermissionReplyTarget::Acp {
                    rpc_id: json!(10),
                    allow_option_id: Some("allow-once".into()),
                    reject_option_id: Some("reject-once".into()),
                },
                tool_name: "Write".into(),
                input: json!({"file_path": "a.txt", "content": "x"}),
            })
        );
        // When only `allow-always` is offered, `allow_option_id` stays `None`.
        let only_always = feed(
            &mut mapper,
            r#"{"jsonrpc":"2.0","id":11,"method":"session/request_permission","params":{"sessionId":"s-1","toolCall":{"toolCallId":"tc-1"},"options":[{"optionId":"allow-always","kind":"allow_always"}]}}"#,
        );
        assert_eq!(
            only_always,
            Mapped::Permission(PermissionRequest {
                native_request_id: "11".into(),
                reply_target: PermissionReplyTarget::Acp {
                    rpc_id: json!(11),
                    allow_option_id: None,
                    reject_option_id: None,
                },
                tool_name: "Write".into(),
                input: json!({"file_path": "a.txt", "content": "x"}),
            })
        );
    }

    #[test]
    fn permission_tool_call_fields_supplement_or_update_cache_and_still_require_non_empty_title() {
        let mut mapper = Mapper::new(None);
        feed(&mut mapper, INIT_OK);
        feed(&mut mapper, NEW_OK);
        // Inline non-empty title + rawInput without prior tool_call succeeds and populates cache.
        assert_eq!(
            feed(
                &mut mapper,
                r#"{"jsonrpc":"2.0","id":20,"method":"session/request_permission","params":{"sessionId":"s-1","toolCall":{"toolCallId":"tc-inline","title":"write_file","rawInput":{"file_path":"inline.txt"}},"options":[{"optionId":"allow-once","kind":"allow_once"},{"optionId":"reject-once","kind":"reject_once"}]}}"#
            ),
            Mapped::Permission(PermissionRequest {
                native_request_id: "20".into(),
                reply_target: PermissionReplyTarget::Acp {
                    rpc_id: json!(20),
                    allow_option_id: Some("allow-once".into()),
                    reject_option_id: Some("reject-once".into()),
                },
                tool_name: "write_file".into(),
                input: json!({"file_path": "inline.txt"}),
            })
        );
        // Updating a cached tool_call via request_permission's params.toolCall updates both fields.
        feed(
            &mut mapper,
            r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s-1","update":{"sessionUpdate":"tool_call","toolCallId":"tc-upd","title":"initial","rawInput":{"a":1}}}}"#,
        );
        assert_eq!(
            feed(
                &mut mapper,
                r#"{"jsonrpc":"2.0","id":21,"method":"session/request_permission","params":{"sessionId":"s-1","toolCall":{"toolCallId":"tc-upd","title":"command","rawInput":{"cmd":"ls"}},"options":[{"optionId":"allow-once","kind":"allow_once"}]}}"#
            ),
            Mapped::Permission(PermissionRequest {
                native_request_id: "21".into(),
                reply_target: PermissionReplyTarget::Acp {
                    rpc_id: json!(21),
                    allow_option_id: Some("allow-once".into()),
                    reject_option_id: None,
                },
                tool_name: "command".into(),
                input: json!({"cmd": "ls"}),
            })
        );
        // Empty title or rawInput-only without any cached non-empty title is still a protocol violation.
        assert_eq!(
            feed(
                &mut mapper,
                r#"{"jsonrpc":"2.0","id":22,"method":"session/request_permission","params":{"sessionId":"s-1","toolCall":{"toolCallId":"tc-empty","title":"","rawInput":{"a":1}},"options":[{"optionId":"allow-once","kind":"allow_once"}]}}"#
            ),
            Mapped::Violation
        );
        feed(
            &mut mapper,
            r#"{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"s-1","update":{"sessionUpdate":"tool_call_update","toolCallId":"tc-raw-only","rawInput":{"file_path":"x"}}}}"#,
        );
        assert_eq!(
            feed(
                &mut mapper,
                r#"{"jsonrpc":"2.0","id":23,"method":"session/request_permission","params":{"sessionId":"s-1","toolCall":{"toolCallId":"tc-raw-only"},"options":[{"optionId":"allow-once","kind":"allow_once"}]}}"#
            ),
            Mapped::Violation
        );
    }

    #[test]
    fn stop_reasons_and_empty_end_turn_follow_contract() {
        for (response, expected) in [
            (
                r#"{"jsonrpc":"2.0","id":3,"result":{"stopReason":"end_turn"}}"#,
                Mapped::Violation,
            ),
            (
                r#"{"jsonrpc":"2.0","id":3,"result":{"stopReason":"cancelled"}}"#,
                Mapped::Cancelled,
            ),
            (
                r#"{"jsonrpc":"2.0","id":3,"result":{"stopReason":"max_tokens"}}"#,
                Mapped::ResultError,
            ),
            (
                r#"{"jsonrpc":"2.0","id":3,"error":{"code":-32000,"message":"boom"}}"#,
                Mapped::ResultError,
            ),
        ] {
            let mut mapper = Mapper::new(None);
            feed(&mut mapper, INIT_OK);
            feed(&mut mapper, NEW_OK);
            assert_eq!(feed(&mut mapper, response), expected, "{response}");
        }
    }

    #[test]
    fn child_non_permission_requests_return_method_unsupported() {
        let mut mapper = Mapper::new(None);
        feed(&mut mapper, INIT_OK);
        feed(&mut mapper, NEW_OK);
        let Mapped::Refuse(bytes) = feed(
            &mut mapper,
            r#"{"jsonrpc":"2.0","id":"fs-1","method":"fs/read_text_file","params":{"path":"a"}}"#,
        ) else {
            panic!("expected Refuse");
        };
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            value,
            json!({"jsonrpc":"2.0","id":"fs-1","error":{"code":-32601,"message":"method_unsupported"}})
        );
    }
}
