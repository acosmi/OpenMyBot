//! Provider adapters 的共享 bounded request 与 immediate terminal session。

use async_trait::async_trait;
use core::time::Duration;
use http::HeaderValue;
use http::header::RETRY_AFTER;
use openmybot_application::{
    ProviderEvent, ProviderFailure, ProviderMessageRole, ProviderPortError, ProviderRequest,
    ProviderSession,
};
use openmybot_contracts::model_connections::ModelConnectionProbeOutcome;
use std::collections::{BTreeMap, BTreeSet};
use std::time::SystemTime;

use crate::net::safe_http::{SafeHttpError, SafeHttpStreamResponse};

pub(crate) const MAX_PROVIDER_MESSAGES: usize = 4096;
pub(crate) const MAX_PROVIDER_TOOLS: usize = 256;
pub(crate) const MAX_PROVIDER_FIELD_BYTES: usize = 1024 * 1024;

pub(crate) fn validate_request(request: &ProviderRequest) -> Result<(), ProviderPortError> {
    request.validate_business_content()?;
    if request.messages.is_empty()
        || request.messages.len() > MAX_PROVIDER_MESSAGES
        || request.tools.len() > MAX_PROVIDER_TOOLS
        || request.max_output_tokens == Some(0)
    {
        return Err(ProviderPortError::InvalidRequest {
            field: "provider_request",
        });
    }
    let mut pending_tool_calls = BTreeMap::<String, String>::new();
    for message in &request.messages {
        if message.content.len() > MAX_PROVIDER_FIELD_BYTES
            || message.content.as_bytes().contains(&0)
            || (message.role == ProviderMessageRole::Tool) != message.tool_call_id.is_some()
            || (message.role == ProviderMessageRole::Tool) != message.tool_name.is_some()
            || (message.role != ProviderMessageRole::Assistant && !message.tool_calls.is_empty())
        {
            return Err(ProviderPortError::InvalidRequest {
                field: "provider_message",
            });
        }
        let mut call_ids = BTreeSet::new();
        for call in &message.tool_calls {
            if call.call_id.is_empty()
                || call.call_id.len() > MAX_PROVIDER_FIELD_BYTES
                || call.call_id.as_bytes().contains(&0)
                || call.name.is_empty()
                || call.name.len() > 256
                || call.name.as_bytes().contains(&0)
                || !call.arguments.is_object()
                || serde_json::to_vec(&call.arguments)
                    .map_or(true, |value| value.len() > MAX_PROVIDER_FIELD_BYTES)
                || !call_ids.insert(call.call_id.as_str())
            {
                return Err(ProviderPortError::InvalidRequest {
                    field: "provider_tool_call",
                });
            }
        }
        if message.role == ProviderMessageRole::Assistant {
            if !pending_tool_calls.is_empty() {
                return Err(ProviderPortError::InvalidRequest {
                    field: "provider_tool_pair",
                });
            }
            for call in &message.tool_calls {
                pending_tool_calls.insert(call.call_id.clone(), call.name.clone());
            }
        } else if message.role == ProviderMessageRole::Tool {
            let (Some(call_id), Some(name)) = (
                message.tool_call_id.as_deref(),
                message.tool_name.as_deref(),
            ) else {
                return Err(ProviderPortError::InvalidRequest {
                    field: "provider_tool_pair",
                });
            };
            if pending_tool_calls.remove(call_id).as_deref() != Some(name) {
                return Err(ProviderPortError::InvalidRequest {
                    field: "provider_tool_pair",
                });
            }
        } else if !pending_tool_calls.is_empty() {
            return Err(ProviderPortError::InvalidRequest {
                field: "provider_tool_pair",
            });
        }
    }
    if !pending_tool_calls.is_empty() {
        return Err(ProviderPortError::InvalidRequest {
            field: "provider_tool_pair",
        });
    }
    for tool in &request.tools {
        if tool.name.is_empty()
            || tool.name.len() > 256
            || tool.name.as_bytes().contains(&0)
            || tool.description.len() > 64 * 1024
            || !tool.input_schema.is_object()
        {
            return Err(ProviderPortError::InvalidRequest {
                field: "provider_tool",
            });
        }
    }
    Ok(())
}

pub(crate) struct ImmediateSession {
    event: Option<ProviderEvent>,
}

impl ImmediateSession {
    pub(crate) const fn new(event: ProviderEvent) -> Self {
        Self { event: Some(event) }
    }
}

#[async_trait]
impl ProviderSession for ImmediateSession {
    async fn next_event(&mut self) -> Result<Option<ProviderEvent>, ProviderPortError> {
        Ok(self.event.take())
    }
}

pub(crate) fn map_start_error(error: SafeHttpError) -> ProviderPortError {
    match error {
        SafeHttpError::DnsUnavailable | SafeHttpError::ConnectFailed | SafeHttpError::TlsFailed => {
            ProviderPortError::Unavailable
        }
        SafeHttpError::DeadlineExceeded
        | SafeHttpError::ProtocolFailed
        | SafeHttpError::ResponseTooLarge
        | SafeHttpError::StreamStalled => ProviderPortError::CommitUnknown,
        SafeHttpError::InvalidUrl
        | SafeHttpError::SchemeRejected
        | SafeHttpError::InvalidBudget
        | SafeHttpError::InvalidHeader
        | SafeHttpError::InvalidAllowlist
        | SafeHttpError::DestinationDenied
        | SafeHttpError::PeerMismatch
        | SafeHttpError::RedirectInvalid
        | SafeHttpError::RedirectLimit
        | SafeHttpError::RedirectMethodRejected
        | SafeHttpError::SensitiveRedirectRejected => ProviderPortError::InvalidRequest {
            field: "provider_transport",
        },
    }
}

/// Normalized low-level outcome produced by streaming custom-model probes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RawProbeOutcome {
    pub(crate) outcome: ModelConnectionProbeOutcome,
    pub(crate) http_status: Option<u16>,
}

pub(crate) fn classify_safe_http_error(error: SafeHttpError) -> RawProbeOutcome {
    let outcome = match error {
        SafeHttpError::TlsFailed => ModelConnectionProbeOutcome::TlsError,
        SafeHttpError::DeadlineExceeded | SafeHttpError::StreamStalled => {
            ModelConnectionProbeOutcome::Timeout
        }
        SafeHttpError::DestinationDenied
        | SafeHttpError::SchemeRejected
        | SafeHttpError::InvalidAllowlist
        | SafeHttpError::PeerMismatch
        | SafeHttpError::RedirectInvalid
        | SafeHttpError::RedirectLimit
        | SafeHttpError::RedirectMethodRejected
        | SafeHttpError::SensitiveRedirectRejected => ModelConnectionProbeOutcome::NetworkBlocked,
        SafeHttpError::ResponseTooLarge | SafeHttpError::ProtocolFailed => {
            ModelConnectionProbeOutcome::InvalidResponse
        }
        SafeHttpError::DnsUnavailable
        | SafeHttpError::ConnectFailed
        | SafeHttpError::InvalidUrl
        | SafeHttpError::InvalidBudget
        | SafeHttpError::InvalidHeader => ModelConnectionProbeOutcome::UpstreamError,
    };
    RawProbeOutcome {
        outcome,
        http_status: None,
    }
}

pub(crate) async fn classify_non_success_response(
    mut response: SafeHttpStreamResponse,
) -> RawProbeOutcome {
    let status = response.status();
    let code = Some(status.as_u16());
    match status.as_u16() {
        401 | 403 => RawProbeOutcome {
            outcome: ModelConnectionProbeOutcome::AuthFailed,
            http_status: code,
        },
        429 => RawProbeOutcome {
            outcome: ModelConnectionProbeOutcome::RateLimited,
            http_status: code,
        },
        400 | 404 | 422 => {
            let mut body = Vec::new();
            while body.len() < 8 * 1024 {
                match response.next_chunk(Some(Duration::from_secs(2))).await {
                    Ok(Some(chunk)) => {
                        let remaining = (8 * 1024usize).saturating_sub(body.len());
                        body.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
                    }
                    _ => break,
                }
            }
            let model_missing = is_model_not_found_body(&body);
            let outcome = if model_missing {
                ModelConnectionProbeOutcome::ModelNotFound
            } else if status.as_u16() == 404 {
                ModelConnectionProbeOutcome::EndpointNotFound
            } else {
                ModelConnectionProbeOutcome::UpstreamError
            };
            RawProbeOutcome {
                outcome,
                http_status: code,
            }
        }
        _ => RawProbeOutcome {
            outcome: ModelConnectionProbeOutcome::UpstreamError,
            http_status: code,
        },
    }
}

fn is_model_not_found_body(body: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    let err = value.get("error").unwrap_or(&value);
    let code = err.get("code").and_then(|v| v.as_str()).unwrap_or_default();
    let kind = err.get("type").and_then(|v| v.as_str()).unwrap_or_default();
    let msg = err
        .get("message")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    code.eq_ignore_ascii_case("model_not_found")
        || (kind.eq_ignore_ascii_case("not_found_error") && msg.contains("model"))
        || (kind.eq_ignore_ascii_case("invalid_request_error")
            && msg.contains("model")
            && (msg.contains("not found")
                || msg.contains("does not exist")
                || msg.contains("not exist")))
}

pub(crate) async fn classify_stream_session(
    status: http::StatusCode,
    mut session: Box<dyn ProviderSession>,
) -> RawProbeOutcome {
    let code = Some(status.as_u16());
    for _ in 0..16 {
        match session.next_event().await {
            Ok(Some(ProviderEvent::Failed(failure))) => {
                let outcome = match failure {
                    ProviderFailure::Authentication => ModelConnectionProbeOutcome::AuthFailed,
                    ProviderFailure::RateLimited { .. } => ModelConnectionProbeOutcome::RateLimited,
                    ProviderFailure::StreamStalled => ModelConnectionProbeOutcome::Timeout,
                    ProviderFailure::InvalidResponse => {
                        ModelConnectionProbeOutcome::InvalidResponse
                    }
                    ProviderFailure::ServerUnavailable { .. }
                    | ProviderFailure::Transport
                    | ProviderFailure::GenerationFailed => {
                        ModelConnectionProbeOutcome::UpstreamError
                    }
                };
                return RawProbeOutcome {
                    outcome,
                    http_status: code,
                };
            }
            Ok(Some(_valid_event)) => {
                // Short-circuit immediately on the first valid stream event and drop the session
                // so we never drain the full completion or trip Anthropic max_tokens termination.
                drop(session);
                return RawProbeOutcome {
                    outcome: ModelConnectionProbeOutcome::Reachable,
                    http_status: code,
                };
            }
            Ok(None) => {
                return RawProbeOutcome {
                    outcome: ModelConnectionProbeOutcome::InvalidResponse,
                    http_status: code,
                };
            }
            Err(ProviderPortError::CommitUnknown) => {
                return RawProbeOutcome {
                    outcome: ModelConnectionProbeOutcome::Timeout,
                    http_status: code,
                };
            }
            Err(_) => {
                return RawProbeOutcome {
                    outcome: ModelConnectionProbeOutcome::InvalidResponse,
                    http_status: code,
                };
            }
        }
    }
    RawProbeOutcome {
        outcome: ModelConnectionProbeOutcome::InvalidResponse,
        http_status: code,
    }
}

pub(crate) fn response_retry_after(response: &SafeHttpStreamResponse) -> Option<Duration> {
    response
        .header(&RETRY_AFTER)
        .and_then(|value| parse_retry_after(value, SystemTime::now()))
}

fn parse_retry_after(value: &HeaderValue, now: SystemTime) -> Option<Duration> {
    let value = value.to_str().ok()?.trim();
    if value.is_empty() {
        return None;
    }
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let at = httpdate::parse_http_date(value).ok()?;
    Some(at.duration_since(now).unwrap_or(Duration::ZERO))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_accepts_delta_or_http_date_and_rejects_vendor_prose() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        assert_eq!(
            parse_retry_after(&HeaderValue::from_static("12"), now),
            Some(Duration::from_secs(12))
        );
        let future = now + Duration::from_secs(30);
        let date = HeaderValue::from_str(&httpdate::fmt_http_date(future)).unwrap();
        assert_eq!(parse_retry_after(&date, now), Some(Duration::from_secs(30)));
        assert_eq!(
            parse_retry_after(&HeaderValue::from_static("try again soon"), now),
            None
        );
    }

    #[test]
    fn pre_send_and_commit_unknown_transport_failures_are_distinct() {
        assert_eq!(
            map_start_error(SafeHttpError::ConnectFailed),
            ProviderPortError::Unavailable
        );
        assert_eq!(
            map_start_error(SafeHttpError::DeadlineExceeded),
            ProviderPortError::CommitUnknown
        );
        assert!(matches!(
            map_start_error(SafeHttpError::DestinationDenied),
            ProviderPortError::InvalidRequest { .. }
        ));
    }

    #[test]
    fn assistant_tool_calls_and_results_must_form_an_exact_closed_pair() {
        let request = ProviderRequest {
            route: openmybot_application::ProviderRoute::Managed,
            messages: vec![
                openmybot_application::ProviderMessage {
                    role: ProviderMessageRole::Assistant,
                    content: String::new(),
                    tool_call_id: None,
                    tool_name: None,
                    tool_calls: vec![openmybot_application::ProviderToolCall {
                        call_id: "call-1".to_owned(),
                        name: "remember".to_owned(),
                        arguments: serde_json::json!({}),
                    }],
                },
                openmybot_application::ProviderMessage {
                    role: ProviderMessageRole::Tool,
                    content: "done".to_owned(),
                    tool_call_id: Some("call-1".to_owned()),
                    tool_name: Some("remember".to_owned()),
                    tool_calls: Vec::new(),
                },
            ],
            tools: Vec::new(),
            max_output_tokens: Some(1),
            rate_card: None,
            cost_cap: None,
        };
        assert_eq!(validate_request(&request), Ok(()));
        let mut mismatched = request.clone();
        mismatched.messages[1].tool_name = Some("other".to_owned());
        assert!(validate_request(&mismatched).is_err());
        let mut unfinished = request;
        unfinished.messages.pop();
        assert!(validate_request(&unfinished).is_err());
    }

    #[test]
    fn probe_error_and_body_classifiers_preserve_distinct_outcomes() {
        assert_eq!(
            classify_safe_http_error(SafeHttpError::TlsFailed).outcome,
            ModelConnectionProbeOutcome::TlsError
        );
        assert_eq!(
            classify_safe_http_error(SafeHttpError::DestinationDenied).outcome,
            ModelConnectionProbeOutcome::NetworkBlocked
        );
        assert_eq!(
            classify_safe_http_error(SafeHttpError::DeadlineExceeded).outcome,
            ModelConnectionProbeOutcome::Timeout
        );
        assert!(is_model_not_found_body(
            br#"{"error":{"code":"model_not_found","message":"The model does not exist"}}"#
        ));
        assert!(is_model_not_found_body(
            br#"{"type":"error","error":{"type":"not_found_error","message":"model: claude-missing"}}"#
        ));
        assert!(!is_model_not_found_body(
            br#"{"error":{"code":"not_found","message":"route not found"}}"#
        ));
    }

    #[tokio::test]
    async fn probe_stream_short_circuits_on_first_valid_event_before_max_tokens_failure() {
        struct SequenceSession(std::collections::VecDeque<ProviderEvent>);
        #[async_trait]
        impl ProviderSession for SequenceSession {
            async fn next_event(&mut self) -> Result<Option<ProviderEvent>, ProviderPortError> {
                Ok(self.0.pop_front())
            }
        }
        // Simulates Anthropic emitting message_start / text delta then ending with max_tokens GenerationFailed.
        let session = Box::new(SequenceSession(std::collections::VecDeque::from([
            ProviderEvent::ResponseStarted {
                response_id: "msg_01".to_owned(),
            },
            ProviderEvent::Failed(ProviderFailure::GenerationFailed),
        ])));
        let result = classify_stream_session(http::StatusCode::OK, session).await;
        assert_eq!(result.outcome, ModelConnectionProbeOutcome::Reachable);
        assert_eq!(result.http_status, Some(200));

        // Immediate SSE error event without any prior valid event still reports failure.
        let failed = Box::new(SequenceSession(std::collections::VecDeque::from([
            ProviderEvent::Failed(ProviderFailure::Authentication),
        ])));
        let result = classify_stream_session(http::StatusCode::OK, failed).await;
        assert_eq!(result.outcome, ModelConnectionProbeOutcome::AuthFailed);
        assert_eq!(result.http_status, Some(200));
    }
}
