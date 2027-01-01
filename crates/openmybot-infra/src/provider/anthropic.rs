//! Anthropic Messages streaming adapter（v3 §7.3）。

use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use async_trait::async_trait;
use http::StatusCode;
use http::header::CONTENT_TYPE;
use openmybot_application::{
    MAX_PROVIDER_REASONING_SIGNATURE_BYTES, MAX_PROVIDER_REASONING_TEXT_BYTES,
    MAX_PROVIDER_REDACTED_REASONING_BYTES, ProviderAdapter, ProviderEvent, ProviderFailure,
    ProviderMessageRole, ProviderOutputKind, ProviderPortError, ProviderReasoningBlock,
    ProviderReasoningProtocol, ProviderReasoningSource, ProviderRequest, ProviderSession,
    ProviderUsage,
};
use openmybot_contracts::thinking_effort::ThinkingEffort;
use openmybot_domain::vault::SecretBytes;
use serde_json::{Value, json};
use url::Url;

use super::common::{
    ImmediateSession, MAX_PROVIDER_FIELD_BYTES, RawProbeOutcome, classify_non_success_response,
    classify_safe_http_error, classify_stream_session, map_start_error, response_retry_after,
    validate_request,
};
use super::sse::SseDecoder;
use crate::net::safe_http::{
    ProviderApiKeyValue, SafeDialer, SafeHttpBudget, SafeHttpError, SafeHttpRequest,
    SafeHttpStreamResponse, SchemePolicy,
};

const EVENT_STREAM_CONTENT_TYPE: &str = "text/event-stream";
const FALLBACK_MAX_OUTPUT_TOKENS: u32 = 4096;

/// Anthropic API key；不可 Clone/Serialize，Debug 恒脱敏。
pub struct AnthropicApiKey(SecretBytes);

impl AnthropicApiKey {
    /// UTF-8、非空、无 CR/LF/NUL。
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, ProviderPortError> {
        Self::from_secret(SecretBytes::new(bytes))
    }

    pub(crate) fn from_secret(secret: SecretBytes) -> Result<Self, ProviderPortError> {
        let value = secret.expose();
        if value.is_empty()
            || value.len() > 16 * 1024
            || value.iter().any(|byte| matches!(*byte, 0 | b'\r' | b'\n'))
            || core::str::from_utf8(value).is_err()
        {
            return Err(ProviderPortError::InvalidRequest { field: "api_key" });
        }
        Ok(Self(secret))
    }
}

impl core::fmt::Debug for AnthropicApiKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AnthropicApiKey([redacted])")
    }
}

/// Verified Anthropic endpoint/model/budget config。
pub struct AnthropicProviderConfig {
    endpoint: Url,
    model: String,
    api_key: AnthropicApiKey,
    connect_budget: SafeHttpBudget,
    stall_timeout: Option<Duration>,
    scheme_policy: SchemePolicy,
}

impl AnthropicProviderConfig {
    /// Production HTTPS-only config。
    pub fn new(
        endpoint: Url,
        model: String,
        api_key: AnthropicApiKey,
        connect_budget: SafeHttpBudget,
        stall_timeout: Option<Duration>,
    ) -> Result<Self, ProviderPortError> {
        Self::new_with_transport_policy(
            endpoint,
            model,
            api_key,
            connect_budget,
            stall_timeout,
            SchemePolicy::HttpsOnly,
        )
    }

    /// Admin-verified self-hosted transport override；destination 仍由 SafeDialer 判定。
    pub fn new_with_transport_policy(
        endpoint: Url,
        model: String,
        api_key: AnthropicApiKey,
        connect_budget: SafeHttpBudget,
        stall_timeout: Option<Duration>,
        scheme_policy: SchemePolicy,
    ) -> Result<Self, ProviderPortError> {
        if model.is_empty()
            || model.len() > 512
            || model.as_bytes().contains(&0)
            || stall_timeout.is_some_and(|value| value.is_zero())
            || !scheme_policy.accepts(endpoint.scheme())
            || endpoint.host_str().is_none()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
        {
            return Err(ProviderPortError::InvalidRequest {
                field: "provider_config",
            });
        }
        Ok(Self {
            endpoint,
            model,
            api_key,
            connect_budget,
            stall_timeout,
            scheme_policy,
        })
    }
}

impl core::fmt::Debug for AnthropicProviderConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AnthropicProviderConfig")
            .field("origin", &self.endpoint.origin().ascii_serialization())
            .field("model", &self.model)
            .field("has_stall_timeout", &self.stall_timeout.is_some())
            .finish_non_exhaustive()
    }
}

/// Production Anthropic adapter。
pub struct AnthropicProvider {
    config: AnthropicProviderConfig,
    dialer: SafeDialer,
}

impl AnthropicProvider {
    /// 用唯一 SafeDialer 构造。
    #[must_use]
    pub const fn new(config: AnthropicProviderConfig, dialer: SafeDialer) -> Self {
        Self { config, dialer }
    }
}

impl core::fmt::Debug for AnthropicProvider {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AnthropicProvider")
            .field("config", &self.config)
            .field("dialer", &self.dialer)
            .finish()
    }
}

#[async_trait]
impl ProviderAdapter for AnthropicProvider {
    async fn start(
        &self,
        request: ProviderRequest,
    ) -> Result<Box<dyn ProviderSession>, ProviderPortError> {
        validate_request(&request)?;
        if openmybot_domain::content_governance::contains_known_secret(&self.config.model) {
            return Err(ProviderPortError::InvalidRequest {
                field: "content_secret",
            });
        }
        let body = build_request_body(&self.config.model, &request)?;
        let key = core::str::from_utf8(self.config.api_key.0.expose())
            .map_err(|_| ProviderPortError::InvalidRequest { field: "api_key" })?;
        let request = SafeHttpRequest::post_json_with_scheme(
            self.config.endpoint.clone(),
            self.config.scheme_policy,
            body,
            None,
            self.config.connect_budget,
        )
        .map_err(|_| ProviderPortError::InvalidRequest {
            field: "provider_request",
        })?
        .with_anthropic_api_key(
            ProviderApiKeyValue::parse(key)
                .map_err(|_| ProviderPortError::InvalidRequest { field: "api_key" })?,
        );
        let response = self
            .dialer
            .execute_stream(request)
            .await
            .map_err(map_start_error)?;
        if let Some(failure) = status_failure(response.status(), response_retry_after(&response)) {
            return Ok(Box::new(ImmediateSession::new(ProviderEvent::Failed(
                failure,
            ))));
        }
        if !response.status().is_success() {
            return Ok(Box::new(ImmediateSession::new(ProviderEvent::Failed(
                ProviderFailure::GenerationFailed,
            ))));
        }
        let content_type = response
            .header(&CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .split(';')
            .next()
            .unwrap_or_default()
            .trim();
        if !content_type.eq_ignore_ascii_case(EVENT_STREAM_CONTENT_TYPE) {
            return Ok(Box::new(ImmediateSession::new(ProviderEvent::Failed(
                ProviderFailure::InvalidResponse,
            ))));
        }
        let source = ProviderReasoningSource::new(
            ProviderReasoningProtocol::AnthropicMessages,
            self.config.model.clone(),
        )
        .ok_or(ProviderPortError::InvalidRequest {
            field: "provider_config",
        })?;
        Ok(Box::new(AnthropicSession {
            response,
            sse: SseDecoder::default(),
            decoder: AnthropicDecoder::with_reasoning_source(source),
            pending: VecDeque::new(),
            stall_timeout: self.config.stall_timeout,
            ended: false,
        }))
    }
}

impl AnthropicProvider {
    /// Streaming connectivity probe reusing exact Anthropic framing, SafeDialer, and SSE decoder.
    pub(crate) async fn probe(&self, request: ProviderRequest) -> RawProbeOutcome {
        use openmybot_contracts::model_connections::ModelConnectionProbeOutcome;
        if validate_request(&request).is_err()
            || openmybot_domain::content_governance::contains_known_secret(&self.config.model)
        {
            return RawProbeOutcome {
                outcome: ModelConnectionProbeOutcome::InvalidResponse,
                http_status: None,
            };
        }
        let Ok(body) = build_request_body(&self.config.model, &request) else {
            return RawProbeOutcome {
                outcome: ModelConnectionProbeOutcome::InvalidResponse,
                http_status: None,
            };
        };
        let Ok(key) = core::str::from_utf8(self.config.api_key.0.expose()) else {
            return RawProbeOutcome {
                outcome: ModelConnectionProbeOutcome::AuthFailed,
                http_status: None,
            };
        };
        let Ok(api_key_header) = ProviderApiKeyValue::parse(key) else {
            return RawProbeOutcome {
                outcome: ModelConnectionProbeOutcome::AuthFailed,
                http_status: None,
            };
        };
        let Ok(http_request) = SafeHttpRequest::post_json_with_scheme(
            self.config.endpoint.clone(),
            self.config.scheme_policy,
            body,
            None,
            self.config.connect_budget,
        ) else {
            return RawProbeOutcome {
                outcome: ModelConnectionProbeOutcome::NetworkBlocked,
                http_status: None,
            };
        };
        let http_request = http_request.with_anthropic_api_key(api_key_header);
        let response = match self.dialer.execute_stream(http_request).await {
            Ok(response) => response,
            Err(error) => return classify_safe_http_error(error),
        };
        if !response.status().is_success() {
            return classify_non_success_response(response).await;
        }
        let status = response.status();
        let content_type = response
            .header(&CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .split(';')
            .next()
            .unwrap_or_default()
            .trim();
        if !content_type.eq_ignore_ascii_case(EVENT_STREAM_CONTENT_TYPE) {
            return RawProbeOutcome {
                outcome: ModelConnectionProbeOutcome::InvalidResponse,
                http_status: Some(status.as_u16()),
            };
        }
        let session: Box<dyn ProviderSession> = Box::new(AnthropicSession {
            response,
            sse: SseDecoder::default(),
            decoder: AnthropicDecoder::default(),
            pending: VecDeque::new(),
            stall_timeout: self.config.stall_timeout,
            ended: false,
        });
        classify_stream_session(status, session).await
    }
}

pub(super) fn build_request_body(
    model: &str,
    request: &ProviderRequest,
) -> Result<Vec<u8>, ProviderPortError> {
    let body = build_request_body_object(model, request)?;
    serde_json::to_vec(&Value::Object(body)).map_err(|_| ProviderPortError::InvalidRequest {
        field: "provider_request",
    })
}

pub(super) fn build_request_body_object(
    model: &str,
    request: &ProviderRequest,
) -> Result<serde_json::Map<String, Value>, ProviderPortError> {
    build_request_body_object_with_thinking(model, request, true)
}

pub(super) fn build_request_body_object_with_thinking(
    model: &str,
    request: &ProviderRequest,
    emit_direct_thinking: bool,
) -> Result<serde_json::Map<String, Value>, ProviderPortError> {
    let mut system = Vec::new();
    let mut messages: Vec<Value> = Vec::new();
    for message in &request.messages {
        match message.role {
            ProviderMessageRole::System => system.push(message.content.as_str()),
            ProviderMessageRole::User => {
                push_message_block(
                    &mut messages,
                    "user",
                    json!({
                        "type":"text","text":message.content
                    }),
                )?;
            }
            ProviderMessageRole::Assistant => {
                for (source, block) in &message.reasoning_blocks {
                    if source.protocol() != ProviderReasoningProtocol::AnthropicMessages
                        || source.model_id() != model
                    {
                        continue;
                    }
                    let encoded = match block {
                        ProviderReasoningBlock::Thinking {
                            thinking,
                            signature,
                        } => json!({
                            "type": "thinking",
                            "thinking": thinking,
                            "signature": signature,
                        }),
                        ProviderReasoningBlock::RedactedThinking { data } => json!({
                            "type": "redacted_thinking",
                            "data": data,
                        }),
                    };
                    push_message_block(&mut messages, "assistant", encoded)?;
                }
                if !message.content.is_empty() {
                    push_message_block(
                        &mut messages,
                        "assistant",
                        json!({
                            "type":"text","text":message.content
                        }),
                    )?;
                }
                for call in &message.tool_calls {
                    push_message_block(
                        &mut messages,
                        "assistant",
                        json!({
                            "type":"tool_use",
                            "id":call.call_id,
                            "name":call.name,
                            "input":call.arguments,
                        }),
                    )?;
                }
            }
            ProviderMessageRole::Tool => {
                push_message_block(
                    &mut messages,
                    "user",
                    json!({
                        "type":"tool_result",
                        "tool_use_id":message.tool_call_id,
                        "content":message.content,
                    }),
                )?;
            }
        }
    }
    if messages.is_empty() {
        return Err(ProviderPortError::InvalidRequest {
            field: "provider_messages",
        });
    }
    let tools = request
        .tools
        .iter()
        .map(|tool| {
            json!({
                "name":tool.name,
                "description":tool.description,
                "input_schema":tool.input_schema,
            })
        })
        .collect::<Vec<_>>();
    let max_tokens = request
        .max_output_tokens
        .unwrap_or_else(|| default_max_output_tokens(model));
    let mut body = json!({
        "model":model,
        "messages":messages,
        "max_tokens":max_tokens,
        "stream":true,
    });
    if !system.is_empty() {
        body["system"] = json!(system.join("\n\n"));
    }
    if !tools.is_empty() {
        body["tools"] = Value::Array(tools);
    }
    if emit_direct_thinking && let Some(effort) = request.thinking_effort {
        apply_direct_thinking(&mut body, model, effort, max_tokens)?;
    }
    match body {
        Value::Object(map) => Ok(map),
        _ => Err(ProviderPortError::InvalidRequest {
            field: "provider_request",
        }),
    }
}

pub(super) fn classic_thinking_budget_tokens(effort: ThinkingEffort, effective_max: u32) -> u32 {
    let target = match effort {
        ThinkingEffort::Off => 0,
        ThinkingEffort::Low => 2_048,
        ThinkingEffort::Medium => 6_144,
        ThinkingEffort::High => 12_288,
        ThinkingEffort::Xhigh => 24_576,
        ThinkingEffort::Max => 32_768,
    };
    let max_budget = if effective_max >= 2_048 {
        effective_max - 1_024
    } else {
        effective_max - 1
    };
    target.clamp(1_024, max_budget)
}

fn apply_direct_thinking(
    body: &mut Value,
    model: &str,
    effort: ThinkingEffort,
    effective_max: u32,
) -> Result<(), ProviderPortError> {
    if effort == ThinkingEffort::Off {
        body["thinking"] = json!({"type": "disabled"});
        return Ok(());
    }
    if effective_max <= 1_024 {
        return Err(ProviderPortError::InvalidRequest {
            field: "max_output_tokens",
        });
    }
    let adaptive = model.starts_with("claude-opus-4-6") || model.starts_with("claude-sonnet-4-6");
    if adaptive {
        let wire_effort = match effort {
            ThinkingEffort::Max if model.starts_with("claude-opus-4-6") => "max",
            ThinkingEffort::Max | ThinkingEffort::Xhigh => "high",
            other => other.as_str(),
        };
        body["thinking"] = json!({"type": "adaptive"});
        body["output_config"] = json!({"effort": wire_effort});
    } else {
        let budget = classic_thinking_budget_tokens(effort, effective_max);
        body["thinking"] = json!({"type": "enabled", "budget_tokens": budget});
    }
    Ok(())
}

fn push_message_block(
    messages: &mut Vec<Value>,
    role: &'static str,
    block: Value,
) -> Result<(), ProviderPortError> {
    if let Some(last) = messages.last_mut()
        && last.get("role").and_then(Value::as_str) == Some(role)
    {
        let content = last
            .get_mut("content")
            .and_then(Value::as_array_mut)
            .ok_or(ProviderPortError::InvalidRequest {
                field: "provider_messages",
            })?;
        content.push(block);
        return Ok(());
    }
    messages.push(json!({"role":role,"content":[block]}));
    Ok(())
}

pub(super) fn default_max_output_tokens(model: &str) -> u32 {
    const DEFAULTS: [(&str, u32); 14] = [
        ("claude-opus-4-6", 16_384),
        ("claude-sonnet-4-6", 16_384),
        ("claude-opus-4-5", 16_384),
        ("claude-sonnet-4-5", 16_384),
        ("claude-haiku-4-5", 16_384),
        ("claude-opus-4-1", 16_384),
        ("claude-sonnet-4", 16_384),
        ("claude-opus-4", 16_384),
        ("claude-3-7-sonnet", 8192),
        ("claude-3-5-sonnet", 8192),
        ("claude-3-5-haiku", 8192),
        ("claude-3-opus", 4096),
        ("claude-3-sonnet", 4096),
        ("claude-3-haiku", 4096),
    ];
    DEFAULTS
        .iter()
        .find_map(|(prefix, limit)| model.starts_with(prefix).then_some(*limit))
        .unwrap_or(FALLBACK_MAX_OUTPUT_TOKENS)
}

fn status_failure(status: StatusCode, retry_after: Option<Duration>) -> Option<ProviderFailure> {
    match status {
        StatusCode::BAD_REQUEST => Some(ProviderFailure::InvalidResponse),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Some(ProviderFailure::Authentication),
        StatusCode::TOO_MANY_REQUESTS => Some(ProviderFailure::RateLimited { retry_after }),
        status if status.is_server_error() => {
            Some(ProviderFailure::ServerUnavailable { retry_after })
        }
        _ => None,
    }
}

struct AnthropicSession {
    response: SafeHttpStreamResponse,
    sse: SseDecoder,
    decoder: AnthropicDecoder,
    pending: VecDeque<ProviderEvent>,
    stall_timeout: Option<Duration>,
    ended: bool,
}

#[async_trait]
impl ProviderSession for AnthropicSession {
    async fn next_event(&mut self) -> Result<Option<ProviderEvent>, ProviderPortError> {
        loop {
            if let Some(event) = self.pending.pop_front() {
                return Ok(Some(event));
            }
            if self.ended {
                return Ok(None);
            }
            match self.response.next_chunk(self.stall_timeout).await {
                Ok(Some(chunk)) => {
                    let data = match self.sse.push(&chunk) {
                        Ok(data) => data,
                        Err(_) => {
                            self.fail(ProviderFailure::InvalidResponse);
                            continue;
                        }
                    };
                    for event in data {
                        match self.decoder.ingest(&event) {
                            Ok(events) => self.pending.extend(events),
                            Err(failure) => {
                                self.fail(failure);
                                break;
                            }
                        }
                    }
                }
                Ok(None) => {
                    if self.sse.finish().is_err() {
                        self.fail(ProviderFailure::InvalidResponse);
                    } else {
                        match self.decoder.finish() {
                            Ok(events) => {
                                self.pending.extend(events);
                                self.ended = true;
                            }
                            Err(failure) => self.fail(failure),
                        }
                    }
                }
                Err(SafeHttpError::StreamStalled) => self.fail(ProviderFailure::StreamStalled),
                Err(_) => self.fail(ProviderFailure::Transport),
            }
        }
    }
}

impl AnthropicSession {
    fn fail(&mut self, failure: ProviderFailure) {
        self.pending.clear();
        self.pending.push_back(ProviderEvent::Failed(failure));
        self.ended = true;
    }
}

#[derive(Default)]
pub(super) struct AnthropicDecoder {
    reasoning_source: Option<ProviderReasoningSource>,
    response_id: Option<String>,
    blocks: BTreeMap<u32, AnthropicBlock>,
    input_tokens: Option<u64>,
    output_tokens: Option<u64>,
    cached_input_tokens: Option<u64>,
    cache_creation_input_tokens: Option<u64>,
    stop_seen: bool,
    terminal: bool,
}

enum AnthropicBlock {
    Text,
    Reasoning {
        thinking: String,
        signature: String,
    },
    RedactedReasoning {
        data: String,
    },
    Tool {
        call_id: String,
        name: String,
        initial_input: Value,
        arguments: String,
    },
    Extension,
}

impl AnthropicDecoder {
    pub(super) fn with_reasoning_source(source: ProviderReasoningSource) -> Self {
        Self {
            reasoning_source: Some(source),
            ..Self::default()
        }
    }

    pub(super) fn ingest(&mut self, data: &str) -> Result<Vec<ProviderEvent>, ProviderFailure> {
        let value: Value =
            serde_json::from_str(data).map_err(|_| ProviderFailure::InvalidResponse)?;
        self.ingest_value(&value)
    }

    pub(super) fn ingest_value(
        &mut self,
        value: &Value,
    ) -> Result<Vec<ProviderEvent>, ProviderFailure> {
        if self.terminal {
            return Err(ProviderFailure::InvalidResponse);
        }
        let event_type = string_field(value, "type")?;
        let mut output = Vec::new();
        match event_type {
            "message_start" => {
                if self.response_id.is_some() || !self.blocks.is_empty() {
                    return Err(ProviderFailure::InvalidResponse);
                }
                let message = object_field(value, "message")?;
                let id = string_field(message, "id")?.to_owned();
                let content = message
                    .get("content")
                    .and_then(Value::as_array)
                    .ok_or(ProviderFailure::InvalidResponse)?;
                if !content.is_empty() {
                    return Err(ProviderFailure::InvalidResponse);
                }
                self.response_id = Some(id.clone());
                self.update_usage(message.get("usage"))?;
                output.push(ProviderEvent::ResponseStarted { response_id: id });
            }
            "content_block_start" => {
                self.require_started()?;
                let index = u32_field(value, "index")?;
                let block = object_field(value, "content_block")?;
                let block_type = string_field(block, "type")?;
                let (state, kind) = match block_type {
                    "text" => {
                        let initial = bounded_string_field(block, "text")?;
                        if !initial.is_empty() {
                            output.push(ProviderEvent::TextDelta {
                                index,
                                delta: initial.to_owned(),
                            });
                        }
                        (AnthropicBlock::Text, ProviderOutputKind::Message)
                    }
                    "thinking" => {
                        let initial = bounded_string_field_max(
                            block,
                            "thinking",
                            MAX_PROVIDER_REASONING_TEXT_BYTES,
                        )?;
                        let initial_sig = optional_bounded_string_field_max(
                            block,
                            "signature",
                            MAX_PROVIDER_REASONING_SIGNATURE_BYTES,
                        )?;
                        if !initial.is_empty() {
                            output.push(ProviderEvent::ReasoningDelta {
                                index,
                                delta: initial.to_owned(),
                            });
                        }
                        (
                            AnthropicBlock::Reasoning {
                                thinking: initial.to_owned(),
                                signature: initial_sig.to_owned(),
                            },
                            ProviderOutputKind::Reasoning,
                        )
                    }
                    "redacted_thinking" => {
                        let data = bounded_string_field_max(
                            block,
                            "data",
                            MAX_PROVIDER_REDACTED_REASONING_BYTES,
                        )?;
                        if data.is_empty() {
                            return Err(ProviderFailure::InvalidResponse);
                        }
                        (
                            AnthropicBlock::RedactedReasoning {
                                data: data.to_owned(),
                            },
                            ProviderOutputKind::Reasoning,
                        )
                    }
                    "tool_use" => {
                        let call_id = string_field(block, "id")?.to_owned();
                        let name = string_field(block, "name")?.to_owned();
                        let initial_input = block
                            .get("input")
                            .filter(|value| value.is_object())
                            .cloned()
                            .ok_or(ProviderFailure::InvalidResponse)?;
                        output.push(ProviderEvent::ToolCallStarted {
                            index,
                            call_id: call_id.clone(),
                            name: Some(name.clone()),
                        });
                        (
                            AnthropicBlock::Tool {
                                call_id,
                                name,
                                initial_input,
                                arguments: String::new(),
                            },
                            ProviderOutputKind::FunctionCall,
                        )
                    }
                    _ => (AnthropicBlock::Extension, ProviderOutputKind::Extension),
                };
                if self.blocks.insert(index, state).is_some() {
                    return Err(ProviderFailure::InvalidResponse);
                }
                output.insert(0, ProviderEvent::OutputItemAdded { index, kind });
            }
            "content_block_delta" => {
                self.require_started()?;
                let index = u32_field(value, "index")?;
                let delta = object_field(value, "delta")?;
                let delta_type = string_field(delta, "type")?;
                let block = self
                    .blocks
                    .get_mut(&index)
                    .ok_or(ProviderFailure::InvalidResponse)?;
                match (block, delta_type) {
                    (AnthropicBlock::Text, "text_delta") => {
                        let text = bounded_string_field(delta, "text")?;
                        if !text.is_empty() {
                            output.push(ProviderEvent::TextDelta {
                                index,
                                delta: text.to_owned(),
                            });
                        }
                    }
                    (AnthropicBlock::Reasoning { thinking, .. }, "thinking_delta") => {
                        let delta_text = bounded_string_field_max(
                            delta,
                            "thinking",
                            MAX_PROVIDER_REASONING_TEXT_BYTES,
                        )?;
                        if delta_text.len()
                            > MAX_PROVIDER_REASONING_TEXT_BYTES.saturating_sub(thinking.len())
                        {
                            return Err(ProviderFailure::InvalidResponse);
                        }
                        thinking.push_str(delta_text);
                        if !delta_text.is_empty() {
                            output.push(ProviderEvent::ReasoningDelta {
                                index,
                                delta: delta_text.to_owned(),
                            });
                        }
                    }
                    (AnthropicBlock::Reasoning { signature, .. }, "signature_delta") => {
                        let delta_sig = bounded_string_field_max(
                            delta,
                            "signature",
                            MAX_PROVIDER_REASONING_SIGNATURE_BYTES,
                        )?;
                        if delta_sig.len()
                            > MAX_PROVIDER_REASONING_SIGNATURE_BYTES.saturating_sub(signature.len())
                        {
                            return Err(ProviderFailure::InvalidResponse);
                        }
                        signature.push_str(delta_sig);
                    }
                    (AnthropicBlock::Text, "citations_delta") | (AnthropicBlock::Extension, _) => {}
                    (
                        AnthropicBlock::Tool {
                            call_id, arguments, ..
                        },
                        "input_json_delta",
                    ) => {
                        let partial = bounded_string_field(delta, "partial_json")?;
                        if partial.len() > MAX_PROVIDER_FIELD_BYTES.saturating_sub(arguments.len())
                        {
                            return Err(ProviderFailure::InvalidResponse);
                        }
                        arguments.push_str(partial);
                        if !partial.is_empty() {
                            output.push(ProviderEvent::ToolArgumentsDelta {
                                index,
                                call_id: call_id.clone(),
                                delta: partial.to_owned(),
                            });
                        }
                    }
                    _ => return Err(ProviderFailure::InvalidResponse),
                }
            }
            "content_block_stop" => {
                self.require_started()?;
                let index = u32_field(value, "index")?;
                let block = self
                    .blocks
                    .remove(&index)
                    .ok_or(ProviderFailure::InvalidResponse)?;
                match block {
                    AnthropicBlock::Reasoning {
                        thinking,
                        signature,
                    } => {
                        if let Some(source) = self.reasoning_source.clone()
                            && !signature.is_empty()
                        {
                            let reasoning = ProviderReasoningBlock::thinking(thinking, signature)
                                .ok_or(ProviderFailure::InvalidResponse)?;
                            output.push(ProviderEvent::ReasoningBlockCompleted {
                                index,
                                source,
                                block: reasoning,
                            });
                        }
                    }
                    AnthropicBlock::RedactedReasoning { data } => {
                        if let Some(source) = self.reasoning_source.clone() {
                            let reasoning = ProviderReasoningBlock::redacted_thinking(data)
                                .ok_or(ProviderFailure::InvalidResponse)?;
                            output.push(ProviderEvent::ReasoningBlockCompleted {
                                index,
                                source,
                                block: reasoning,
                            });
                        }
                    }
                    AnthropicBlock::Tool {
                        call_id,
                        name,
                        initial_input,
                        arguments,
                    } => {
                        let arguments = if arguments.is_empty() {
                            initial_input
                        } else {
                            if initial_input
                                .as_object()
                                .is_some_and(|value| !value.is_empty())
                            {
                                return Err(ProviderFailure::InvalidResponse);
                            }
                            serde_json::from_str(&arguments)
                                .map_err(|_| ProviderFailure::InvalidResponse)?
                        };
                        if !arguments.is_object() {
                            return Err(ProviderFailure::InvalidResponse);
                        }
                        output.push(ProviderEvent::ToolCallCompleted {
                            index,
                            call_id,
                            name,
                            arguments,
                        });
                    }
                    AnthropicBlock::Text | AnthropicBlock::Extension => {}
                }
            }
            "message_delta" => {
                self.require_started()?;
                self.update_usage(value.get("usage"))?;
                let delta = object_field(value, "delta")?;
                match delta.get("stop_reason") {
                    None | Some(Value::Null) => {}
                    Some(Value::String(reason)) => match reason.as_str() {
                        "end_turn" | "stop_sequence" | "tool_use" | "pause_turn" | "refusal" => {
                            self.stop_seen = true;
                        }
                        "max_tokens" | "model_context_window_exceeded" => {
                            self.terminal = true;
                            output.push(ProviderEvent::Failed(ProviderFailure::GenerationFailed));
                        }
                        _ => return Err(ProviderFailure::InvalidResponse),
                    },
                    _ => return Err(ProviderFailure::InvalidResponse),
                }
            }
            "message_stop" => {
                self.require_started()?;
                if !self.blocks.is_empty()
                    || !self.stop_seen
                    || self.input_tokens.is_none()
                    || self.output_tokens.is_none()
                {
                    return Err(ProviderFailure::InvalidResponse);
                }
                let usage = ProviderUsage {
                    input_tokens: self.input_tokens.expect("checked"),
                    output_tokens: self.output_tokens.expect("checked"),
                    total_tokens: self
                        .input_tokens
                        .expect("checked")
                        .checked_add(self.output_tokens.expect("checked"))
                        .ok_or(ProviderFailure::InvalidResponse)?,
                    cached_input_tokens: self.cached_input_tokens,
                    cache_creation_input_tokens: self.cache_creation_input_tokens,
                };
                output.push(ProviderEvent::Usage(usage));
                output.push(ProviderEvent::Completed);
                self.terminal = true;
            }
            "error" => {
                let error = object_field(value, "error")?;
                let failure = match string_field(error, "type")? {
                    "authentication_error" | "permission_error" => ProviderFailure::Authentication,
                    "rate_limit_error" => ProviderFailure::RateLimited { retry_after: None },
                    "overloaded_error" | "api_error" => {
                        ProviderFailure::ServerUnavailable { retry_after: None }
                    }
                    "invalid_request_error" => ProviderFailure::InvalidResponse,
                    _ => ProviderFailure::GenerationFailed,
                };
                output.push(ProviderEvent::Failed(failure));
                self.terminal = true;
            }
            "ping" => {}
            _ => {}
        }
        Ok(output)
    }

    fn require_started(&self) -> Result<(), ProviderFailure> {
        self.response_id
            .as_ref()
            .map(|_| ())
            .ok_or(ProviderFailure::InvalidResponse)
    }

    fn update_usage(&mut self, usage: Option<&Value>) -> Result<(), ProviderFailure> {
        let Some(usage) = usage else {
            return Ok(());
        };
        if usage.is_null() {
            return Ok(());
        }
        if let Some(input) = usage.get("input_tokens") {
            let input = input.as_u64().ok_or(ProviderFailure::InvalidResponse)?;
            if self.input_tokens.is_some_and(|known| input < known) {
                return Err(ProviderFailure::InvalidResponse);
            }
            self.input_tokens = Some(input);
        }
        if let Some(output) = usage.get("output_tokens") {
            let output = output.as_u64().ok_or(ProviderFailure::InvalidResponse)?;
            if self.output_tokens.is_some_and(|known| output < known) {
                return Err(ProviderFailure::InvalidResponse);
            }
            self.output_tokens = Some(output);
        }
        if let Some(cached) = usage.get("cache_read_input_tokens").and_then(Value::as_u64) {
            self.cached_input_tokens = Some(
                self.cached_input_tokens
                    .map_or(cached, |known| known.max(cached)),
            );
        }
        if let Some(created) = usage
            .get("cache_creation_input_tokens")
            .and_then(Value::as_u64)
        {
            self.cache_creation_input_tokens = Some(
                self.cache_creation_input_tokens
                    .map_or(created, |known| known.max(created)),
            );
        }
        Ok(())
    }

    pub(super) fn finish(&self) -> Result<Vec<ProviderEvent>, ProviderFailure> {
        if self.terminal {
            Ok(Vec::new())
        } else {
            Err(ProviderFailure::InvalidResponse)
        }
    }
}

fn object_field<'a>(value: &'a Value, field: &str) -> Result<&'a Value, ProviderFailure> {
    value
        .get(field)
        .filter(|value| value.is_object())
        .ok_or(ProviderFailure::InvalidResponse)
}

fn string_field<'a>(value: &'a Value, field: &str) -> Result<&'a str, ProviderFailure> {
    value
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= MAX_PROVIDER_FIELD_BYTES)
        .ok_or(ProviderFailure::InvalidResponse)
}

fn bounded_string_field<'a>(value: &'a Value, field: &str) -> Result<&'a str, ProviderFailure> {
    bounded_string_field_max(value, field, MAX_PROVIDER_FIELD_BYTES)
}

fn bounded_string_field_max<'a>(
    value: &'a Value,
    field: &str,
    max_bytes: usize,
) -> Result<&'a str, ProviderFailure> {
    value
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| value.len() <= max_bytes)
        .ok_or(ProviderFailure::InvalidResponse)
}

fn optional_bounded_string_field_max<'a>(
    value: &'a Value,
    field: &str,
    max_bytes: usize,
) -> Result<&'a str, ProviderFailure> {
    match value.get(field) {
        None | Some(Value::Null) => Ok(""),
        Some(Value::String(text)) if text.len() <= max_bytes => Ok(text.as_str()),
        _ => Err(ProviderFailure::InvalidResponse),
    }
}

fn u32_field(value: &Value, field: &str) -> Result<u32, ProviderFailure> {
    value
        .get(field)
        .and_then(Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
        .ok_or(ProviderFailure::InvalidResponse)
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::*;
    use crate::net::safe_http::{CidrAllowlist, EgressPolicy};

    #[test]
    fn official_flow_normalizes_thinking_text_partial_tool_json_usage_and_unknown_events() {
        let mut decoder = AnthropicDecoder::default();
        let mut events = Vec::new();
        for data in [
            r#"{"type":"message_start","message":{"id":"msg_1","content":[],"usage":{"input_tokens":25,"output_tokens":1}}}"#,
            r#"{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}"#,
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"consider"}}"#,
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"opaque"}}"#,
            r#"{"type":"content_block_stop","index":0}"#,
            r#"{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}"#,
            r#"{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"hello"}}"#,
            r#"{"type":"content_block_stop","index":1}"#,
            r#"{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"toolu_1","name":"weather","input":{}}}"#,
            r#"{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"city\":"}}"#,
            r#"{"type":"future_extension","opaque":true}"#,
            r#"{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"\"Paris\"}"}}"#,
            r#"{"type":"content_block_stop","index":2}"#,
            r#"{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":15}}"#,
            r#"{"type":"message_stop"}"#,
        ] {
            events.extend(decoder.ingest(data).unwrap());
        }
        assert!(matches!(events[0], ProviderEvent::ResponseStarted { .. }));
        assert!(events.iter().any(|event| matches!(
            event,
            ProviderEvent::ReasoningDelta { delta, .. } if delta == "consider"
        )));
        assert!(events.iter().any(|event| matches!(
            event,
            ProviderEvent::ToolCallCompleted { name, arguments, .. }
                if name == "weather" && arguments == &json!({"city":"Paris"})
        )));
        assert_eq!(
            events[events.len() - 2],
            ProviderEvent::Usage(ProviderUsage {
                input_tokens: 25,
                output_tokens: 15,
                total_tokens: 40,
                cached_input_tokens: None,
                cache_creation_input_tokens: None,
            })
        );
        assert_eq!(events.last(), Some(&ProviderEvent::Completed));
        assert_eq!(decoder.finish(), Ok(Vec::new()));
    }

    #[test]
    fn prompt_cache_tokens_in_message_start_survive_message_delta_and_degrade_leniently() {
        let mut decoder = AnthropicDecoder::default();
        let mut events = Vec::new();
        for data in [
            r#"{"type":"message_start","message":{"id":"msg_cache","content":[],"usage":{"input_tokens":50,"output_tokens":1,"cache_read_input_tokens":120,"cache_creation_input_tokens":40}}}"#,
            r#"{"type":"content_block_start","index":0,"content_block":{"type":"text","text":"ok"}}"#,
            r#"{"type":"content_block_stop","index":0}"#,
            r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":9}}"#,
            r#"{"type":"message_stop"}"#,
        ] {
            events.extend(decoder.ingest(data).unwrap());
        }
        assert_eq!(
            events[events.len() - 2],
            ProviderEvent::Usage(ProviderUsage {
                input_tokens: 50,
                output_tokens: 9,
                total_tokens: 59,
                cached_input_tokens: Some(120),
                cache_creation_input_tokens: Some(40),
            })
        );

        let mut malformed = AnthropicDecoder::default();
        let mut degraded_events = Vec::new();
        for data in [
            r#"{"type":"message_start","message":{"id":"msg_bad_cache","content":[],"usage":{"input_tokens":10,"output_tokens":1,"cache_read_input_tokens":"bad","cache_creation_input_tokens":-5}}}"#,
            r#"{"type":"content_block_start","index":0,"content_block":{"type":"text","text":"ok"}}"#,
            r#"{"type":"content_block_stop","index":0}"#,
            r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":4,"cache_read_input_tokens":null}}"#,
            r#"{"type":"message_stop"}"#,
        ] {
            degraded_events.extend(malformed.ingest(data).unwrap());
        }
        assert_eq!(
            degraded_events[degraded_events.len() - 2],
            ProviderEvent::Usage(ProviderUsage {
                input_tokens: 10,
                output_tokens: 4,
                total_tokens: 14,
                cached_input_tokens: None,
                cache_creation_input_tokens: None,
            })
        );
    }

    #[test]
    fn malformed_event_order_and_partial_tool_json_fail_closed() {
        let mut decoder = AnthropicDecoder::default();
        assert_eq!(
            decoder.ingest(r#"{"type":"content_block_stop","index":0}"#),
            Err(ProviderFailure::InvalidResponse)
        );
        decoder
            .ingest(r#"{"type":"message_start","message":{"id":"m","content":[],"usage":{"input_tokens":1,"output_tokens":1}}}"#)
            .unwrap();
        decoder
            .ingest(r#"{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"t","name":"x","input":{}}}"#)
            .unwrap();
        decoder
            .ingest(r#"{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{"}}"#)
            .unwrap();
        assert_eq!(
            decoder.ingest(r#"{"type":"content_block_stop","index":0}"#),
            Err(ProviderFailure::InvalidResponse)
        );
    }

    #[test]
    fn request_shape_separates_system_merges_roles_and_matches_locked_max_token_default() {
        let request = ProviderRequest {
            route: openmybot_application::ProviderRoute::Managed,
            messages: vec![
                openmybot_application::ProviderMessage {
                    role: ProviderMessageRole::System,
                    content: "standing".to_owned(),
                    tool_call_id: None,
                    tool_name: None,
                    tool_calls: Vec::new(),
                    reasoning_blocks: Vec::new(),
                },
                openmybot_application::ProviderMessage {
                    role: ProviderMessageRole::User,
                    content: "one".to_owned(),
                    tool_call_id: None,
                    tool_name: None,
                    tool_calls: Vec::new(),
                    reasoning_blocks: Vec::new(),
                },
                openmybot_application::ProviderMessage {
                    role: ProviderMessageRole::User,
                    content: "two".to_owned(),
                    tool_call_id: None,
                    tool_name: None,
                    tool_calls: Vec::new(),
                    reasoning_blocks: Vec::new(),
                },
                openmybot_application::ProviderMessage {
                    role: ProviderMessageRole::Assistant,
                    content: String::new(),
                    tool_call_id: None,
                    tool_name: None,
                    tool_calls: vec![openmybot_application::ProviderToolCall {
                        call_id: "call-1".to_owned(),
                        name: "remember".to_owned(),
                        arguments: json!({"content":"tea"}),
                    }],
                    reasoning_blocks: Vec::new(),
                },
                openmybot_application::ProviderMessage {
                    role: ProviderMessageRole::Tool,
                    content: "remembered".to_owned(),
                    tool_call_id: Some("call-1".to_owned()),
                    tool_name: Some("remember".to_owned()),
                    tool_calls: Vec::new(),
                    reasoning_blocks: Vec::new(),
                },
            ],
            tools: vec![openmybot_application::ProviderToolDefinition {
                name: "lookup".to_owned(),
                description: "look up".to_owned(),
                input_schema: json!({"type":"object"}),
            }],
            max_output_tokens: None,
            rate_card: None,
            cost_cap: None,
            thinking_effort: None,
        };
        let body: Value =
            serde_json::from_slice(&build_request_body("claude-sonnet-4-5", &request).unwrap())
                .unwrap();
        assert_eq!(body["system"], "standing");
        assert_eq!(body["messages"].as_array().unwrap().len(), 3);
        assert_eq!(body["messages"][0]["content"].as_array().unwrap().len(), 2);
        assert_eq!(body["messages"][1]["content"][0]["type"], "tool_use");
        assert_eq!(body["messages"][2]["content"][0]["type"], "tool_result");
        assert_eq!(body["max_tokens"], 16_384);
        assert_eq!(body["tools"][0]["input_schema"]["type"], "object");
    }

    #[tokio::test]
    async fn adapter_sends_fixed_headers_and_streams_through_safe_dialer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_http_request(&mut stream).await;
            assert!(request.starts_with("POST /v1/messages "));
            assert!(request.contains("x-api-key: anthropic-test-key"));
            assert!(request.contains("anthropic-version: 2023-06-01"));
            let body = concat!(
                "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_local\",\"content\":[],\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}}\n\n",
                "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
                "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hello\"}}\n\n",
                "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
                "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":2}}\n\n",
                "data: {\"type\":\"message_stop\"}\n\n",
            );
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(header.as_bytes()).await.unwrap();
            stream.write_all(body.as_bytes()).await.unwrap();
        });
        let config = AnthropicProviderConfig::new_with_transport_policy(
            Url::parse(&format!("http://{address}/v1/messages")).unwrap(),
            "claude-sonnet-4-5".to_owned(),
            AnthropicApiKey::from_bytes(b"anthropic-test-key".to_vec()).unwrap(),
            SafeHttpBudget::new(64 * 1024, Duration::from_secs(2)).unwrap(),
            Some(Duration::from_secs(1)),
            SchemePolicy::HttpOrHttps,
        )
        .unwrap();
        assert!(!format!("{config:?}").contains("anthropic-test-key"));
        let adapter = AnthropicProvider::new(
            config,
            SafeDialer::new(EgressPolicy::new(
                CidrAllowlist::parse_exact(["127.0.0.1/32"]).unwrap(),
            )),
        );
        let mut session = adapter
            .start(ProviderRequest {
                route: openmybot_application::ProviderRoute::Managed,
                messages: vec![openmybot_application::ProviderMessage {
                    role: ProviderMessageRole::User,
                    content: "hello".to_owned(),
                    tool_call_id: None,
                    tool_name: None,
                    tool_calls: Vec::new(),
                    reasoning_blocks: Vec::new(),
                }],
                tools: Vec::new(),
                max_output_tokens: Some(16),
                rate_card: None,
                cost_cap: None,
                thinking_effort: None,
            })
            .await
            .unwrap();
        let mut events = Vec::new();
        while let Some(event) = session.next_event().await.unwrap() {
            events.push(event);
        }
        assert!(matches!(
            events.first(),
            Some(ProviderEvent::ResponseStarted { response_id }) if response_id == "msg_local"
        ));
        assert!(events.iter().any(|event| matches!(
            event,
            ProviderEvent::TextDelta { delta, .. } if delta == "hello"
        )));
        assert_eq!(events.last(), Some(&ProviderEvent::Completed));
        server.await.unwrap();
    }

    #[test]
    fn status_and_in_stream_errors_normalize_without_vendor_text() {
        assert_eq!(
            status_failure(StatusCode::BAD_REQUEST, None),
            Some(ProviderFailure::InvalidResponse)
        );
        assert_eq!(
            status_failure(StatusCode::TOO_MANY_REQUESTS, Some(Duration::from_secs(2))),
            Some(ProviderFailure::RateLimited {
                retry_after: Some(Duration::from_secs(2))
            })
        );
        let mut decoder = AnthropicDecoder::default();
        assert_eq!(
            decoder
                .ingest(r#"{"type":"error","error":{"type":"overloaded_error","message":"secret vendor text"}}"#)
                .unwrap(),
            [ProviderEvent::Failed(ProviderFailure::ServerUnavailable {
                retry_after: None
            })]
        );
    }

    #[test]
    fn signed_and_redacted_reasoning_roundtrip_and_cross_model_blocks_are_omitted() {
        let source = ProviderReasoningSource::new(
            ProviderReasoningProtocol::AnthropicMessages,
            "claude-sonnet-4-5".to_owned(),
        )
        .unwrap();
        let other = ProviderReasoningSource::new(
            ProviderReasoningProtocol::AnthropicMessages,
            "claude-opus-4-6".to_owned(),
        )
        .unwrap();
        let mut decoder = AnthropicDecoder::with_reasoning_source(source.clone());
        let mut events = Vec::new();
        for data in [
            r#"{"type":"message_start","message":{"id":"msg_r","content":[],"usage":{"input_tokens":5,"output_tokens":1}}}"#,
            r#"{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"init ","signature":"sig-a"}}"#,
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"more"}}"#,
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"-b"}}"#,
            r#"{"type":"content_block_stop","index":0}"#,
            r#"{"type":"content_block_start","index":1,"content_block":{"type":"redacted_thinking","data":"opaque-data"}}"#,
            r#"{"type":"content_block_stop","index":1}"#,
            r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":3}}"#,
            r#"{"type":"message_stop"}"#,
        ] {
            events.extend(decoder.ingest(data).unwrap());
        }
        assert!(
            events.contains(&ProviderEvent::ReasoningBlockCompleted {
                index: 0,
                source: source.clone(),
                block: ProviderReasoningBlock::thinking(
                    "init more".to_owned(),
                    "sig-a-b".to_owned()
                )
                .unwrap(),
            })
        );
        assert!(events.contains(&ProviderEvent::ReasoningBlockCompleted {
            index: 1,
            source: source.clone(),
            block: ProviderReasoningBlock::redacted_thinking("opaque-data".to_owned()).unwrap(),
        }));

        // Default decoder (no reasoning_source) emits no ReasoningBlockCompleted.
        let mut unsigned_decoder = AnthropicDecoder::default();
        let mut unsigned_events = Vec::new();
        for data in [
            r#"{"type":"message_start","message":{"id":"msg_u","content":[],"usage":{"input_tokens":1,"output_tokens":1}}}"#,
            r#"{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"x","signature":"s"}}"#,
            r#"{"type":"content_block_stop","index":0}"#,
        ] {
            unsigned_events.extend(unsigned_decoder.ingest(data).unwrap());
        }
        assert!(
            !unsigned_events
                .iter()
                .any(|e| matches!(e, ProviderEvent::ReasoningBlockCompleted { .. }))
        );

        // Replaying matching blocks emits them BEFORE text/tool_use; mismatched model is omitted.
        let req = ProviderRequest {
            route: openmybot_application::ProviderRoute::Managed,
            messages: vec![
                openmybot_application::ProviderMessage {
                    role: ProviderMessageRole::User,
                    content: "hi".to_owned(),
                    tool_call_id: None,
                    tool_name: None,
                    tool_calls: Vec::new(),
                    reasoning_blocks: Vec::new(),
                },
                openmybot_application::ProviderMessage {
                    role: ProviderMessageRole::Assistant,
                    content: "ans".to_owned(),
                    tool_call_id: None,
                    tool_name: None,
                    tool_calls: vec![openmybot_application::ProviderToolCall {
                        call_id: "c1".to_owned(),
                        name: "tool_a".to_owned(),
                        arguments: json!({}),
                    }],
                    reasoning_blocks: vec![
                        (
                            source.clone(),
                            ProviderReasoningBlock::thinking("t".to_owned(), "s".to_owned())
                                .unwrap(),
                        ),
                        (
                            other,
                            ProviderReasoningBlock::thinking("drop".to_owned(), "s2".to_owned())
                                .unwrap(),
                        ),
                        (
                            source,
                            ProviderReasoningBlock::redacted_thinking("d".to_owned()).unwrap(),
                        ),
                    ],
                },
                openmybot_application::ProviderMessage {
                    role: ProviderMessageRole::Tool,
                    content: "res".to_owned(),
                    tool_call_id: Some("c1".to_owned()),
                    tool_name: Some("tool_a".to_owned()),
                    tool_calls: Vec::new(),
                    reasoning_blocks: Vec::new(),
                },
            ],
            tools: Vec::new(),
            max_output_tokens: Some(4096),
            rate_card: None,
            cost_cap: None,
            thinking_effort: None,
        };
        let body: Value =
            serde_json::from_slice(&build_request_body("claude-sonnet-4-5", &req).unwrap())
                .unwrap();
        let blocks = body["messages"][1]["content"].as_array().unwrap();
        assert_eq!(blocks.len(), 4);
        assert_eq!(blocks[0]["type"], "thinking");
        assert_eq!(blocks[1]["type"], "redacted_thinking");
        assert_eq!(blocks[2]["type"], "text");
        assert_eq!(blocks[3]["type"], "tool_use");
    }

    #[test]
    fn direct_thinking_maps_off_classic_clamp_adaptive_and_tool_tail_merge() {
        let base_req = |model_max: Option<u32>, effort: Option<ThinkingEffort>| ProviderRequest {
            route: openmybot_application::ProviderRoute::Managed,
            messages: vec![
                openmybot_application::ProviderMessage {
                    role: ProviderMessageRole::User,
                    content: "u1".to_owned(),
                    tool_call_id: None,
                    tool_name: None,
                    tool_calls: Vec::new(),
                    reasoning_blocks: Vec::new(),
                },
                openmybot_application::ProviderMessage {
                    role: ProviderMessageRole::Tool,
                    content: "orphan-tail-tool".to_owned(),
                    tool_call_id: Some("c1".to_owned()),
                    tool_name: Some("t".to_owned()),
                    tool_calls: Vec::new(),
                    reasoning_blocks: Vec::new(),
                },
            ],
            tools: Vec::new(),
            max_output_tokens: model_max,
            rate_card: None,
            cost_cap: None,
            thinking_effort: effort,
        };

        // Tool-tail user merge via push_message_block (e.g. empty assistant after max_tokens).
        let off_body: Value = serde_json::from_slice(
            &build_request_body(
                "claude-sonnet-4-5",
                &base_req(Some(512), Some(ThinkingEffort::Off)),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(off_body["thinking"], json!({"type": "disabled"}));
        assert_eq!(off_body["messages"].as_array().unwrap().len(), 1);
        assert_eq!(
            off_body["messages"][0]["content"].as_array().unwrap().len(),
            2
        );

        // Classic effective_max <= 1024 refused.
        assert_eq!(
            build_request_body(
                "claude-sonnet-4-5",
                &base_req(Some(1024), Some(ThinkingEffort::Low))
            ),
            Err(ProviderPortError::InvalidRequest {
                field: "max_output_tokens"
            })
        );

        // Classic clamp reserves >=1024 output when effective_max >= 2048.
        let clamped: Value = serde_json::from_slice(
            &build_request_body(
                "claude-sonnet-4-5",
                &base_req(Some(2048), Some(ThinkingEffort::Max)),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            clamped["thinking"],
            json!({"type": "enabled", "budget_tokens": 1024})
        );
        let classic_low: Value = serde_json::from_slice(
            &build_request_body(
                "claude-sonnet-4-5",
                &base_req(Some(1500), Some(ThinkingEffort::Low)),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            classic_low["thinking"],
            json!({"type": "enabled", "budget_tokens": 1499})
        );

        // Adaptive opus-4-6 maps Max -> max; sonnet-4-6 maps Max -> high.
        let opus_max: Value = serde_json::from_slice(
            &build_request_body(
                "claude-opus-4-6",
                &base_req(Some(8192), Some(ThinkingEffort::Max)),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(opus_max["thinking"], json!({"type": "adaptive"}));
        assert_eq!(opus_max["output_config"], json!({"effort": "max"}));
        let sonnet_max: Value = serde_json::from_slice(
            &build_request_body(
                "claude-sonnet-4-6",
                &base_req(Some(8192), Some(ThinkingEffort::Max)),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(sonnet_max["output_config"], json!({"effort": "high"}));
    }

    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> String {
        let mut bytes = Vec::new();
        let mut buffer = [0_u8; 1024];
        let header_end;
        loop {
            let count = stream.read(&mut buffer).await.unwrap();
            assert_ne!(count, 0);
            bytes.extend_from_slice(&buffer[..count]);
            if let Some(position) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                header_end = position + 4;
                break;
            }
        }
        let headers = core::str::from_utf8(&bytes[..header_end]).unwrap();
        let content_length = headers
            .lines()
            .find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("content-length: ")
                    .and_then(|value| value.parse::<usize>().ok())
            })
            .unwrap();
        while bytes.len() < header_end + content_length {
            let count = stream.read(&mut buffer).await.unwrap();
            assert_ne!(count, 0);
            bytes.extend_from_slice(&buffer[..count]);
        }
        String::from_utf8(bytes).unwrap()
    }
}
