//! Personal custom-model connection management. Read DTOs never contain secret material.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{fmt, sync::Arc};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::thinking_effort::ThinkingEffort;
use crate::vendor_brand::ModelVendorBrand;

fn deserialize_required_option<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    Option::<T>::deserialize(deserializer)
}

/// New bounded personal inventory page.
pub const MODEL_CONNECTION_PAGE_SIZE: usize = 100;
/// Maximum user-authored display name in UTF-8 bytes.
pub const MAX_MODEL_CONNECTION_NAME_BYTES: usize = 100;
/// Existing provider model identifier budget.
pub const MAX_MODEL_CONNECTION_MODEL_BYTES: usize = 512;
/// Maximum normalized endpoint URL bytes.
pub const MAX_MODEL_CONNECTION_ENDPOINT_BYTES: usize = 2048;

/// Explicit personal connection selection for one run; contains no authority or credential.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunModelSelection {
    /// Opaque UUID previously minted by the connection service.
    pub connection_id: String,
    /// Positive owner-visible connection revision, frozen at acceptance.
    pub expected_revision: i64,
}

impl RunModelSelection {
    /// Validate the closed wire shape again for callers constructing the typed input directly.
    pub fn is_valid(&self) -> bool {
        self.expected_revision > 0
            && self.connection_id.len() == 36
            && self.connection_id.bytes().enumerate().all(|(index, byte)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    byte == b'-'
                } else {
                    byte.is_ascii_hexdigit()
                }
            })
    }
}

impl<'de> Deserialize<'de> for RunModelSelection {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            connection_id: String,
            expected_revision: i64,
        }
        let wire = Wire::deserialize(deserializer)?;
        let value = Self {
            connection_id: wire.connection_id,
            expected_revision: wire.expected_revision,
        };
        if !value.is_valid() {
            return Err(serde::de::Error::custom("invalid_model_selection"));
        }
        Ok(value)
    }
}

/// Authoritative connection source discriminator across personal model inventories.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelConnectionSource {
    /// A user's own compatible provider connection.
    Custom,
    /// Desktop Local SDK gateway connection.
    SdkGateway,
    /// Desktop Local built-in account bridge connection.
    AccountBridge,
}

/// Only implemented provider protocols; no gateway/account/local placeholders.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomModelProtocol {
    /// OpenAI-compatible Chat Completions.
    OpenaiChatCompletions,
    /// OpenAI-compatible Responses.
    OpenaiResponses,
    /// Anthropic-compatible Messages.
    AnthropicMessages,
}

impl CustomModelProtocol {
    /// Stable storage spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenaiChatCompletions => "openai_chat_completions",
            Self::OpenaiResponses => "openai_responses",
            Self::AnthropicMessages => "anthropic_messages",
        }
    }
}

/// One temporary shared zeroizing token allocation. Serialization is write-side only.
#[derive(Clone)]
pub struct ModelApiKey(Arc<Zeroizing<String>>);

impl ModelApiKey {
    /// Validate a model header token; no user value appears in errors.
    pub fn new(value: Zeroizing<String>) -> Result<Self, &'static str> {
        if value.is_empty()
            || value.len() > crate::credential_admin::MAX_CREDENTIAL_TOKEN_BYTES
            || value.contains(['\r', '\n', '\0'])
            || value.trim() != value.as_str()
        {
            return Err("invalid_model_api_key");
        }
        Ok(Self(Arc::new(value)))
    }

    /// Explicit exposure only for the write boundary or Vault sealing.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ModelApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ModelApiKey([redacted])")
    }
}
impl PartialEq for ModelApiKey {
    fn eq(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq;
        bool::from(self.expose().as_bytes().ct_eq(other.expose().as_bytes()))
    }
}
impl Eq for ModelApiKey {}
impl Serialize for ModelApiKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.expose())
    }
}
impl<'de> Deserialize<'de> for ModelApiKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        Self::new(crate::secret_text::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}

/// Create input; actor, scope, revision and connection ID are server-owned.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateModelConnection {
    /// User-visible name.
    pub name: String,
    /// Exact supported wire protocol.
    pub protocol: CustomModelProtocol,
    /// Base or final API URL, normalized by the shared application helper.
    pub endpoint: String,
    /// Exact model identifier.
    pub model: String,
    /// Whether future runtime selection may use this connection.
    pub enabled: bool,
    /// Write-only model token.
    pub api_key: ModelApiKey,
    /// Optional tri-state image input capability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_input: Option<bool>,
    /// Optional declared selectable thinking effort levels (`None` = unknown, `Some([])` = none selectable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supported_thinking_efforts: Option<Vec<ThinkingEffort>>,
    /// Optional default thinking effort level.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_thinking_effort: Option<ThinkingEffort>,
    /// Optional presentation-only vendor brand override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_brand: Option<ModelVendorBrand>,
}

/// Tri-state update patch for optional custom-model metadata fields.
///
/// Missing JSON keys deserialize as [`Self::Preserve`], explicit `null` deserializes as
/// [`Self::Clear`], and any present value deserializes as [`Self::Set`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MetadataPatch<T> {
    /// Field was omitted on the wire; preserve the currently stored value.
    #[default]
    Preserve,
    /// Field was explicitly set to `null`; clear the stored value.
    Clear,
    /// Field was explicitly set to a value; replace the stored value.
    Set(T),
}

impl<T> MetadataPatch<T> {
    /// True when the field should be omitted from serialized JSON.
    #[must_use]
    pub const fn is_preserve(&self) -> bool {
        matches!(self, Self::Preserve)
    }

    /// Convert a full-replacement optional value into [`Self::Set`] or [`Self::Clear`].
    #[must_use]
    pub fn from_option(value: Option<T>) -> Self {
        match value {
            Some(v) => Self::Set(v),
            None => Self::Clear,
        }
    }

    /// Apply this patch over the currently stored optional value.
    #[must_use]
    pub fn apply(self, current: Option<T>) -> Option<T> {
        match self {
            Self::Preserve => current,
            Self::Clear => None,
            Self::Set(value) => Some(value),
        }
    }

    /// Apply a borrowed patch over the currently stored optional value.
    #[must_use]
    pub fn apply_ref(&self, current: Option<T>) -> Option<T>
    where
        T: Clone,
    {
        match self {
            Self::Preserve => current,
            Self::Clear => None,
            Self::Set(value) => Some(value.clone()),
        }
    }
}

impl<T: Serialize> Serialize for MetadataPatch<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Preserve | Self::Clear => serializer.serialize_none(),
            Self::Set(value) => value.serialize(serializer),
        }
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for MetadataPatch<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match Option::<T>::deserialize(deserializer)? {
            None => Ok(Self::Clear),
            Some(value) => Ok(Self::Set(value)),
        }
    }
}

/// Update under an optimistic revision; omitted credential keeps the current one and omitted
/// metadata fields preserve their stored values while explicit `null` clears them.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateModelConnection {
    /// Revision previously read by this owner.
    pub expected_revision: i64,
    /// Replacement display name.
    pub name: String,
    /// Exact supported wire protocol.
    pub protocol: CustomModelProtocol,
    /// Base or final endpoint URL.
    pub endpoint: String,
    /// Exact model identifier; changing only it does not require a new key.
    pub model: String,
    /// Replacement enabled state.
    pub enabled: bool,
    /// Required when endpoint/protocol changes; never returned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<ModelApiKey>,
    /// Tri-state patch for optional image input capability.
    #[serde(default, skip_serializing_if = "MetadataPatch::is_preserve")]
    pub image_input: MetadataPatch<bool>,
    /// Tri-state patch for declared selectable thinking effort levels.
    #[serde(default, skip_serializing_if = "MetadataPatch::is_preserve")]
    pub supported_thinking_efforts: MetadataPatch<Vec<ThinkingEffort>>,
    /// Tri-state patch for default thinking effort level.
    #[serde(default, skip_serializing_if = "MetadataPatch::is_preserve")]
    pub default_thinking_effort: MetadataPatch<ThinkingEffort>,
    /// Tri-state patch for presentation-only vendor brand override.
    #[serde(default, skip_serializing_if = "MetadataPatch::is_preserve")]
    pub vendor_brand: MetadataPatch<ModelVendorBrand>,
}

/// Delete under a current revision; no global or vendor revocation is implied.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeleteModelConnection {
    /// Current owner-visible revision.
    pub expected_revision: i64,
}

/// Explicit streaming connectivity probe bound to the caller's observed revision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TestModelConnection {
    /// Current owner-visible revision; prevents probing stale configuration.
    pub expected_revision: i64,
}

/// Closed streaming probe classification; raw upstream bodies never cross this boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelConnectionProbeOutcome {
    /// Provider accepted request and emitted at least one valid streaming event.
    Reachable,
    /// Upstream returned 401/403 or authentication error.
    AuthFailed,
    /// Upstream returned 429 rate-limited response.
    RateLimited,
    /// Upstream reported that the configured model identifier does not exist.
    ModelNotFound,
    /// Upstream returned 404 for the configured endpoint path.
    EndpointNotFound,
    /// TLS handshake or certificate verification failed.
    TlsError,
    /// Connect or stream response timed out.
    Timeout,
    /// Egress policy or redirect safety blocked the destination.
    NetworkBlocked,
    /// Upstream returned another 4xx/5xx or transport failure.
    UpstreamError,
    /// Upstream responded with non-SSE or malformed stream payload.
    InvalidResponse,
}

impl ModelConnectionProbeOutcome {
    /// Stable database/wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reachable => "reachable",
            Self::AuthFailed => "auth_failed",
            Self::RateLimited => "rate_limited",
            Self::ModelNotFound => "model_not_found",
            Self::EndpointNotFound => "endpoint_not_found",
            Self::TlsError => "tls_error",
            Self::Timeout => "timeout",
            Self::NetworkBlocked => "network_blocked",
            Self::UpstreamError => "upstream_error",
            Self::InvalidResponse => "invalid_response",
        }
    }

    /// Parse from exact database spelling.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "reachable" => Some(Self::Reachable),
            "auth_failed" => Some(Self::AuthFailed),
            "rate_limited" => Some(Self::RateLimited),
            "model_not_found" => Some(Self::ModelNotFound),
            "endpoint_not_found" => Some(Self::EndpointNotFound),
            "tls_error" => Some(Self::TlsError),
            "timeout" => Some(Self::Timeout),
            "network_blocked" => Some(Self::NetworkBlocked),
            "upstream_error" => Some(Self::UpstreamError),
            "invalid_response" => Some(Self::InvalidResponse),
            _ => None,
        }
    }
}

/// Latest persisted probe summary projected onto [`ModelConnection`] when its configuration fingerprint matches.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ModelConnectionProbeSummary {
    /// Closed probe classification.
    pub outcome: ModelConnectionProbeOutcome,
    /// Optional upstream HTTP status code when an HTTP response was received.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    /// Measured end-to-end probe latency in milliseconds.
    pub latency_ms: u32,
    /// Server timestamp when the probe completed.
    #[serde(with = "time::serde::rfc3339")]
    pub tested_at: OffsetDateTime,
}

/// Result returned by `POST /api/me/model-connections/{connection_id}/test`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ModelConnectionProbeResult {
    /// Probed connection identifier.
    pub id: String,
    /// Connection revision at probe time (never incremented by probing).
    pub revision: i64,
    /// Closed probe classification.
    pub outcome: ModelConnectionProbeOutcome,
    /// Optional upstream HTTP status code when an HTTP response was received.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    /// Measured end-to-end probe latency in milliseconds.
    pub latency_ms: u32,
    /// Server timestamp when the probe completed.
    #[serde(with = "time::serde::rfc3339")]
    pub tested_at: OffsetDateTime,
}

/// Cursor is an ordering position, never an authority token.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ModelConnectionPageRequest {
    /// UUID position returned by the previous page.
    #[serde(default)]
    pub cursor: Option<String>,
}

/// Safe personal connection projection. Presence of a credential does not claim connectivity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelConnection {
    /// Opaque server-minted UUID.
    pub id: String,
    /// Authoritative source, never inferred from a name or endpoint; custom DTOs only accept `custom`.
    pub source: ModelConnectionSource,
    /// User-visible name.
    pub name: String,
    /// Selected wire protocol.
    pub protocol: CustomModelProtocol,
    /// Credential-free normalized final URL.
    pub endpoint: String,
    /// Exact model identifier.
    pub model: String,
    /// Current enabled state.
    pub enabled: bool,
    /// Monotonic concurrency revision.
    pub revision: i64,
    /// Active stored credential reference, not a key validation result.
    pub has_credential: bool,
    /// Server creation time.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Server last mutation time.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    /// Latest probe result matching the current configuration fingerprint, if tested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_probe: Option<ModelConnectionProbeSummary>,
    /// Tri-state image input capability (serialized as explicit `null` when unknown).
    pub image_input: Option<bool>,
    /// Declared selectable thinking effort levels (`None` = unknown, `Some([])` = none selectable; explicit `null`).
    pub supported_thinking_efforts: Option<Vec<ThinkingEffort>>,
    /// Optional default thinking effort level (serialized as explicit `null` when unset).
    pub default_thinking_effort: Option<ThinkingEffort>,
    /// Optional presentation-only vendor brand override (serialized as explicit `null` when unset).
    pub vendor_brand: Option<ModelVendorBrand>,
}

impl<'de> Deserialize<'de> for ModelConnection {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            id: String,
            source: ModelConnectionSource,
            name: String,
            protocol: CustomModelProtocol,
            endpoint: String,
            model: String,
            enabled: bool,
            revision: i64,
            has_credential: bool,
            #[serde(with = "time::serde::rfc3339")]
            created_at: OffsetDateTime,
            #[serde(with = "time::serde::rfc3339")]
            updated_at: OffsetDateTime,
            #[serde(default)]
            last_probe: Option<ModelConnectionProbeSummary>,
            #[serde(deserialize_with = "deserialize_required_option")]
            image_input: Option<bool>,
            #[serde(deserialize_with = "deserialize_required_option")]
            supported_thinking_efforts: Option<Vec<ThinkingEffort>>,
            #[serde(deserialize_with = "deserialize_required_option")]
            default_thinking_effort: Option<ThinkingEffort>,
            #[serde(deserialize_with = "deserialize_required_option")]
            vendor_brand: Option<ModelVendorBrand>,
        }
        let wire = Wire::deserialize(deserializer)?;
        if wire.source != ModelConnectionSource::Custom {
            return Err(serde::de::Error::custom("invalid_model_connection_source"));
        }
        if !ThinkingEffort::is_valid_effort_config(
            wire.supported_thinking_efforts.as_deref(),
            wire.default_thinking_effort,
        ) {
            return Err(serde::de::Error::custom("invalid_model_thinking_efforts"));
        }
        Ok(Self {
            id: wire.id,
            source: wire.source,
            name: wire.name,
            protocol: wire.protocol,
            endpoint: wire.endpoint,
            model: wire.model,
            enabled: wire.enabled,
            revision: wire.revision,
            has_credential: wire.has_credential,
            created_at: wire.created_at,
            updated_at: wire.updated_at,
            last_probe: wire.last_probe,
            image_input: wire.image_input,
            supported_thinking_efforts: wire.supported_thinking_efforts,
            default_thinking_effort: wire.default_thinking_effort,
            vendor_brand: wire.vendor_brand,
        })
    }
}

/// Bounded current owner's inventory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ModelConnectionPage {
    /// Rows in UUID creation order.
    pub connections: Vec<ModelConnection>,
    /// Next ordering position, if present.
    pub next_cursor: Option<String>,
}

/// Confirmed local soft-delete receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ModelConnectionDeleted {
    /// Removed connection.
    pub id: String,
    /// Revision after deletion.
    pub revision: i64,
    /// Local deletion time.
    #[serde(with = "time::serde::rfc3339")]
    pub deleted_at: OffsetDateTime,
}

impl fmt::Debug for CreateModelConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateModelConnection")
            .field("input", &"[redacted]")
            .finish()
    }
}
impl fmt::Debug for UpdateModelConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateModelConnection")
            .field("input", &"[redacted]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn run_selection_is_closed_bounded_and_optional_on_existing_begin_wire() {
        use crate::command::BeginThreadRunBody;
        let selection =
            json!({"connectionId":"01234567-89ab-cdef-0123-456789abcdef","expectedRevision":7});
        let base =
            json!({"runId":"run","botId":"bot","anchor":{"kind":"direct_bot"},"message":"hello"});
        let old: BeginThreadRunBody = serde_json::from_value(base.clone()).unwrap();
        assert!(old.model_selection.is_none());
        assert_eq!(serde_json::to_value(&old).unwrap(), base);
        let mut input = base.clone();
        input["modelSelection"] = serde_json::Value::Null;
        assert!(
            serde_json::from_value::<BeginThreadRunBody>(input.clone())
                .unwrap()
                .model_selection
                .is_none()
        );
        input["modelSelection"] = selection.clone();
        let parsed: BeginThreadRunBody = serde_json::from_value(input.clone()).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), input);
        for revision in [
            json!(0),
            json!(-1),
            json!(9223372036854775808_u64),
            json!("7"),
            json!(1.1),
        ] {
            let mut bad = selection.clone();
            bad["expectedRevision"] = revision;
            assert!(serde_json::from_value::<RunModelSelection>(bad).is_err());
        }
        for id in [
            "",
            "bad",
            "0123456789abcdef0123456789abcdef",
            "01234567-89ab-cdef-0123-456789abcdeg",
        ] {
            let mut bad = selection.clone();
            bad["connectionId"] = json!(id);
            assert!(serde_json::from_value::<RunModelSelection>(bad).is_err());
        }
        for field in [
            "owner",
            "authGeneration",
            "endpoint",
            "protocol",
            "model",
            "apiKey",
        ] {
            let mut bad = selection.clone();
            bad[field] = json!("forged");
            assert!(serde_json::from_value::<RunModelSelection>(bad).is_err());
        }
        assert!(serde_json::from_value::<RunModelSelection>(json!({})).is_err());
    }

    #[test]
    fn secret_input_is_bounded_redacted_and_closed() {
        let value = json!({"name":"Test","protocol":"openai_chat_completions","endpoint":"https://example.test/v1","model":"model","enabled":true,"apiKey":"SECRET_CANARY"});
        let input: CreateModelConnection = serde_json::from_value(value.clone()).unwrap();
        assert!(!format!("{input:?}").contains("SECRET_CANARY"));
        assert_eq!(serde_json::to_value(&input).unwrap(), value);
        for secret in ["", " x", "x\n", "x\0"] {
            assert!(ModelApiKey::new(Zeroizing::new(secret.to_owned())).is_err());
        }
        assert!(ModelApiKey::new(Zeroizing::new("x".repeat(16 * 1024))).is_ok());
        assert!(ModelApiKey::new(Zeroizing::new("x".repeat(16 * 1024 + 1))).is_err());
        for (field, extra) in [("owner", json!("other")), ("protocol", json!("gateway"))] {
            let mut bad = value.clone();
            bad[field] = extra;
            assert!(serde_json::from_value::<CreateModelConnection>(bad).is_err());
        }
    }

    #[test]
    fn model_connection_dto_accepts_only_custom_source_and_rejects_sdk_gateway() {
        let valid = json!({
            "id": "01234567-89ab-4def-8123-456789abcdef",
            "source": "custom",
            "name": "Custom",
            "protocol": "openai_chat_completions",
            "endpoint": "https://example.test/v1/chat/completions",
            "model": "gpt-4o",
            "enabled": true,
            "revision": 1,
            "hasCredential": true,
            "createdAt": "2026-11-12T00:00:00Z",
            "updatedAt": "2026-11-12T00:00:00Z",
            "imageInput": null,
            "supportedThinkingEfforts": null,
            "defaultThinkingEffort": null,
            "vendorBrand": null
        });
        let parsed: ModelConnection = serde_json::from_value(valid.clone()).unwrap();
        assert_eq!(parsed.source, ModelConnectionSource::Custom);
        assert_eq!(serde_json::to_value(&parsed).unwrap(), valid);

        let mut bad_efforts = valid.clone();
        bad_efforts["supportedThinkingEfforts"] = json!([]);
        bad_efforts["defaultThinkingEffort"] = json!("high");
        assert!(serde_json::from_value::<ModelConnection>(bad_efforts).is_err());

        let mut sdk_source = valid.clone();
        sdk_source["source"] = json!("sdk_gateway");
        assert!(serde_json::from_value::<ModelConnection>(sdk_source).is_err());

        let mut extra = valid;
        extra["unexpected"] = json!(true);
        assert!(serde_json::from_value::<ModelConnection>(extra).is_err());
    }

    #[test]
    fn test_model_connection_and_probe_result_are_closed_and_roundtrip() {
        let req = json!({"expectedRevision": 3});
        let parsed_req: TestModelConnection = serde_json::from_value(req.clone()).unwrap();
        assert_eq!(parsed_req.expected_revision, 3);
        assert_eq!(serde_json::to_value(&parsed_req).unwrap(), req);
        assert!(
            serde_json::from_value::<TestModelConnection>(
                json!({"expectedRevision": 3, "extra": true})
            )
            .is_err()
        );

        let result = json!({
            "id": "01234567-89ab-4def-8123-456789abcdef",
            "revision": 3,
            "outcome": "reachable",
            "httpStatus": 200,
            "latencyMs": 142,
            "testedAt": "2026-12-29T12:00:00Z"
        });
        let parsed_res: ModelConnectionProbeResult =
            serde_json::from_value(result.clone()).unwrap();
        assert_eq!(parsed_res.outcome, ModelConnectionProbeOutcome::Reachable);
        assert_eq!(parsed_res.http_status, Some(200));
        assert_eq!(serde_json::to_value(&parsed_res).unwrap(), result);
        assert!(
            serde_json::from_value::<ModelConnectionProbeResult>(
                json!({"id":"x","revision":1,"outcome":"unknown_status","latencyMs":1,"testedAt":"2026-12-29T12:00:00Z"})
            )
            .is_err()
        );
    }

    #[test]
    fn update_model_connection_metadata_patch_distinguishes_preserve_clear_and_set() {
        let base = json!({
            "expectedRevision": 2,
            "name": "Custom",
            "protocol": "openai_chat_completions",
            "endpoint": "https://example.test/v1",
            "model": "gpt-4o",
            "enabled": true
        });
        let omitted: UpdateModelConnection = serde_json::from_value(base.clone()).unwrap();
        assert_eq!(omitted.image_input, MetadataPatch::Preserve);
        assert_eq!(omitted.supported_thinking_efforts, MetadataPatch::Preserve);
        assert_eq!(omitted.default_thinking_effort, MetadataPatch::Preserve);
        assert_eq!(omitted.vendor_brand, MetadataPatch::Preserve);
        assert_eq!(serde_json::to_value(&omitted).unwrap(), base);

        let mut cleared_json = base.clone();
        cleared_json["imageInput"] = json!(null);
        cleared_json["supportedThinkingEfforts"] = json!(null);
        cleared_json["defaultThinkingEffort"] = json!(null);
        cleared_json["vendorBrand"] = json!(null);
        let cleared: UpdateModelConnection = serde_json::from_value(cleared_json.clone()).unwrap();
        assert_eq!(cleared.image_input, MetadataPatch::Clear);
        assert_eq!(cleared.supported_thinking_efforts, MetadataPatch::Clear);
        assert_eq!(cleared.default_thinking_effort, MetadataPatch::Clear);
        assert_eq!(cleared.vendor_brand, MetadataPatch::Clear);
        assert_eq!(serde_json::to_value(&cleared).unwrap(), cleared_json);

        let mut mixed_json = base;
        mixed_json["imageInput"] = json!(true);
        mixed_json["defaultThinkingEffort"] = json!(null);
        mixed_json["vendorBrand"] = json!("anthropic");
        let mixed: UpdateModelConnection = serde_json::from_value(mixed_json.clone()).unwrap();
        assert_eq!(mixed.image_input, MetadataPatch::Set(true));
        assert_eq!(mixed.supported_thinking_efforts, MetadataPatch::Preserve);
        assert_eq!(mixed.default_thinking_effort, MetadataPatch::Clear);
        assert_eq!(
            mixed.vendor_brand,
            MetadataPatch::Set(ModelVendorBrand::Anthropic)
        );
        assert_eq!(serde_json::to_value(&mixed).unwrap(), mixed_json);
    }
}
