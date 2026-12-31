//! Closed DTOs for the persisted SDK gateway model catalog (spec revision R489).

use serde::{Deserialize, Deserializer, Serialize};

use crate::model_connections::ModelConnectionSource;

/// Maximum SDK gateway model catalog items returned on one page.
pub const SDK_GATEWAY_MODEL_CATALOG_PAGE_SIZE: usize = 100;
/// Hard serialized response byte ceiling for a catalog page.
pub const MAX_SDK_GATEWAY_MODEL_CATALOG_RESPONSE_BYTES: usize = 256 * 1024;
/// Hard serialized response byte ceiling for a connection quota summary (`spec revision R492`).
pub const MAX_SDK_GATEWAY_QUOTA_SUMMARY_RESPONSE_BYTES: usize = 64 * 1024;
/// Fixed schema version for [`SdkGatewayQuotaSummaryResponse`] (`spec revision R492`).
pub const SDK_GATEWAY_QUOTA_SUMMARY_SCHEMA_VERSION: u32 = 1;
/// Maximum UTF-8 bytes in a persisted `model_id` (`sdk_gateway:<uuid>:<model>`).
pub const MAX_SDK_GATEWAY_MODEL_ID_BYTES: usize = 512;
/// Maximum UTF-8 bytes in a gateway model identifier.
pub const MAX_SDK_GATEWAY_MODEL_BYTES: usize = 463;
/// Maximum UTF-8 bytes in a trimmed gateway model display name.
pub const MAX_SDK_GATEWAY_MODEL_NAME_BYTES: usize = 200;
/// Maximum lowercase hex characters in a catalog pagination cursor.
pub const MAX_SDK_GATEWAY_CURSOR_HEX_BYTES: usize = 1024;

/// Wire protocols supported on SDK gateway model catalog entries and v2 run snapshots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SdkGatewayModelProtocol {
    /// OpenAI-compatible Chat Completions wire normalized through the SDK.
    OpenaiChatCompletions,
    /// Anthropic Messages wire with SDK capability `betas`.
    AnthropicMessages,
}

impl SdkGatewayModelProtocol {
    /// Stable storage and wire literal.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenaiChatCompletions => "openai_chat_completions",
            Self::AnthropicMessages => "anthropic_messages",
        }
    }

    /// Parse the exact persisted protocol literal.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "openai_chat_completions" => Some(Self::OpenaiChatCompletions),
            "anthropic_messages" => Some(Self::AnthropicMessages),
            _ => None,
        }
    }
}

/// Closed HTTP request body for `POST /api/me/sdk-gateway-connections/{connection_id}/model-catalog/refresh`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshSdkGatewayModelCatalogBody {
    /// Positive owner-observed connection revision.
    pub expected_connection_revision: i64,
}

impl RefreshSdkGatewayModelCatalogBody {
    /// Validate the optimistic concurrency revision.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.expected_connection_revision > 0
    }
}

impl<'de> Deserialize<'de> for RefreshSdkGatewayModelCatalogBody {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            expected_connection_revision: i64,
        }
        let wire = Wire::deserialize(deserializer)?;
        let value = Self {
            expected_connection_revision: wire.expected_connection_revision,
        };
        if !value.is_valid() {
            return Err(serde::de::Error::custom(
                "invalid_sdk_gateway_model_catalog_refresh_body",
            ));
        }
        Ok(value)
    }
}

/// Application command input for refreshing one SDK gateway connection's model catalog.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshSdkGatewayModelCatalog {
    /// Target actor-owned SDK gateway connection UUID.
    pub connection_id: String,
    /// Positive owner-observed connection revision.
    pub expected_connection_revision: i64,
}

impl RefreshSdkGatewayModelCatalog {
    /// Validate UUID syntax on `connection_id` and positive `expected_connection_revision`.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.has_valid_connection_id() && self.expected_connection_revision > 0
    }

    /// Validate UUID36 syntax without case normalization.
    #[must_use]
    pub fn has_valid_connection_id(&self) -> bool {
        valid_uuid(&self.connection_id)
    }
}

impl<'de> Deserialize<'de> for RefreshSdkGatewayModelCatalog {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            connection_id: String,
            expected_connection_revision: i64,
        }
        let wire = Wire::deserialize(deserializer)?;
        let value = Self {
            connection_id: wire.connection_id,
            expected_connection_revision: wire.expected_connection_revision,
        };
        if !value.is_valid() {
            return Err(serde::de::Error::custom(
                "invalid_sdk_gateway_model_catalog_refresh_request",
            ));
        }
        Ok(value)
    }
}

/// Summary receipt returned after refreshing one SDK gateway connection's model catalog.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SdkGatewayModelCatalogRefresh {
    /// Canonical lowercase connection UUID.
    pub connection_id: String,
    /// Verified connection revision observed at commit.
    pub connection_revision: i64,
    /// Total valid active entries persisted for this connection after refresh.
    pub total: u32,
    /// Newly inserted catalog entries (`catalog_revision = 1`).
    pub added: u32,
    /// Existing entries whose revision advanced (including re-listed retired entries).
    pub changed: u32,
    /// Previously active entries transitioned to `retired = true` in this refresh.
    pub retired: u32,
    /// Gateway entries skipped due to eligibility or shape bounds.
    pub rejected: u32,
}

impl SdkGatewayModelCatalogRefresh {
    /// Validate canonical identity and positive connection revision.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        canonical_uuid(&self.connection_id) && self.connection_revision > 0
    }
}

impl<'de> Deserialize<'de> for SdkGatewayModelCatalogRefresh {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            connection_id: String,
            connection_revision: i64,
            total: u32,
            added: u32,
            changed: u32,
            retired: u32,
            rejected: u32,
        }
        let wire = Wire::deserialize(deserializer)?;
        let value = Self {
            connection_id: wire.connection_id,
            connection_revision: wire.connection_revision,
            total: wire.total,
            added: wire.added,
            changed: wire.changed,
            retired: wire.retired,
            rejected: wire.rejected,
        };
        if !value.is_valid() {
            return Err(serde::de::Error::custom(
                "invalid_sdk_gateway_model_catalog_refresh",
            ));
        }
        Ok(value)
    }
}

/// Pagination request for listing the current actor's SDK gateway model catalog.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SdkGatewayModelCatalogPageRequest {
    /// Lowercase hex encoding of the exclusive `model_id` lower bound; `None` starts at the first row.
    pub cursor: Option<String>,
}

impl SdkGatewayModelCatalogPageRequest {
    /// Validate that any supplied cursor is lowercase hex decoding to a valid SDK `model_id` shape.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.cursor
            .as_deref()
            .is_none_or(valid_sdk_gateway_catalog_cursor)
    }
}

impl<'de> Deserialize<'de> for SdkGatewayModelCatalogPageRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            #[serde(default)]
            cursor: Option<String>,
        }
        let wire = Wire::deserialize(deserializer)?;
        let value = Self {
            cursor: wire.cursor,
        };
        if !value.is_valid() {
            return Err(serde::de::Error::custom(
                "invalid_sdk_gateway_model_catalog_cursor",
            ));
        }
        Ok(value)
    }
}

/// One persisted SDK gateway model catalog entry projected for the owning actor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SdkGatewayModelCatalogEntry {
    /// Fixed `sdk_gateway` source discriminator.
    pub source: ModelConnectionSource,
    /// Canonical lowercase connection UUID.
    pub connection_id: String,
    /// Positive connection revision.
    pub connection_revision: i64,
    /// Exact `sdk_gateway:<connection_id>:<model>`.
    pub model_id: String,
    /// Positive catalog entry revision.
    pub catalog_revision: i64,
    /// Trimmed display name (`1..=200` UTF-8 bytes, no control chars).
    pub name: String,
    /// Frozen SDK wire protocol for this model.
    pub protocol: SdkGatewayModelProtocol,
    /// Gateway model identifier (`1..=463` UTF-8 bytes, trimmed, no control chars).
    pub model: String,
    /// Tri-state image input capability (`Some(true)`, `Some(false)`, or `None` when unknown; serialized as `null`).
    pub image_input: Option<bool>,
    /// True iff the owning connection is currently operable and the catalog row is not `retired`.
    pub enabled: bool,
    /// Tri-state read-only free-pool eligibility metadata (`Some(true)`, `Some(false)`, or `None` when unknown; serialized as `null`, `spec revision R492`).
    pub free_pool_eligible: Option<bool>,
    /// Declared selectable thinking effort levels (`None` = unknown, `Some([])` = none selectable; serialized as `null` when unknown).
    pub supported_thinking_efforts: Option<Vec<crate::thinking_effort::ThinkingEffort>>,
    /// Optional default thinking effort level (serialized as `null` when unset).
    pub default_thinking_effort: Option<crate::thinking_effort::ThinkingEffort>,
    /// Presentation-only vendor brand projected from gateway provider hint (serialized as `null` when unknown).
    pub vendor_brand: Option<crate::vendor_brand::ModelVendorBrand>,
}

impl SdkGatewayModelCatalogEntry {
    /// Re-verify closed invariants without mutating or normalizing stored bytes.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.source == ModelConnectionSource::SdkGateway
            && canonical_uuid(&self.connection_id)
            && self.connection_revision > 0
            && self.catalog_revision > 0
            && bounded_text(&self.name, MAX_SDK_GATEWAY_MODEL_NAME_BYTES)
            && bounded_text(&self.model, MAX_SDK_GATEWAY_MODEL_BYTES)
            && self.model_id.len() <= MAX_SDK_GATEWAY_MODEL_ID_BYTES
            && self
                .model_id
                .strip_prefix("sdk_gateway:")
                .and_then(|rest| rest.strip_prefix(self.connection_id.as_str()))
                .and_then(|rest| rest.strip_prefix(':'))
                == Some(self.model.as_str())
            && crate::thinking_effort::ThinkingEffort::is_valid_effort_config(
                self.supported_thinking_efforts.as_deref(),
                self.default_thinking_effort,
            )
    }
}

impl<'de> Deserialize<'de> for SdkGatewayModelCatalogEntry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            source: ModelConnectionSource,
            connection_id: String,
            connection_revision: i64,
            model_id: String,
            catalog_revision: i64,
            name: String,
            protocol: SdkGatewayModelProtocol,
            model: String,
            #[serde(deserialize_with = "deserialize_required_option")]
            image_input: Option<bool>,
            enabled: bool,
            #[serde(deserialize_with = "deserialize_required_option")]
            free_pool_eligible: Option<bool>,
            #[serde(deserialize_with = "deserialize_required_option")]
            supported_thinking_efforts: Option<Vec<crate::thinking_effort::ThinkingEffort>>,
            #[serde(deserialize_with = "deserialize_required_option")]
            default_thinking_effort: Option<crate::thinking_effort::ThinkingEffort>,
            #[serde(deserialize_with = "deserialize_required_option")]
            vendor_brand: Option<crate::vendor_brand::ModelVendorBrand>,
        }
        let wire = Wire::deserialize(deserializer)?;
        let value = Self {
            source: wire.source,
            connection_id: wire.connection_id,
            connection_revision: wire.connection_revision,
            model_id: wire.model_id,
            catalog_revision: wire.catalog_revision,
            name: wire.name,
            protocol: wire.protocol,
            model: wire.model,
            image_input: wire.image_input,
            enabled: wire.enabled,
            free_pool_eligible: wire.free_pool_eligible,
            supported_thinking_efforts: wire.supported_thinking_efforts,
            default_thinking_effort: wire.default_thinking_effort,
            vendor_brand: wire.vendor_brand,
        };
        if !value.is_valid() {
            return Err(serde::de::Error::custom(
                "invalid_sdk_gateway_model_catalog_entry",
            ));
        }
        Ok(value)
    }
}

/// Ordered SDK gateway model catalog page (`"C"` byte order on `model_id`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SdkGatewayModelCatalogPage {
    /// Up to 100 entries in strictly ascending `"C"` byte order of `model_id`.
    pub models: Vec<SdkGatewayModelCatalogEntry>,
    /// Lowercase hex of the 100th entry's `model_id` when another page exists; `None` (serialized as `null`) otherwise.
    pub next_cursor: Option<String>,
}

impl SdkGatewayModelCatalogPage {
    /// Validate page bounds, entry validity, `"C"` ordering, and `next_cursor` consistency.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.models.len() <= SDK_GATEWAY_MODEL_CATALOG_PAGE_SIZE
            && self
                .models
                .iter()
                .all(SdkGatewayModelCatalogEntry::is_valid)
            && self
                .models
                .windows(2)
                .all(|pair| pair[0].model_id.as_bytes() < pair[1].model_id.as_bytes())
            && self.next_cursor.as_deref().is_none_or(|cursor| {
                self.models.len() == SDK_GATEWAY_MODEL_CATALOG_PAGE_SIZE
                    && valid_sdk_gateway_catalog_cursor(cursor)
                    && self.models.last().is_some_and(|last| {
                        encode_sdk_gateway_catalog_cursor(&last.model_id) == cursor
                    })
            })
    }
}

impl<'de> Deserialize<'de> for SdkGatewayModelCatalogPage {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            models: Vec<SdkGatewayModelCatalogEntry>,
            #[serde(deserialize_with = "deserialize_required_option")]
            next_cursor: Option<String>,
        }
        let wire = Wire::deserialize(deserializer)?;
        let value = Self {
            models: wire.models,
            next_cursor: wire.next_cursor,
        };
        if !value.is_valid() {
            return Err(serde::de::Error::custom(
                "invalid_sdk_gateway_model_catalog_page",
            ));
        }
        Ok(value)
    }
}

/// Encode a `model_id`'s UTF-8 bytes as lowercase hexadecimal cursor text.
#[must_use]
pub fn encode_sdk_gateway_catalog_cursor(model_id: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(model_id.len() * 2);
    for &byte in model_id.as_bytes() {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

/// Decode and validate a lowercase hexadecimal pagination cursor against the SDK `model_id` physical shape.
#[must_use]
pub fn decode_sdk_gateway_catalog_cursor(hex: &str) -> Option<String> {
    if hex.len() < 2 || hex.len() > MAX_SDK_GATEWAY_CURSOR_HEX_BYTES || !hex.len().is_multiple_of(2)
    {
        return None;
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    let raw = hex.as_bytes();
    let mut index = 0;
    while index < raw.len() {
        let hi = decode_lower_hex_nibble(raw[index])?;
        let lo = decode_lower_hex_nibble(raw[index + 1])?;
        bytes.push((hi << 4) | lo);
        index += 2;
    }
    let decoded = String::from_utf8(bytes).ok()?;
    if !valid_sdk_gateway_model_id_shape(&decoded) {
        return None;
    }
    Some(decoded)
}

/// Check whether `hex` is a valid lowercase hex cursor for `ListSdkGatewayModelCatalog`.
#[must_use]
pub fn valid_sdk_gateway_catalog_cursor(hex: &str) -> bool {
    decode_sdk_gateway_catalog_cursor(hex).is_some()
}

/// Check whether `model_id` matches `sdk_gateway:<canonical_lowercase_uuid36>:<1..=463 non-control UTF-8 bytes>`.
#[must_use]
pub fn valid_sdk_gateway_model_id_shape(model_id: &str) -> bool {
    if model_id.len() > MAX_SDK_GATEWAY_MODEL_ID_BYTES {
        return false;
    }
    let Some(rest) = model_id.strip_prefix("sdk_gateway:") else {
        return false;
    };
    if rest.len() <= 37 || rest.as_bytes().get(36) != Some(&b':') {
        return false;
    }
    let uuid_part = &rest[..36];
    let model_part = &rest[37..];
    canonical_uuid(uuid_part)
        && !model_part.is_empty()
        && model_part.len() <= MAX_SDK_GATEWAY_MODEL_BYTES
        && !model_part.chars().any(char::is_control)
}

fn decode_lower_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Application command input for querying one SDK gateway connection's read-only quota summary (`spec revision R492`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GetSdkGatewayQuotaSummary {
    /// Target actor-owned SDK gateway connection UUID (validated by [`valid_sdk_gateway_uuid`]).
    pub connection_id: String,
}

impl GetSdkGatewayQuotaSummary {
    /// Validate canonical 36-byte UUID syntax on `connection_id`.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        valid_sdk_gateway_uuid(&self.connection_id)
    }
}

impl<'de> Deserialize<'de> for GetSdkGatewayQuotaSummary {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            connection_id: String,
        }
        let wire = Wire::deserialize(deserializer)?;
        let value = Self {
            connection_id: wire.connection_id,
        };
        if !value.is_valid() {
            return Err(serde::de::Error::custom(
                "invalid_sdk_gateway_quota_summary_request",
            ));
        }
        Ok(value)
    }
}

/// Closed HTTP request body for `POST /api/me/sdk-gateway-connections/{connection_id}/window-continue-pref` (`spec revision R496`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetSdkGatewayWindowContinuePreferenceBody {
    /// Whether the 5-hour rolling window should continue using subscription quota after reaching its soft limit.
    pub enabled: bool,
}

impl<'de> Deserialize<'de> for SetSdkGatewayWindowContinuePreferenceBody {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            enabled: bool,
        }
        let wire = Wire::deserialize(deserializer)?;
        Ok(Self {
            enabled: wire.enabled,
        })
    }
}

/// Application command input for updating one SDK gateway connection's 5-hour window soft-continue preference (`spec revision R496`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetSdkGatewayWindowContinuePreferenceRequest {
    /// Target actor-owned SDK gateway connection UUID (validated by [`valid_sdk_gateway_uuid`]).
    pub connection_id: String,
    /// Desired 5-hour window soft-continue setting.
    pub enabled: bool,
}

impl SetSdkGatewayWindowContinuePreferenceRequest {
    /// Validate canonical 36-byte UUID syntax on `connection_id`.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        valid_sdk_gateway_uuid(&self.connection_id)
    }
}

impl<'de> Deserialize<'de> for SetSdkGatewayWindowContinuePreferenceRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            connection_id: String,
            enabled: bool,
        }
        let wire = Wire::deserialize(deserializer)?;
        let value = Self {
            connection_id: wire.connection_id,
            enabled: wire.enabled,
        };
        if !value.is_valid() {
            return Err(serde::de::Error::custom(
                "invalid_sdk_gateway_window_continue_pref_request",
            ));
        }
        Ok(value)
    }
}

/// Closed response DTO returned by `POST /api/me/sdk-gateway-connections/{connection_id}/window-continue-pref` (`spec revision R496`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SdkGatewayWindowContinuePreferenceResponse {
    /// Canonical lowercase connection UUID.
    pub connection_id: String,
    /// Authoritative upstream 5-hour window soft-continue setting.
    pub enabled: bool,
}

impl SdkGatewayWindowContinuePreferenceResponse {
    /// Validate canonical lowercase UUID syntax on `connection_id`.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        canonical_uuid(&self.connection_id)
    }
}

impl<'de> Deserialize<'de> for SdkGatewayWindowContinuePreferenceResponse {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            connection_id: String,
            enabled: bool,
        }
        let wire = Wire::deserialize(deserializer)?;
        let value = Self {
            connection_id: wire.connection_id,
            enabled: wire.enabled,
        };
        if !value.is_valid() {
            return Err(serde::de::Error::custom(
                "invalid_sdk_gateway_window_continue_pref_response",
            ));
        }
        Ok(value)
    }
}

/// Read-only subscription primary pool projection from `/entitlements/quota-summary` (`spec revision R492`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SdkGatewaySubscriptionPool {
    /// Pool total quota in `unit`.
    pub quota: i64,
    /// Pool used amount in `unit`.
    pub used: i64,
    /// Pool remaining amount in `unit`.
    pub remaining: i64,
    /// Optional ISO-8601 expiry timestamp (`None` serialized as `null`).
    pub expires_at: Option<String>,
    /// Upstream unit string (never guessed or converted unless recognized by display rules).
    pub unit: String,
    /// Optional booster pack remaining amount (`None` serialized as `null`).
    pub booster_remaining: Option<i64>,
    /// Optional booster pack count (`None` serialized as `null`).
    pub booster_count: Option<i64>,
    /// Optional next booster pack expiry timestamp (`None` serialized as `null`).
    pub booster_next_expires_at: Option<String>,
}

impl<'de> Deserialize<'de> for SdkGatewaySubscriptionPool {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            quota: i64,
            used: i64,
            remaining: i64,
            #[serde(deserialize_with = "deserialize_required_option")]
            expires_at: Option<String>,
            unit: String,
            #[serde(deserialize_with = "deserialize_required_option")]
            booster_remaining: Option<i64>,
            #[serde(deserialize_with = "deserialize_required_option")]
            booster_count: Option<i64>,
            #[serde(deserialize_with = "deserialize_required_option")]
            booster_next_expires_at: Option<String>,
        }
        let wire = Wire::deserialize(deserializer)?;
        Ok(Self {
            quota: wire.quota,
            used: wire.used,
            remaining: wire.remaining,
            expires_at: wire.expires_at,
            unit: wire.unit,
            booster_remaining: wire.booster_remaining,
            booster_count: wire.booster_count,
            booster_next_expires_at: wire.booster_next_expires_at,
        })
    }
}

/// Read-only subscription free-pool projection from `/entitlements/quota-summary` (`spec revision R492`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SdkGatewayFreePool {
    /// Free pool total quota in `unit`.
    pub quota: i64,
    /// Free pool used amount in `unit`.
    pub used: i64,
    /// Free pool remaining amount in `unit`.
    pub remaining: i64,
    /// Optional ISO-8601 expiry timestamp (`None` serialized as `null`).
    pub expires_at: Option<String>,
    /// Upstream unit string.
    pub unit: String,
    /// Gateway-reported eligible model identifiers (`[]` when present and empty).
    pub eligible_models: Vec<String>,
}

impl<'de> Deserialize<'de> for SdkGatewayFreePool {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            quota: i64,
            used: i64,
            remaining: i64,
            #[serde(deserialize_with = "deserialize_required_option")]
            expires_at: Option<String>,
            unit: String,
            eligible_models: Vec<String>,
        }
        let wire = Wire::deserialize(deserializer)?;
        Ok(Self {
            quota: wire.quota,
            used: wire.used,
            remaining: wire.remaining,
            expires_at: wire.expires_at,
            unit: wire.unit,
            eligible_models: wire.eligible_models,
        })
    }
}

/// Read-only rolling window limit status from `/entitlements/quota-summary` (`spec revision R492`).
///
/// `limit_credits`, `used_credits`, and `inflight_held_credits` are fixed micro-credit integers
/// (`÷ 1000` for Credits), matching upstream `acosmi-sdk` 6.0.0.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SdkGatewayWindowLimit {
    /// Window kind identifier (e.g. `FIVE_HOUR`, `WEEKLY`).
    pub kind: String,
    /// Window credit limit in fixed micro-credits (`÷ 1000` for Credits).
    pub limit_credits: i64,
    /// Window used credits in fixed micro-credits (`÷ 1000` for Credits).
    pub used_credits: i64,
    /// Optional ISO-8601 window reset timestamp (`None` serialized as `null`).
    pub reset_at: Option<String>,
    /// Optional overridable flag (`None` serialized as `null`).
    pub overridable: Option<bool>,
    /// Optional 5-hour soft-continuing status (`None` ≠ `Some(false)`, serialized as `null`).
    pub five_hour_soft_continuing: Option<bool>,
    /// Optional in-flight held micro-credits (`None` = unknown; only `Some(0)` is factual zero).
    pub inflight_held_credits: Option<i64>,
}

impl<'de> Deserialize<'de> for SdkGatewayWindowLimit {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            kind: String,
            limit_credits: i64,
            used_credits: i64,
            #[serde(deserialize_with = "deserialize_required_option")]
            reset_at: Option<String>,
            #[serde(deserialize_with = "deserialize_required_option")]
            overridable: Option<bool>,
            #[serde(deserialize_with = "deserialize_required_option")]
            five_hour_soft_continuing: Option<bool>,
            #[serde(deserialize_with = "deserialize_required_option")]
            inflight_held_credits: Option<i64>,
        }
        let wire = Wire::deserialize(deserializer)?;
        Ok(Self {
            kind: wire.kind,
            limit_credits: wire.limit_credits,
            used_credits: wire.used_credits,
            reset_at: wire.reset_at,
            overridable: wire.overridable,
            five_hour_soft_continuing: wire.five_hour_soft_continuing,
            inflight_held_credits: wire.inflight_held_credits,
        })
    }
}

/// Closed read-only connection quota summary DTO returned by `GET /api/me/sdk-gateway-connections/{connection_id}/quota-summary` (`spec revision R492`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SdkGatewayQuotaSummaryResponse {
    /// Fixed schema version (`1`).
    pub schema_version: u32,
    /// Canonical lowercase connection UUID.
    pub connection_id: String,
    /// Free ETU balance (always ETU; never merged with `free_pool` or divided by 1000).
    pub free_total_etu: i64,
    /// Optional gateway-declared credit unit (`None` serialized as `null`).
    pub credit_unit: Option<String>,
    /// Optional subscription primary pool (`None` serialized as `null`).
    pub subscription_pool: Option<SdkGatewaySubscriptionPool>,
    /// Optional subscription free pool (`None` serialized as `null`).
    pub free_pool: Option<SdkGatewayFreePool>,
    /// Optional rolling window limits (`None` preserved distinctly from `Some([])`).
    pub window_limits: Option<Vec<SdkGatewayWindowLimit>>,
    /// Optional 5-hour soft-continue toggle state (`None` serialized as `null`).
    pub window_five_hour_continue_enabled: Option<bool>,
}

impl SdkGatewayQuotaSummaryResponse {
    /// Validate closed schema version and canonical connection UUID.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.schema_version == SDK_GATEWAY_QUOTA_SUMMARY_SCHEMA_VERSION
            && canonical_uuid(&self.connection_id)
    }
}

impl<'de> Deserialize<'de> for SdkGatewayQuotaSummaryResponse {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            schema_version: u32,
            connection_id: String,
            free_total_etu: i64,
            #[serde(deserialize_with = "deserialize_required_option")]
            credit_unit: Option<String>,
            #[serde(deserialize_with = "deserialize_required_option")]
            subscription_pool: Option<SdkGatewaySubscriptionPool>,
            #[serde(deserialize_with = "deserialize_required_option")]
            free_pool: Option<SdkGatewayFreePool>,
            #[serde(deserialize_with = "deserialize_required_option")]
            window_limits: Option<Vec<SdkGatewayWindowLimit>>,
            #[serde(deserialize_with = "deserialize_required_option")]
            window_five_hour_continue_enabled: Option<bool>,
        }
        let wire = Wire::deserialize(deserializer)?;
        let value = Self {
            schema_version: wire.schema_version,
            connection_id: wire.connection_id,
            free_total_etu: wire.free_total_etu,
            credit_unit: wire.credit_unit,
            subscription_pool: wire.subscription_pool,
            free_pool: wire.free_pool,
            window_limits: wire.window_limits,
            window_five_hour_continue_enabled: wire.window_five_hour_continue_enabled,
        };
        if !value.is_valid() {
            return Err(serde::de::Error::custom(
                "invalid_sdk_gateway_quota_summary_response",
            ));
        }
        Ok(value)
    }
}

/// Validate 36-byte ASCII hexadecimal UUID syntax without case normalization (`spec revision R492`).
#[must_use]
pub fn valid_sdk_gateway_uuid(value: &str) -> bool {
    valid_uuid(value)
}

fn valid_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

fn canonical_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        })
}

fn bounded_text(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

fn deserialize_required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::custom_model_catalog::CustomModelCatalogEntry;

    const CONN: &str = "01234567-89ab-4def-8123-456789abcdef";

    fn sample_entry(
        index: usize,
        image_input: Option<bool>,
        free_pool_eligible: Option<bool>,
    ) -> SdkGatewayModelCatalogEntry {
        let model = format!("model-{index:03}");
        SdkGatewayModelCatalogEntry {
            source: ModelConnectionSource::SdkGateway,
            connection_id: CONN.to_owned(),
            connection_revision: 2,
            model_id: format!("sdk_gateway:{CONN}:{model}"),
            catalog_revision: 3,
            name: format!("Model {index}"),
            protocol: SdkGatewayModelProtocol::AnthropicMessages,
            model,
            image_input,
            enabled: true,
            free_pool_eligible,
            supported_thinking_efforts: None,
            default_thinking_effort: None,
            vendor_brand: None,
        }
    }

    #[test]
    fn custom_catalog_entry_rejects_sdk_gateway_source_at_deserialization() {
        let payload = json!({
            "source": "sdk_gateway",
            "connectionId": CONN,
            "connectionRevision": 1,
            "modelId": format!("custom:{CONN}"),
            "catalogRevision": 1,
            "name": "Custom",
            "protocol": "openai_chat_completions",
            "model": "gpt-4o",
            "enabled": true
        });
        assert!(serde_json::from_value::<CustomModelCatalogEntry>(payload).is_err());
    }

    #[test]
    fn sdk_protocol_and_refresh_dtos_are_closed_and_reject_unknown_fields() {
        assert_eq!(
            serde_json::from_value::<SdkGatewayModelProtocol>(json!("openai_chat_completions"))
                .unwrap(),
            SdkGatewayModelProtocol::OpenaiChatCompletions
        );
        assert_eq!(
            serde_json::from_value::<SdkGatewayModelProtocol>(json!("anthropic_messages")).unwrap(),
            SdkGatewayModelProtocol::AnthropicMessages
        );
        assert!(
            serde_json::from_value::<SdkGatewayModelProtocol>(json!("openai_responses")).is_err()
        );

        let body = json!({"expectedConnectionRevision": 4});
        let parsed_body: RefreshSdkGatewayModelCatalogBody =
            serde_json::from_value(body.clone()).unwrap();
        assert_eq!(serde_json::to_value(parsed_body).unwrap(), body);
        assert!(
            serde_json::from_value::<RefreshSdkGatewayModelCatalogBody>(
                json!({"expectedConnectionRevision": 0})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<RefreshSdkGatewayModelCatalogBody>(
                json!({"expectedConnectionRevision": 1, "extra": true})
            )
            .is_err()
        );

        let req = json!({"connectionId": CONN, "expectedConnectionRevision": 5});
        let parsed_req: RefreshSdkGatewayModelCatalog =
            serde_json::from_value(req.clone()).unwrap();
        assert_eq!(serde_json::to_value(&parsed_req).unwrap(), req);
        assert!(
            serde_json::from_value::<RefreshSdkGatewayModelCatalog>(
                json!({"connectionId": "bad", "expectedConnectionRevision": 5})
            )
            .is_err()
        );

        let receipt = json!({
            "connectionId": CONN,
            "connectionRevision": 5,
            "total": 12,
            "added": 3,
            "changed": 2,
            "retired": 15,
            "rejected": 1
        });
        let parsed_receipt: SdkGatewayModelCatalogRefresh =
            serde_json::from_value(receipt.clone()).unwrap();
        assert_eq!(serde_json::to_value(&parsed_receipt).unwrap(), receipt);
        let mut extra = receipt;
        extra["unknown"] = json!(1);
        assert!(serde_json::from_value::<SdkGatewayModelCatalogRefresh>(extra).is_err());
    }

    #[test]
    fn entry_and_page_preserve_explicit_nulls_enforce_source_and_cursor_hex_shape() {
        for tri in [Some(true), Some(false), None] {
            let entry = sample_entry(1, tri, tri);
            let wire = serde_json::to_value(&entry).unwrap();
            assert!(
                wire.get("imageInput").is_some(),
                "imageInput key must exist even when null"
            );
            assert!(
                wire.get("freePoolEligible").is_some(),
                "freePoolEligible key must exist even when null"
            );
            let round_trip: SdkGatewayModelCatalogEntry = serde_json::from_value(wire).unwrap();
            assert_eq!(round_trip, entry);
        }

        // Missing imageInput/freePoolEligible or wrong source or extra field must fail deserialization.
        let mut wire = serde_json::to_value(sample_entry(1, None, None)).unwrap();
        wire["source"] = json!("custom");
        assert!(serde_json::from_value::<SdkGatewayModelCatalogEntry>(wire).is_err());

        let mut missing_image = serde_json::to_value(sample_entry(1, None, None)).unwrap();
        missing_image.as_object_mut().unwrap().remove("imageInput");
        assert!(serde_json::from_value::<SdkGatewayModelCatalogEntry>(missing_image).is_err());

        let mut missing_free = serde_json::to_value(sample_entry(1, None, None)).unwrap();
        missing_free
            .as_object_mut()
            .unwrap()
            .remove("freePoolEligible");
        assert!(serde_json::from_value::<SdkGatewayModelCatalogEntry>(missing_free).is_err());

        for required in [
            "supportedThinkingEfforts",
            "defaultThinkingEffort",
            "vendorBrand",
        ] {
            let mut missing = serde_json::to_value(sample_entry(1, None, None)).unwrap();
            assert!(missing.get(required).is_some(), "{required} must exist");
            missing.as_object_mut().unwrap().remove(required);
            assert!(
                serde_json::from_value::<SdkGatewayModelCatalogEntry>(missing).is_err(),
                "missing {required} must fail"
            );
        }

        // Valid empty list vs null vs non-empty list + default + vendorBrand.
        let mut rich = sample_entry(1, Some(true), Some(false));
        rich.supported_thinking_efforts = Some(vec![]);
        rich.vendor_brand = Some(crate::vendor_brand::ModelVendorBrand::Anthropic);
        let rich_wire = serde_json::to_value(&rich).unwrap();
        assert_eq!(rich_wire["supportedThinkingEfforts"], json!([]));
        assert_eq!(rich_wire["defaultThinkingEffort"], serde_json::Value::Null);
        assert_eq!(rich_wire["vendorBrand"], json!("anthropic"));
        assert_eq!(
            serde_json::from_value::<SdkGatewayModelCatalogEntry>(rich_wire).unwrap(),
            rich
        );

        let mut with_default = sample_entry(1, None, None);
        with_default.supported_thinking_efforts = Some(vec![
            crate::thinking_effort::ThinkingEffort::Low,
            crate::thinking_effort::ThinkingEffort::High,
        ]);
        with_default.default_thinking_effort = Some(crate::thinking_effort::ThinkingEffort::High);
        assert!(with_default.is_valid());
        let mut out_of_list = with_default.clone();
        out_of_list.default_thinking_effort = Some(crate::thinking_effort::ThinkingEffort::Max);
        assert!(!out_of_list.is_valid());
        assert!(
            serde_json::from_value::<SdkGatewayModelCatalogEntry>(json!({
                "source": "sdk_gateway",
                "connectionId": CONN,
                "connectionRevision": 2,
                "modelId": format!("sdk_gateway:{CONN}:model-001"),
                "catalogRevision": 3,
                "name": "Model 1",
                "protocol": "anthropic_messages",
                "model": "model-001",
                "imageInput": null,
                "enabled": true,
                "freePoolEligible": null,
                "supportedThinkingEfforts": ["high", "high"],
                "defaultThinkingEffort": null,
                "vendorBrand": null
            }))
            .is_err()
        );

        let mut extra_field =
            serde_json::to_value(sample_entry(1, Some(true), Some(true))).unwrap();
        extra_field["requestBetas"] = json!("beta");
        assert!(serde_json::from_value::<SdkGatewayModelCatalogEntry>(extra_field).is_err());

        // Single-page serialization keeps explicit nextCursor: null.
        let page = SdkGatewayModelCatalogPage {
            models: vec![
                sample_entry(1, None, Some(true)),
                sample_entry(2, Some(true), None),
            ],
            next_cursor: None,
        };
        let page_wire = serde_json::to_value(&page).unwrap();
        assert_eq!(page_wire["nextCursor"], serde_json::Value::Null);
        assert_eq!(
            serde_json::from_value::<SdkGatewayModelCatalogPage>(page_wire.clone()).unwrap(),
            page
        );
        let mut missing_cursor = page_wire;
        missing_cursor.as_object_mut().unwrap().remove("nextCursor");
        assert!(serde_json::from_value::<SdkGatewayModelCatalogPage>(missing_cursor).is_err());

        // Full 100-item page with matching hex cursor passes; non-100 page with cursor fails.
        let models: Vec<_> = (0..SDK_GATEWAY_MODEL_CATALOG_PAGE_SIZE)
            .map(|i| sample_entry(i, None, None))
            .collect();
        let cursor = encode_sdk_gateway_catalog_cursor(&models.last().unwrap().model_id);
        let full_page = SdkGatewayModelCatalogPage {
            models,
            next_cursor: Some(cursor.clone()),
        };
        assert!(full_page.is_valid());
        assert_eq!(
            decode_sdk_gateway_catalog_cursor(&cursor).as_deref(),
            Some(full_page.models.last().unwrap().model_id.as_str())
        );

        // Cursor negative shapes: odd length, uppercase hex, non-hex, wrong model_id prefix, >1024 chars.
        for bad_cursor in [
            "".to_owned(),
            "abc".to_owned(),
            cursor.to_ascii_uppercase(),
            encode_sdk_gateway_catalog_cursor(&format!("custom:{CONN}")),
            encode_sdk_gateway_catalog_cursor(&format!("sdk_gateway:{CONN}:bad\x07model")),
            "61".repeat(513),
        ] {
            assert!(!valid_sdk_gateway_catalog_cursor(&bad_cursor));
            assert!(
                serde_json::from_value::<SdkGatewayModelCatalogPageRequest>(
                    json!({"cursor": bad_cursor})
                )
                .is_err()
            );
        }
        assert!(
            serde_json::from_value::<SdkGatewayModelCatalogPageRequest>(json!({}))
                .unwrap()
                .cursor
                .is_none()
        );
        assert!(
            serde_json::from_value::<SdkGatewayModelCatalogPageRequest>(json!({"cursor": cursor}))
                .is_ok()
        );
    }

    #[test]
    fn quota_summary_dtos_are_closed_and_require_explicit_null_keys() {
        let req = GetSdkGatewayQuotaSummary {
            connection_id: CONN.to_owned(),
        };
        assert!(req.is_valid());
        let req_wire = serde_json::to_value(&req).unwrap();
        assert_eq!(
            serde_json::from_value::<GetSdkGatewayQuotaSummary>(req_wire).unwrap(),
            req
        );
        assert!(
            serde_json::from_value::<GetSdkGatewayQuotaSummary>(json!({"connectionId": "bad"}))
                .is_err()
        );
        assert!(
            serde_json::from_value::<GetSdkGatewayQuotaSummary>(
                json!({"connectionId": CONN, "extra": 1})
            )
            .is_err()
        );

        let full = SdkGatewayQuotaSummaryResponse {
            schema_version: SDK_GATEWAY_QUOTA_SUMMARY_SCHEMA_VERSION,
            connection_id: CONN.to_owned(),
            free_total_etu: 120_000,
            credit_unit: Some("credits".to_owned()),
            subscription_pool: Some(SdkGatewaySubscriptionPool {
                quota: 10_000,
                used: 2_500,
                remaining: 7_500,
                expires_at: Some("2026-12-31T23:59:59Z".to_owned()),
                unit: "credits".to_owned(),
                booster_remaining: Some(500),
                booster_count: Some(1),
                booster_next_expires_at: Some("2027-01-15T00:00:00Z".to_owned()),
            }),
            free_pool: Some(SdkGatewayFreePool {
                quota: 5_000,
                used: 0,
                remaining: 5_000,
                expires_at: None,
                unit: "credits".to_owned(),
                eligible_models: vec![],
            }),
            window_limits: Some(vec![SdkGatewayWindowLimit {
                kind: "5h".to_owned(),
                limit_credits: 500_000,
                used_credits: 120_000,
                reset_at: Some("2026-12-25T10:00:00Z".to_owned()),
                overridable: Some(true),
                five_hour_soft_continuing: None,
                inflight_held_credits: None,
            }]),
            window_five_hour_continue_enabled: Some(true),
        };
        let wire = serde_json::to_value(&full).unwrap();
        assert_eq!(wire["freePool"]["expiresAt"], serde_json::Value::Null);
        assert_eq!(wire["freePool"]["eligibleModels"], json!([]));
        assert_eq!(
            wire["windowLimits"][0]["fiveHourSoftContinuing"],
            serde_json::Value::Null
        );
        assert_eq!(
            wire["windowLimits"][0]["inflightHeldCredits"],
            serde_json::Value::Null
        );
        assert_eq!(
            serde_json::from_value::<SdkGatewayQuotaSummaryResponse>(wire.clone()).unwrap(),
            full
        );

        // Missing optional key must fail closed (`deserialize_required_option`).
        for key in [
            "creditUnit",
            "subscriptionPool",
            "freePool",
            "windowLimits",
            "windowFiveHourContinueEnabled",
        ] {
            let mut missing = wire.clone();
            missing.as_object_mut().unwrap().remove(key);
            assert!(
                serde_json::from_value::<SdkGatewayQuotaSummaryResponse>(missing).is_err(),
                "missing top-level optional key {key} must fail"
            );
        }
        let mut missing_nested = wire.clone();
        missing_nested["subscriptionPool"]
            .as_object_mut()
            .unwrap()
            .remove("boosterRemaining");
        assert!(serde_json::from_value::<SdkGatewayQuotaSummaryResponse>(missing_nested).is_err());

        let mut missing_win = wire.clone();
        missing_win["windowLimits"][0]
            .as_object_mut()
            .unwrap()
            .remove("inflightHeldCredits");
        assert!(serde_json::from_value::<SdkGatewayQuotaSummaryResponse>(missing_win).is_err());

        // Legacy gateway with all optional fields explicitly null round-trips cleanly.
        let legacy = SdkGatewayQuotaSummaryResponse {
            schema_version: 1,
            connection_id: CONN.to_owned(),
            free_total_etu: 500,
            credit_unit: None,
            subscription_pool: None,
            free_pool: None,
            window_limits: None,
            window_five_hour_continue_enabled: None,
        };
        let legacy_wire = serde_json::to_value(&legacy).unwrap();
        assert_eq!(
            serde_json::from_value::<SdkGatewayQuotaSummaryResponse>(legacy_wire).unwrap(),
            legacy
        );

        // Unknown field (e.g. unprojected paidTotalEtu) and wrong schemaVersion fail closed.
        let mut extra = wire.clone();
        extra["paidTotalEtu"] = json!(999);
        assert!(serde_json::from_value::<SdkGatewayQuotaSummaryResponse>(extra).is_err());

        let mut bad_ver = wire;
        bad_ver["schemaVersion"] = json!(2);
        assert!(serde_json::from_value::<SdkGatewayQuotaSummaryResponse>(bad_ver).is_err());
    }

    #[test]
    fn window_continue_pref_dtos_are_closed_and_validated() {
        let body: SetSdkGatewayWindowContinuePreferenceBody =
            serde_json::from_value(json!({"enabled": false})).unwrap();
        assert!(!body.enabled);
        assert!(
            serde_json::from_value::<SetSdkGatewayWindowContinuePreferenceBody>(
                json!({"enabled": true, "source": "spoofed"})
            )
            .is_err()
        );
        let req = SetSdkGatewayWindowContinuePreferenceRequest {
            connection_id: CONN.to_owned(),
            enabled: true,
        };
        assert!(req.is_valid());
        let req_wire = serde_json::to_value(&req).unwrap();
        assert_eq!(
            serde_json::from_value::<SetSdkGatewayWindowContinuePreferenceRequest>(req_wire)
                .unwrap(),
            req
        );
        assert!(
            serde_json::from_value::<SetSdkGatewayWindowContinuePreferenceRequest>(
                json!({"connectionId": "bad", "enabled": true})
            )
            .is_err()
        );
        let resp = SdkGatewayWindowContinuePreferenceResponse {
            connection_id: CONN.to_owned(),
            enabled: false,
        };
        assert!(resp.is_valid());
        assert!(
            serde_json::from_value::<SdkGatewayWindowContinuePreferenceResponse>(
                json!({"connectionId": CONN.to_ascii_uppercase(), "enabled": false})
            )
            .is_err()
        );
        assert!(
            serde_json::from_value::<SdkGatewayWindowContinuePreferenceResponse>(
                json!({"connectionId": CONN, "enabled": false, "extra": 1})
            )
            .is_err()
        );
    }
}
