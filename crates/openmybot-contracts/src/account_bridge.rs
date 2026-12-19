//! Closed non-secret DTOs for built-in Account Bridge administration and persisted model catalog
//! queries (`spec revision R486`).
//!
//! Secret OAuth token sets and browser `authorizationUrl` values never cross this contract layer.

use serde::{Deserialize, Deserializer, Serialize};
use time::OffsetDateTime;

use crate::model_connections::ModelConnectionSource;

/// Maximum persisted account bridge connections returned in one actor listing.
pub const MAX_ACCOUNT_BRIDGE_CONNECTIONS: usize = 100;
/// Maximum UTF-8 bytes in a user-visible connection display name.
pub const MAX_ACCOUNT_BRIDGE_CONNECTION_NAME_BYTES: usize = 100;
/// Maximum UTF-8 bytes in a vendor account identifier.
pub const MAX_ACCOUNT_BRIDGE_ACCOUNT_ID_BYTES: usize = 256;
/// Maximum UTF-8 bytes in a device-code `verificationUrl`.
pub const MAX_ACCOUNT_BRIDGE_VERIFICATION_URL_BYTES: usize = 2048;
/// Maximum UTF-8 bytes in a device-code `userCode`.
pub const MAX_ACCOUNT_BRIDGE_USER_CODE_BYTES: usize = 128;
/// Maximum account bridge model catalog items returned on one page.
pub const ACCOUNT_BRIDGE_MODEL_CATALOG_PAGE_SIZE: usize = 100;
/// Hard serialized response byte ceiling for a catalog page.
pub const MAX_ACCOUNT_BRIDGE_MODEL_CATALOG_RESPONSE_BYTES: usize = 256 * 1024;
/// Maximum UTF-8 bytes in a persisted `model_id` (`account_bridge:<uuid>:<model>`).
pub const MAX_ACCOUNT_BRIDGE_MODEL_ID_BYTES: usize = 512;
/// Maximum UTF-8 bytes in a connector model identifier.
pub const MAX_ACCOUNT_BRIDGE_MODEL_BYTES: usize = 460;
/// Maximum UTF-8 bytes in a trimmed model display name.
pub const MAX_ACCOUNT_BRIDGE_MODEL_NAME_BYTES: usize = 200;
/// Maximum lowercase hex characters in a catalog pagination cursor.
pub const MAX_ACCOUNT_BRIDGE_CURSOR_HEX_BYTES: usize = 1024;

/// Closed first-release connector set for the built-in account bridge (`spec revision R486`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccountBridgeConnector {
    /// OpenAI personal account connector.
    Openai,
    /// Anthropic personal account connector.
    Anthropic,
    /// xAI personal account connector.
    Xai,
    /// Qwen personal account connector.
    Qwen,
    /// Kimi personal account connector.
    Kimi,
    /// Z.ai personal account connector.
    Zai,
}

impl AccountBridgeConnector {
    /// Complete closed first-release connector inventory.
    pub const ALL: [Self; 6] = [
        Self::Openai,
        Self::Anthropic,
        Self::Xai,
        Self::Qwen,
        Self::Kimi,
        Self::Zai,
    ];

    /// Stable storage and wire literal.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Openai => "openai",
            Self::Anthropic => "anthropic",
            Self::Xai => "xai",
            Self::Qwen => "qwen",
            Self::Kimi => "kimi",
            Self::Zai => "zai",
        }
    }

    /// Parse the exact persisted connector literal.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "openai" => Some(Self::Openai),
            "anthropic" => Some(Self::Anthropic),
            "xai" => Some(Self::Xai),
            "qwen" => Some(Self::Qwen),
            "kimi" => Some(Self::Kimi),
            "zai" => Some(Self::Zai),
            _ => None,
        }
    }
}

/// Authoritative persisted state of one account bridge connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountBridgeConnectionState {
    /// Connection holds current-generation credentials and is eligible for Runs and catalog refreshes.
    Ready,
    /// Connection has been disconnected or lacks an active secret.
    Missing,
    /// A refresh rotation was durably started and has not committed; user must re-authenticate.
    RotationPending,
    /// Actor `auth_generation` advanced (or whole-PG restore invalidated pre-restore sessions); user must re-authenticate.
    AuthRequired,
}

impl AccountBridgeConnectionState {
    /// Stable storage and wire literal.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Missing => "missing",
            Self::RotationPending => "rotation_pending",
            Self::AuthRequired => "auth_required",
        }
    }

    /// Parse the exact persisted connection state literal.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "ready" => Some(Self::Ready),
            "missing" => Some(Self::Missing),
            "rotation_pending" => Some(Self::RotationPending),
            "auth_required" => Some(Self::AuthRequired),
            _ => None,
        }
    }
}

/// Authoritative lifecycle state of one host-minted login attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountBridgeLoginAttemptState {
    /// Login attempt is awaiting vendor completion within its 10-minute window.
    Pending,
    /// Login attempt committed new Vault credentials to a connection.
    Completed,
    /// Login attempt was cancelled by the user or host before commit.
    Cancelled,
    /// Login attempt passed its 10-minute deadline before commit.
    Expired,
    /// Login attempt failed before commit (for example plugin rejection or host restart).
    Failed,
}

impl AccountBridgeLoginAttemptState {
    /// Stable storage and wire literal.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
            Self::Expired => "expired",
            Self::Failed => "failed",
        }
    }

    /// Parse the exact persisted login attempt state literal.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "completed" => Some(Self::Completed),
            "cancelled" => Some(Self::Cancelled),
            "expired" => Some(Self::Expired),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// Independent outcome of the one-shot remote vendor revocation sent after local disconnect.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountBridgeRemoteRevocation {
    /// Vendor accepted the single post-disconnect revocation call.
    Revoked,
    /// Connector does not expose a vendor-side revocation endpoint.
    NotSupported,
    /// Single post-disconnect revocation call failed; local disconnect remains committed.
    Failed,
    /// No operable local token set was available to revoke (for example post-restore or pending rotation).
    NotAttempted,
}

impl AccountBridgeRemoteRevocation {
    /// Stable wire literal.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Revoked => "revoked",
            Self::NotSupported => "not_supported",
            Self::Failed => "failed",
            Self::NotAttempted => "not_attempted",
        }
    }
}

/// Non-secret projection of one actor-owned account bridge connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountBridgeConnection {
    /// Canonical lowercase connection UUID.
    pub id: String,
    /// Fixed `account_bridge` source discriminator.
    pub source: ModelConnectionSource,
    /// User-visible connection display name (`1..=100` UTF-8 bytes, trimmed, no control chars).
    pub name: String,
    /// Closed built-in connector identifier.
    pub connector: AccountBridgeConnector,
    /// Vendor-reported account identifier (`1..=256` UTF-8 bytes, trimmed, no control chars).
    pub account_id: String,
    /// Whether the connection is enabled for selection when ready.
    pub enabled: bool,
    /// Positive owner-visible connection revision.
    pub revision: i64,
    /// Positive credential generation counter.
    pub credential_generation: i64,
    /// Effective connection state for the current actor generation (`auth_generation` mismatch folds to `auth_required`).
    pub state: AccountBridgeConnectionState,
    /// True iff `state != AccountBridgeConnectionState::Ready`.
    pub needs_login: bool,
    /// Connection creation timestamp (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Connection last update timestamp (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl AccountBridgeConnection {
    /// Validate closed invariants without mutating stored bytes.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.source == ModelConnectionSource::AccountBridge
            && canonical_uuid(&self.id)
            && bounded_text(&self.name, MAX_ACCOUNT_BRIDGE_CONNECTION_NAME_BYTES)
            && bounded_text(&self.account_id, MAX_ACCOUNT_BRIDGE_ACCOUNT_ID_BYTES)
            && self.revision > 0
            && self.credential_generation > 0
            && self.needs_login == (self.state != AccountBridgeConnectionState::Ready)
    }
}

impl<'de> Deserialize<'de> for AccountBridgeConnection {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            id: String,
            source: ModelConnectionSource,
            name: String,
            connector: AccountBridgeConnector,
            account_id: String,
            enabled: bool,
            revision: i64,
            credential_generation: i64,
            state: AccountBridgeConnectionState,
            needs_login: bool,
            #[serde(with = "time::serde::rfc3339")]
            created_at: OffsetDateTime,
            #[serde(with = "time::serde::rfc3339")]
            updated_at: OffsetDateTime,
        }
        let wire = Wire::deserialize(deserializer)?;
        let value = Self {
            id: wire.id,
            source: wire.source,
            name: wire.name,
            connector: wire.connector,
            account_id: wire.account_id,
            enabled: wire.enabled,
            revision: wire.revision,
            credential_generation: wire.credential_generation,
            state: wire.state,
            needs_login: wire.needs_login,
            created_at: wire.created_at,
            updated_at: wire.updated_at,
        };
        if !value.is_valid() {
            return Err(serde::de::Error::custom(
                "invalid_account_bridge_connection",
            ));
        }
        Ok(value)
    }
}

/// Bounded inventory of the current actor's non-deleted account bridge connections.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountBridgeConnectionList {
    /// Non-secret connection summaries ordered by creation time.
    pub connections: Vec<AccountBridgeConnection>,
}

impl AccountBridgeConnectionList {
    /// Validate list length bound and every entry.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.connections.len() <= MAX_ACCOUNT_BRIDGE_CONNECTIONS
            && self
                .connections
                .iter()
                .all(AccountBridgeConnection::is_valid)
    }
}

impl<'de> Deserialize<'de> for AccountBridgeConnectionList {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            connections: Vec<AccountBridgeConnection>,
        }
        let wire = Wire::deserialize(deserializer)?;
        let value = Self {
            connections: wire.connections,
        };
        if !value.is_valid() {
            return Err(serde::de::Error::custom(
                "invalid_account_bridge_connection_list",
            ));
        }
        Ok(value)
    }
}

/// Closed request payload for `POST /api/me/account-bridge-logins`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BeginAccountBridgeLogin {
    /// Target built-in connector.
    pub connector: AccountBridgeConnector,
    /// Optional existing connection UUID when re-authenticating to rotate credentials.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_id: Option<String>,
    /// Optional user-supplied display name (`1..=100` trimmed non-control UTF-8 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl BeginAccountBridgeLogin {
    /// Validate optional `connection_id` UUID syntax and optional display name bounds.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.connection_id.as_deref().is_none_or(valid_uuid)
            && self
                .name
                .as_deref()
                .is_none_or(|name| bounded_text(name, MAX_ACCOUNT_BRIDGE_CONNECTION_NAME_BYTES))
    }
}

impl<'de> Deserialize<'de> for BeginAccountBridgeLogin {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            connector: AccountBridgeConnector,
            #[serde(default)]
            connection_id: Option<String>,
            #[serde(default)]
            name: Option<String>,
        }
        let wire = Wire::deserialize(deserializer)?;
        let value = Self {
            connector: wire.connector,
            connection_id: wire.connection_id,
            name: wire.name,
        };
        if !value.is_valid() {
            return Err(serde::de::Error::custom(
                "invalid_begin_account_bridge_login",
            ));
        }
        Ok(value)
    }
}

/// Renderer-visible challenge descriptor while a login attempt is `pending`.
///
/// Browser OAuth `authorizationUrl` values are opened directly by the native host and never appear
/// in this DTO.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(
    tag = "method",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum AccountBridgeLoginChallenge {
    /// Host opened the OAuth authorization URL in the system browser.
    Browser,
    /// User enters `user_code` at `verification_url` in the system browser.
    DeviceCode {
        /// Strict `https://` vendor device verification URL without userinfo.
        verification_url: String,
        /// Short user-visible verification code (`1..=128` trimmed non-control UTF-8 bytes).
        user_code: String,
    },
}

impl AccountBridgeLoginChallenge {
    /// Validate challenge shape invariants.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Browser => true,
            Self::DeviceCode {
                verification_url,
                user_code,
            } => {
                valid_https_url_shape(verification_url)
                    && bounded_text(user_code, MAX_ACCOUNT_BRIDGE_USER_CODE_BYTES)
            }
        }
    }
}

impl<'de> Deserialize<'de> for AccountBridgeLoginChallenge {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(
            tag = "method",
            rename_all = "snake_case",
            rename_all_fields = "camelCase",
            deny_unknown_fields
        )]
        enum Wire {
            Browser {},
            DeviceCode {
                verification_url: String,
                user_code: String,
            },
        }
        let value = match Wire::deserialize(deserializer)? {
            Wire::Browser {} => Self::Browser,
            Wire::DeviceCode {
                verification_url,
                user_code,
            } => Self::DeviceCode {
                verification_url,
                user_code,
            },
        };
        if !value.is_valid() {
            return Err(serde::de::Error::custom(
                "invalid_account_bridge_login_challenge",
            ));
        }
        Ok(value)
    }
}

/// Non-secret status snapshot of one host-minted account bridge login attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountBridgeLoginAttempt {
    /// Canonical lowercase attempt UUID.
    pub attempt_id: String,
    /// Built-in connector for this attempt.
    pub connector: AccountBridgeConnector,
    /// Target or newly committed connection UUID, if any.
    pub connection_id: Option<String>,
    /// Current lifecycle state.
    pub state: AccountBridgeLoginAttemptState,
    /// Renderer-safe challenge descriptor; present only when `state == Pending`.
    pub challenge: Option<AccountBridgeLoginChallenge>,
    /// Resulting connection snapshot; present only when `state == Completed` and connection is visible.
    pub connection: Option<AccountBridgeConnection>,
    /// Attempt creation timestamp (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Fixed 10-minute expiration timestamp (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// Terminal completion timestamp (`None` iff `state == Pending`).
    #[serde(with = "time::serde::rfc3339::option")]
    pub completed_at: Option<OffsetDateTime>,
}

impl AccountBridgeLoginAttempt {
    /// Validate closed state/field coupling invariants.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        if !canonical_uuid(&self.attempt_id) {
            return false;
        }
        if !self.connection_id.as_deref().is_none_or(canonical_uuid) {
            return false;
        }
        if self.expires_at <= self.created_at {
            return false;
        }
        match self.state {
            AccountBridgeLoginAttemptState::Pending => {
                self.completed_at.is_none()
                    && self.connection.is_none()
                    && self
                        .challenge
                        .as_ref()
                        .is_none_or(AccountBridgeLoginChallenge::is_valid)
            }
            AccountBridgeLoginAttemptState::Completed => {
                self.completed_at.is_some()
                    && self.challenge.is_none()
                    && self.connection_id.is_some()
                    && self.connection.as_ref().is_none_or(|conn| {
                        conn.is_valid() && self.connection_id.as_deref() == Some(conn.id.as_str())
                    })
            }
            AccountBridgeLoginAttemptState::Cancelled
            | AccountBridgeLoginAttemptState::Expired
            | AccountBridgeLoginAttemptState::Failed => {
                self.completed_at.is_some() && self.challenge.is_none() && self.connection.is_none()
            }
        }
    }
}

impl<'de> Deserialize<'de> for AccountBridgeLoginAttempt {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            attempt_id: String,
            connector: AccountBridgeConnector,
            #[serde(deserialize_with = "deserialize_required_option")]
            connection_id: Option<String>,
            state: AccountBridgeLoginAttemptState,
            #[serde(deserialize_with = "deserialize_required_option")]
            challenge: Option<AccountBridgeLoginChallenge>,
            #[serde(deserialize_with = "deserialize_required_option")]
            connection: Option<AccountBridgeConnection>,
            #[serde(with = "time::serde::rfc3339")]
            created_at: OffsetDateTime,
            #[serde(with = "time::serde::rfc3339")]
            expires_at: OffsetDateTime,
            #[serde(with = "time::serde::rfc3339::option")]
            completed_at: Option<OffsetDateTime>,
        }
        let wire = Wire::deserialize(deserializer)?;
        let value = Self {
            attempt_id: wire.attempt_id,
            connector: wire.connector,
            connection_id: wire.connection_id,
            state: wire.state,
            challenge: wire.challenge,
            connection: wire.connection,
            created_at: wire.created_at,
            expires_at: wire.expires_at,
            completed_at: wire.completed_at,
        };
        if !value.is_valid() {
            return Err(serde::de::Error::custom(
                "invalid_account_bridge_login_attempt",
            ));
        }
        Ok(value)
    }
}

/// Closed HTTP request body for `DELETE /api/me/account-bridge-connections/{id}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DisconnectAccountBridgeConnectionBody {
    /// Positive owner-observed connection revision.
    pub expected_connection_revision: i64,
}

impl DisconnectAccountBridgeConnectionBody {
    /// Validate positive optimistic concurrency revision.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.expected_connection_revision > 0
    }
}

impl<'de> Deserialize<'de> for DisconnectAccountBridgeConnectionBody {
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
                "invalid_disconnect_account_bridge_connection_body",
            ));
        }
        Ok(value)
    }
}

/// Application command input for disconnecting one actor-owned account bridge connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DisconnectAccountBridgeConnection {
    /// Target actor-owned connection UUID.
    pub connection_id: String,
    /// Positive owner-observed connection revision.
    pub expected_connection_revision: i64,
}

impl DisconnectAccountBridgeConnection {
    /// Validate UUID syntax and positive `expected_connection_revision`.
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

impl<'de> Deserialize<'de> for DisconnectAccountBridgeConnection {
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
                "invalid_disconnect_account_bridge_connection",
            ));
        }
        Ok(value)
    }
}

/// Receipt returned after locally disconnecting an account bridge connection, carrying the
/// independent remote revocation result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountBridgeConnectionDisconnected {
    /// Canonical lowercase connection UUID.
    pub connection_id: String,
    /// Built-in connector of the disconnected connection.
    pub connector: AccountBridgeConnector,
    /// New positive revision recorded at local disconnect.
    pub revision: i64,
    /// New positive credential generation recorded at local disconnect.
    pub credential_generation: i64,
    /// Always `true` once local disconnect commits.
    pub local_disconnected: bool,
    /// Independent result of the single best-effort vendor revocation attempt.
    pub remote_revocation: AccountBridgeRemoteRevocation,
}

impl AccountBridgeConnectionDisconnected {
    /// Validate canonical UUID, positive counters, and committed local disconnect flag.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        canonical_uuid(&self.connection_id)
            && self.revision > 0
            && self.credential_generation > 0
            && self.local_disconnected
    }
}

impl<'de> Deserialize<'de> for AccountBridgeConnectionDisconnected {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            connection_id: String,
            connector: AccountBridgeConnector,
            revision: i64,
            credential_generation: i64,
            local_disconnected: bool,
            remote_revocation: AccountBridgeRemoteRevocation,
        }
        let wire = Wire::deserialize(deserializer)?;
        let value = Self {
            connection_id: wire.connection_id,
            connector: wire.connector,
            revision: wire.revision,
            credential_generation: wire.credential_generation,
            local_disconnected: wire.local_disconnected,
            remote_revocation: wire.remote_revocation,
        };
        if !value.is_valid() {
            return Err(serde::de::Error::custom(
                "invalid_account_bridge_connection_disconnected",
            ));
        }
        Ok(value)
    }
}

/// Closed HTTP request body for `POST /api/me/account-bridge-connections/{id}/model-catalog/refresh`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshAccountBridgeModelCatalogBody {
    /// Positive owner-observed connection revision.
    pub expected_connection_revision: i64,
}

impl RefreshAccountBridgeModelCatalogBody {
    /// Validate positive optimistic concurrency revision.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.expected_connection_revision > 0
    }
}

impl<'de> Deserialize<'de> for RefreshAccountBridgeModelCatalogBody {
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
                "invalid_refresh_account_bridge_model_catalog_body",
            ));
        }
        Ok(value)
    }
}

/// Application command input for refreshing one account bridge connection's persisted model catalog.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshAccountBridgeModelCatalog {
    /// Target actor-owned connection UUID.
    pub connection_id: String,
    /// Positive owner-observed connection revision.
    pub expected_connection_revision: i64,
}

impl RefreshAccountBridgeModelCatalog {
    /// Validate UUID syntax and positive `expected_connection_revision`.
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

impl<'de> Deserialize<'de> for RefreshAccountBridgeModelCatalog {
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
                "invalid_refresh_account_bridge_model_catalog",
            ));
        }
        Ok(value)
    }
}

/// Receipt returned after refreshing one account bridge connection's persisted model catalog.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountBridgeModelCatalogRefresh {
    /// Canonical lowercase connection UUID.
    pub connection_id: String,
    /// Verified positive connection revision at refresh commit.
    pub connection_revision: i64,
    /// Active persisted model count for this connection after refresh.
    pub active_count: u32,
    /// Retired persisted model count for this connection after refresh.
    pub retired_count: u32,
    /// Authoritative commit timestamp (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    pub refreshed_at: OffsetDateTime,
}

impl AccountBridgeModelCatalogRefresh {
    /// Validate canonical UUID and positive revision.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        canonical_uuid(&self.connection_id) && self.connection_revision > 0
    }
}

impl<'de> Deserialize<'de> for AccountBridgeModelCatalogRefresh {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            connection_id: String,
            connection_revision: i64,
            active_count: u32,
            retired_count: u32,
            #[serde(with = "time::serde::rfc3339")]
            refreshed_at: OffsetDateTime,
        }
        let wire = Wire::deserialize(deserializer)?;
        let value = Self {
            connection_id: wire.connection_id,
            connection_revision: wire.connection_revision,
            active_count: wire.active_count,
            retired_count: wire.retired_count,
            refreshed_at: wire.refreshed_at,
        };
        if !value.is_valid() {
            return Err(serde::de::Error::custom(
                "invalid_account_bridge_model_catalog_refresh",
            ));
        }
        Ok(value)
    }
}

/// Pagination request for listing the current actor's persisted account bridge model catalog.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountBridgeModelCatalogPageRequest {
    /// Optional connection UUID filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_id: Option<String>,
    /// Whether to include retired catalog entries (`false` by default).
    #[serde(default)]
    pub include_retired: bool,
    /// Lowercase hex encoding of the exclusive `model_id` lower bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

impl AccountBridgeModelCatalogPageRequest {
    /// Validate optional `connection_id` UUID syntax and optional lowercase hex cursor.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.connection_id.as_deref().is_none_or(valid_uuid)
            && self
                .cursor
                .as_deref()
                .is_none_or(valid_account_bridge_catalog_cursor)
    }
}

impl<'de> Deserialize<'de> for AccountBridgeModelCatalogPageRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            #[serde(default)]
            connection_id: Option<String>,
            #[serde(default)]
            include_retired: bool,
            #[serde(default)]
            cursor: Option<String>,
        }
        let wire = Wire::deserialize(deserializer)?;
        let value = Self {
            connection_id: wire.connection_id,
            include_retired: wire.include_retired,
            cursor: wire.cursor,
        };
        if !value.is_valid() {
            return Err(serde::de::Error::custom(
                "invalid_account_bridge_model_catalog_page_request",
            ));
        }
        Ok(value)
    }
}

/// One persisted account bridge model catalog entry projected for the owning actor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountBridgeModelCatalogEntry {
    /// Fixed `account_bridge` source discriminator.
    pub source: ModelConnectionSource,
    /// Canonical lowercase connection UUID.
    pub connection_id: String,
    /// Positive owner-visible connection revision.
    pub connection_revision: i64,
    /// Built-in connector owning this model.
    pub connector: AccountBridgeConnector,
    /// Exact `account_bridge:<connection_id>:<model>`.
    pub model_id: String,
    /// Positive catalog entry revision.
    pub catalog_revision: i64,
    /// Trimmed display name (`1..=200` UTF-8 bytes, no control chars).
    pub name: String,
    /// Connector model identifier (`1..=460` UTF-8 bytes, trimmed, no control chars).
    pub model: String,
    /// Tri-state image input capability (`None` / JSON `null` in first release).
    pub image_input: Option<bool>,
    /// Whether the model disappeared in a later catalog refresh.
    pub retired: bool,
    /// True iff `!retired` and the owning connection is enabled, `ready`, and aligned with the current actor generation.
    pub enabled: bool,
}

impl AccountBridgeModelCatalogEntry {
    /// Re-verify closed invariants without mutating stored bytes.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.source == ModelConnectionSource::AccountBridge
            && canonical_uuid(&self.connection_id)
            && self.connection_revision > 0
            && self.catalog_revision > 0
            && bounded_text(&self.name, MAX_ACCOUNT_BRIDGE_MODEL_NAME_BYTES)
            && bounded_text(&self.model, MAX_ACCOUNT_BRIDGE_MODEL_BYTES)
            && self.model_id.len() <= MAX_ACCOUNT_BRIDGE_MODEL_ID_BYTES
            && (!self.retired || !self.enabled)
            && self
                .model_id
                .strip_prefix("account_bridge:")
                .and_then(|rest| rest.strip_prefix(self.connection_id.as_str()))
                .and_then(|rest| rest.strip_prefix(':'))
                == Some(self.model.as_str())
    }
}

impl<'de> Deserialize<'de> for AccountBridgeModelCatalogEntry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            source: ModelConnectionSource,
            connection_id: String,
            connection_revision: i64,
            connector: AccountBridgeConnector,
            model_id: String,
            catalog_revision: i64,
            name: String,
            model: String,
            #[serde(deserialize_with = "deserialize_required_option")]
            image_input: Option<bool>,
            retired: bool,
            enabled: bool,
        }
        let wire = Wire::deserialize(deserializer)?;
        let value = Self {
            source: wire.source,
            connection_id: wire.connection_id,
            connection_revision: wire.connection_revision,
            connector: wire.connector,
            model_id: wire.model_id,
            catalog_revision: wire.catalog_revision,
            name: wire.name,
            model: wire.model,
            image_input: wire.image_input,
            retired: wire.retired,
            enabled: wire.enabled,
        };
        if !value.is_valid() {
            return Err(serde::de::Error::custom(
                "invalid_account_bridge_model_catalog_entry",
            ));
        }
        Ok(value)
    }
}

/// Ordered account bridge model catalog page (`"C"` byte order on `model_id`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountBridgeModelCatalogPage {
    /// Up to 100 entries in strictly ascending `"C"` byte order of `model_id`.
    pub models: Vec<AccountBridgeModelCatalogEntry>,
    /// Lowercase hex of the 100th entry's `model_id` when another page exists; `None` (`null`) otherwise.
    pub next_cursor: Option<String>,
}

impl AccountBridgeModelCatalogPage {
    /// Validate page bounds, entry validity, `"C"` ordering, and `next_cursor` consistency.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.models.len() <= ACCOUNT_BRIDGE_MODEL_CATALOG_PAGE_SIZE
            && self
                .models
                .iter()
                .all(AccountBridgeModelCatalogEntry::is_valid)
            && self
                .models
                .windows(2)
                .all(|pair| pair[0].model_id.as_bytes() < pair[1].model_id.as_bytes())
            && self.next_cursor.as_deref().is_none_or(|cursor| {
                self.models.len() == ACCOUNT_BRIDGE_MODEL_CATALOG_PAGE_SIZE
                    && valid_account_bridge_catalog_cursor(cursor)
                    && self.models.last().is_some_and(|last| {
                        encode_account_bridge_catalog_cursor(&last.model_id) == cursor
                    })
            })
    }
}

impl<'de> Deserialize<'de> for AccountBridgeModelCatalogPage {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Wire {
            models: Vec<AccountBridgeModelCatalogEntry>,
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
                "invalid_account_bridge_model_catalog_page",
            ));
        }
        Ok(value)
    }
}

/// Encode a `model_id`'s UTF-8 bytes as lowercase hexadecimal cursor text.
#[must_use]
pub fn encode_account_bridge_catalog_cursor(model_id: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(model_id.len() * 2);
    for &byte in model_id.as_bytes() {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

/// Decode and validate a lowercase hexadecimal pagination cursor against the account bridge `model_id` shape.
#[must_use]
pub fn decode_account_bridge_catalog_cursor(hex: &str) -> Option<String> {
    if hex.len() < 2
        || hex.len() > MAX_ACCOUNT_BRIDGE_CURSOR_HEX_BYTES
        || !hex.len().is_multiple_of(2)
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
    if !valid_account_bridge_model_id_shape(&decoded) {
        return None;
    }
    Some(decoded)
}

/// Check whether `hex` is a valid lowercase hex cursor for `ListAccountBridgeModelCatalog`.
#[must_use]
pub fn valid_account_bridge_catalog_cursor(hex: &str) -> bool {
    decode_account_bridge_catalog_cursor(hex).is_some()
}

/// Check whether `model_id` matches `account_bridge:<canonical_lowercase_uuid36>:<1..=460 trimmed non-control UTF-8 bytes>`.
#[must_use]
pub fn valid_account_bridge_model_id_shape(model_id: &str) -> bool {
    if model_id.len() > MAX_ACCOUNT_BRIDGE_MODEL_ID_BYTES {
        return false;
    }
    let Some(rest) = model_id.strip_prefix("account_bridge:") else {
        return false;
    };
    if rest.len() <= 37 || rest.as_bytes().get(36) != Some(&b':') {
        return false;
    }
    let uuid_part = &rest[..36];
    let model_part = &rest[37..];
    canonical_uuid(uuid_part) && bounded_text(model_part, MAX_ACCOUNT_BRIDGE_MODEL_BYTES)
}

fn decode_lower_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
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

fn valid_https_url_shape(value: &str) -> bool {
    if value.is_empty()
        || value.len() > MAX_ACCOUNT_BRIDGE_VERIFICATION_URL_BYTES
        || value
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return false;
    }
    let Some(rest) = value.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = bracketed.split_once(']') else {
            return false;
        };
        if !tail.is_empty()
            && !tail
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            return false;
        }
        ipv6
    } else if let Some((h, port)) = authority.split_once(':') {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        h
    } else {
        authority
    };
    !host.is_empty()
}

fn deserialize_required_option<'de, T, D>(deserializer: D) -> Result<Option<T>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const CONN_ID: &str = "01950000-0000-7000-8000-000000000001";
    const ATTEMPT_ID: &str = "01950000-0000-7000-8000-000000000002";

    fn sample_connection(state: AccountBridgeConnectionState) -> AccountBridgeConnection {
        AccountBridgeConnection {
            id: CONN_ID.to_owned(),
            source: ModelConnectionSource::AccountBridge,
            name: "OpenAI Personal".to_owned(),
            connector: AccountBridgeConnector::Openai,
            account_id: "acct_123".to_owned(),
            enabled: true,
            revision: 1,
            credential_generation: 2,
            state,
            needs_login: state != AccountBridgeConnectionState::Ready,
            created_at: OffsetDateTime::UNIX_EPOCH,
            updated_at: OffsetDateTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn connection_round_trips_and_enforces_source_and_needs_login_invariant() {
        let conn = sample_connection(AccountBridgeConnectionState::Ready);
        let wire = serde_json::to_value(&conn).unwrap();
        assert_eq!(wire["source"], "account_bridge");
        assert_eq!(wire["connector"], "openai");
        assert_eq!(wire["state"], "ready");
        assert_eq!(wire["needsLogin"], false);
        assert_eq!(
            serde_json::from_value::<AccountBridgeConnection>(wire.clone()).unwrap(),
            conn
        );

        let mut bad_source = wire.clone();
        bad_source["source"] = json!("custom");
        assert!(serde_json::from_value::<AccountBridgeConnection>(bad_source).is_err());

        let mut bad_needs_login = wire.clone();
        bad_needs_login["state"] = json!("auth_required");
        bad_needs_login["needsLogin"] = json!(false);
        assert!(serde_json::from_value::<AccountBridgeConnection>(bad_needs_login).is_err());

        let mut bad_rev = wire;
        bad_rev["revision"] = json!(0);
        assert!(serde_json::from_value::<AccountBridgeConnection>(bad_rev).is_err());
    }

    #[test]
    fn login_challenge_browser_forbids_authorization_url_and_device_code_enforces_https() {
        let browser = serde_json::to_value(&AccountBridgeLoginChallenge::Browser).unwrap();
        assert_eq!(browser, json!({"method": "browser"}));
        assert!(
            serde_json::from_value::<AccountBridgeLoginChallenge>(json!({
                "method": "browser",
                "authorizationUrl": "https://vendor.example/auth?state=secret"
            }))
            .is_err()
        );

        let device = AccountBridgeLoginChallenge::DeviceCode {
            verification_url: "https://vendor.example/device".to_owned(),
            user_code: "ABCD-1234".to_owned(),
        };
        let device_wire = serde_json::to_value(&device).unwrap();
        assert_eq!(
            serde_json::from_value::<AccountBridgeLoginChallenge>(device_wire).unwrap(),
            device
        );
        for bad_url in [
            "http://vendor.example/device",
            "javascript:alert(1)",
            "https://user:pass@vendor.example/device",
            "https://",
        ] {
            assert!(
                serde_json::from_value::<AccountBridgeLoginChallenge>(json!({
                    "method": "device_code",
                    "verificationUrl": bad_url,
                    "userCode": "ABCD-1234"
                }))
                .is_err()
            );
        }
    }

    #[test]
    fn login_attempt_enforces_state_coupling_and_timestamps() {
        let created = OffsetDateTime::UNIX_EPOCH;
        let expires = created + time::Duration::minutes(10);
        let pending = AccountBridgeLoginAttempt {
            attempt_id: ATTEMPT_ID.to_owned(),
            connector: AccountBridgeConnector::Anthropic,
            connection_id: None,
            state: AccountBridgeLoginAttemptState::Pending,
            challenge: Some(AccountBridgeLoginChallenge::Browser),
            connection: None,
            created_at: created,
            expires_at: expires,
            completed_at: None,
        };
        let wire = serde_json::to_value(&pending).unwrap();
        assert_eq!(
            serde_json::from_value::<AccountBridgeLoginAttempt>(wire).unwrap(),
            pending
        );

        let completed = AccountBridgeLoginAttempt {
            attempt_id: ATTEMPT_ID.to_owned(),
            connector: AccountBridgeConnector::Openai,
            connection_id: Some(CONN_ID.to_owned()),
            state: AccountBridgeLoginAttemptState::Completed,
            challenge: None,
            connection: Some(sample_connection(AccountBridgeConnectionState::Ready)),
            created_at: created,
            expires_at: expires,
            completed_at: Some(created + time::Duration::seconds(15)),
        };
        let comp_wire = serde_json::to_value(&completed).unwrap();
        assert_eq!(
            serde_json::from_value::<AccountBridgeLoginAttempt>(comp_wire.clone()).unwrap(),
            completed
        );

        // Completed with non-null challenge must be rejected.
        let mut bad_completed = comp_wire;
        bad_completed["challenge"] = json!({"method": "browser"});
        assert!(serde_json::from_value::<AccountBridgeLoginAttempt>(bad_completed).is_err());
    }

    #[test]
    fn catalog_entry_and_cursor_enforce_closed_invariants() {
        let model_id = format!("account_bridge:{CONN_ID}:gpt-5");
        let entry = AccountBridgeModelCatalogEntry {
            source: ModelConnectionSource::AccountBridge,
            connection_id: CONN_ID.to_owned(),
            connection_revision: 2,
            connector: AccountBridgeConnector::Openai,
            model_id: model_id.clone(),
            catalog_revision: 1,
            name: "GPT-5".to_owned(),
            model: "gpt-5".to_owned(),
            image_input: None,
            retired: false,
            enabled: true,
        };
        let wire = serde_json::to_value(&entry).unwrap();
        assert_eq!(wire["imageInput"], serde_json::Value::Null);
        assert_eq!(
            serde_json::from_value::<AccountBridgeModelCatalogEntry>(wire.clone()).unwrap(),
            entry
        );

        let mut retired_enabled = wire;
        retired_enabled["retired"] = json!(true);
        retired_enabled["enabled"] = json!(true);
        assert!(serde_json::from_value::<AccountBridgeModelCatalogEntry>(retired_enabled).is_err());

        let cursor = encode_account_bridge_catalog_cursor(&model_id);
        assert_eq!(
            decode_account_bridge_catalog_cursor(&cursor).as_deref(),
            Some(model_id.as_str())
        );
        assert!(decode_account_bridge_catalog_cursor(&cursor.to_uppercase()).is_none());
        assert!(
            decode_account_bridge_catalog_cursor(&encode_account_bridge_catalog_cursor(
                "sdk_gateway:01950000-0000-7000-8000-000000000001:gpt-5"
            ))
            .is_none()
        );
    }

    #[test]
    fn disconnect_and_refresh_bodies_reject_non_positive_revisions_and_unknown_fields() {
        assert!(
            serde_json::from_value::<DisconnectAccountBridgeConnectionBody>(json!({
                "expectedConnectionRevision": 0
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<DisconnectAccountBridgeConnectionBody>(json!({
                "expectedConnectionRevision": 1,
                "extra": true
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<RefreshAccountBridgeModelCatalogBody>(json!({
                "expectedConnectionRevision": -1
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<AccountBridgeConnectionDisconnected>(json!({
                "connectionId": CONN_ID,
                "connector": "xai",
                "revision": 2,
                "credentialGeneration": 3,
                "localDisconnected": false,
                "remoteRevocation": "failed"
            }))
            .is_err()
        );
    }
}
