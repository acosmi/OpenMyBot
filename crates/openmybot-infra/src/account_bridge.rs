//! PostgreSQL and Vault strict authority and persisted model catalog for built-in Account Bridge
//! connections (`spec revision R486`).
//!
//! Shares the bounded eight-permit detached session pool, domain-separated per-connection advisory
//! locks, and parameterized rotation/secret/operation SQL transitions with `gateway_authority`
//! while keeping all five `public.account_bridge_*` tables strictly independent.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use openmybot_contracts::auth::{AuthContext, Role};
use openmybot_contracts::ids::{ActorId, DeploymentId, TenantId};
use openmybot_domain::vault::{SecretBytes, SecretKind, SecretPrincipal};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::time::Instant;
use tokio_postgres::Row;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::db::pool::DatabasePool;
use crate::gateway_authority::shared::{
    self, ACCOUNT_BRIDGE_LOCK_DOMAIN, ACCOUNT_BRIDGE_TABLES, AuthorityRowScope, BoundedCountWriter,
    DetachedSession, StrictStoreError,
};
use crate::vault::CredentialRecordVault;

const OPERATION_MAX: Duration = Duration::from_secs(60);

/// Maximum UTF-8 byte length of one opaque JSON-object token set (`spec revision R486`).
pub const MAX_ACCOUNT_BRIDGE_TOKEN_SET_BYTES: usize = 65_536;
/// Maximum UTF-8 byte length of the authenticated Vault plaintext envelope (header + newline +
/// opaque token set).
const MAX_VAULT_ENVELOPE_BYTES: usize = MAX_ACCOUNT_BRIDGE_TOKEN_SET_BYTES + 1_024;
/// Maximum persisted model entries accepted in one catalog refresh.
pub const MAX_ACCOUNT_BRIDGE_CATALOG_ITEMS: usize = 1_000;
/// Maximum page size for persisted model catalog reads (`PAGE_SIZE + 1` probe).
pub const MAX_ACCOUNT_BRIDGE_CATALOG_PAGE_SIZE: u32 = 101;
const MAX_MODEL_BYTES: usize = 460;
const MAX_MODEL_ID_BYTES: usize = 512;
const MAX_MODEL_NAME_BYTES: usize = 200;

pub use openmybot_contracts::account_bridge::{
    AccountBridgeConnectionState, AccountBridgeConnector, AccountBridgeLoginAttemptState,
};

/// Closed, payload-free errors for the Account Bridge PostgreSQL/Vault authority boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AccountBridgeAuthorityError {
    #[error("account_bridge_invalid_input")]
    InvalidInput,
    #[error("account_bridge_not_visible")]
    NotVisible,
    #[error("account_bridge_conflict")]
    Conflict,
    #[error("account_bridge_auth_required")]
    AuthRequired,
    #[error("account_bridge_rotation_pending")]
    RotationPending,
    #[error("account_bridge_attempt_closed")]
    AttemptClosed,
    #[error("account_bridge_unavailable")]
    Unavailable,
    #[error("account_bridge_cancelled")]
    Cancelled,
    #[error("account_bridge_timeout")]
    Timeout,
    #[error("account_bridge_commit_unknown")]
    CommitUnknown,
    #[error("account_bridge_reconciliation_required")]
    ReconciliationRequired,
    #[error("account_bridge_corrupt")]
    Corrupt,
}

impl From<StrictStoreError> for AccountBridgeAuthorityError {
    fn from(error: StrictStoreError) -> Self {
        match error {
            StrictStoreError::NotVisible => Self::NotVisible,
            StrictStoreError::Conflict => Self::Conflict,
            StrictStoreError::Unavailable => Self::Unavailable,
            StrictStoreError::Cancelled => Self::Cancelled,
            StrictStoreError::Timeout => Self::Timeout,
            StrictStoreError::ReconciliationRequired => Self::ReconciliationRequired,
            StrictStoreError::Corrupt => Self::Corrupt,
        }
    }
}

struct ZeroizingJsonKey(Zeroizing<String>);

impl PartialEq for ZeroizingJsonKey {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_str() == other.0.as_str()
    }
}

impl Eq for ZeroizingJsonKey {}

impl std::hash::Hash for ZeroizingJsonKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.as_str().hash(state);
    }
}

impl<'de> Deserialize<'de> for ZeroizingJsonKey {
    fn deserialize<D: serde::de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KeyVisitor;
        impl<'de> serde::de::Visitor<'de> for KeyVisitor {
            type Value = ZeroizingJsonKey;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object key")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(ZeroizingJsonKey(Zeroizing::new(value.to_owned())))
            }

            fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(ZeroizingJsonKey(Zeroizing::new(value)))
            }
        }
        deserializer.deserialize_string(KeyVisitor)
    }
}

struct StrictUniqueJson;

impl<'de> Deserialize<'de> for StrictUniqueJson {
    fn deserialize<D: serde::de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ValueVisitor;
        impl<'de> serde::de::Visitor<'de> for ValueVisitor {
            type Value = StrictUniqueJson;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a valid JSON value without duplicate object keys")
            }

            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(StrictUniqueJson)
            }

            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(StrictUniqueJson)
            }

            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(StrictUniqueJson)
            }

            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(StrictUniqueJson)
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictUniqueJson)
            }

            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(StrictUniqueJson)
            }

            fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
                let _zeroized = Zeroizing::new(value);
                Ok(StrictUniqueJson)
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                while seq.next_element::<StrictUniqueJson>()?.is_some() {}
                Ok(StrictUniqueJson)
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> Result<Self::Value, A::Error> {
                validate_unique_map(map).map(|()| StrictUniqueJson)
            }
        }
        deserializer.deserialize_any(ValueVisitor)
    }
}

fn validate_unique_map<'de, A: serde::de::MapAccess<'de>>(mut map: A) -> Result<(), A::Error> {
    let mut keys: HashSet<ZeroizingJsonKey> = HashSet::new();
    while let Some(key) = map.next_key::<ZeroizingJsonKey>()? {
        if !keys.insert(key) {
            return Err(serde::de::Error::custom("duplicate JSON object key"));
        }
        map.next_value::<StrictUniqueJson>()?;
    }
    Ok(())
}

struct JsonObjectValidator;

impl<'de> serde::de::Visitor<'de> for JsonObjectValidator {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object without duplicate keys")
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<(), A::Error> {
        validate_unique_map(map)
    }
}

/// Validated opaque JSON-object token set (`<= 64 KiB`) held in zeroizing memory.
///
/// The host never inspects vendor-specific keys and never renders token bytes in `Debug`.
pub struct SensitiveAccountBridgeTokens {
    json_bytes: Zeroizing<Vec<u8>>,
}

impl SensitiveAccountBridgeTokens {
    /// Validate that `raw` is a UTF-8 JSON object without duplicate keys or invalid escapes
    /// within the 64 KiB bound, keeping any validated key allocations in zeroizing memory.
    pub fn from_json_bytes(raw: &[u8]) -> Result<Self, AccountBridgeAuthorityError> {
        if raw.is_empty() || raw.len() > MAX_ACCOUNT_BRIDGE_TOKEN_SET_BYTES {
            return Err(AccountBridgeAuthorityError::InvalidInput);
        }
        let text =
            std::str::from_utf8(raw).map_err(|_| AccountBridgeAuthorityError::InvalidInput)?;
        let mut deserializer = serde_json::Deserializer::from_str(text);
        serde::de::Deserializer::deserialize_map(&mut deserializer, JsonObjectValidator)
            .map_err(|_| AccountBridgeAuthorityError::InvalidInput)?;
        deserializer
            .end()
            .map_err(|_| AccountBridgeAuthorityError::InvalidInput)?;
        Ok(Self {
            json_bytes: Zeroizing::new(raw.to_vec()),
        })
    }

    /// Borrow the validated opaque JSON object bytes.
    #[must_use]
    pub fn as_json_bytes(&self) -> &[u8] {
        self.json_bytes.as_slice()
    }

    /// Borrow the validated opaque JSON object as UTF-8 text.
    #[must_use]
    pub fn as_json_str(&self) -> &str {
        std::str::from_utf8(self.json_bytes.as_slice())
            .expect("validated JSON object bytes are valid UTF-8")
    }
}

impl fmt::Debug for SensitiveAccountBridgeTokens {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SensitiveAccountBridgeTokens([redacted])")
    }
}

/// Host-minted login attempt handle bound to one authenticated actor generation.
///
/// Deliberately neither `Clone` nor serializable: only the active attempt owner can complete it,
/// and whole-PG restore advancing `public.users.auth_generation` invalidates any pre-restore
/// attempt before commit.
pub struct CreatedBridgeLoginAttempt {
    attempt_id: Uuid,
    deployment: DeploymentId,
    tenant: TenantId,
    owner_user_id: ActorId,
    connector: AccountBridgeConnector,
    target_connection_id: Option<Uuid>,
    initiated_auth_generation: i64,
    created_at: OffsetDateTime,
    expires_at: OffsetDateTime,
}

impl CreatedBridgeLoginAttempt {
    #[must_use]
    pub const fn attempt_id(&self) -> Uuid {
        self.attempt_id
    }

    #[must_use]
    pub const fn connector(&self) -> AccountBridgeConnector {
        self.connector
    }

    #[must_use]
    pub const fn target_connection_id(&self) -> Option<Uuid> {
        self.target_connection_id
    }

    #[must_use]
    pub const fn created_at(&self) -> OffsetDateTime {
        self.created_at
    }

    #[must_use]
    pub const fn expires_at(&self) -> OffsetDateTime {
        self.expires_at
    }
}

impl fmt::Debug for CreatedBridgeLoginAttempt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CreatedBridgeLoginAttempt")
            .field("attempt_id", &self.attempt_id)
            .field("connector", &self.connector)
            .field("target_connection_id", &self.target_connection_id)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Non-secret summary of one persisted account bridge connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountBridgeConnectionSummary {
    pub id: Uuid,
    pub name: String,
    pub connector: AccountBridgeConnector,
    pub account_id: String,
    pub enabled: bool,
    pub revision: i64,
    pub credential_generation: i64,
    pub auth_generation: i64,
    pub state: AccountBridgeConnectionState,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

/// Non-secret summary of one persisted login attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountBridgeLoginAttemptSummary {
    pub id: Uuid,
    pub connector: AccountBridgeConnector,
    pub connection_id: Option<Uuid>,
    pub state: AccountBridgeLoginAttemptState,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    pub completed_at: Option<OffsetDateTime>,
    pub updated_at: OffsetDateTime,
}

/// Outcome of a durable local disconnect.
///
/// `revoke_tokens` is populated only when the connection was operable before disconnect so the
/// caller can send a single best-effort `revoke` frame after local disconnect has committed.
pub struct DisconnectLocalOutcome {
    pub connection_id: Uuid,
    pub connector: AccountBridgeConnector,
    pub revision: i64,
    pub credential_generation: i64,
    pub revoke_tokens: Option<SensitiveAccountBridgeTokens>,
}

impl fmt::Debug for DisconnectLocalOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DisconnectLocalOutcome")
            .field("connection_id", &self.connection_id)
            .field("connector", &self.connector)
            .field("revision", &self.revision)
            .field("credential_generation", &self.credential_generation)
            .field("has_revoke_tokens", &self.revoke_tokens.is_some())
            .finish()
    }
}

/// Opened Vault credentials pairing the validated opaque token set with the persisted
/// plugin-supplied refresh timestamp (`Unix seconds`).
pub struct OpenedAccountBridgeTokens {
    pub tokens: SensitiveAccountBridgeTokens,
    pub expires_at: u64,
}

impl fmt::Debug for OpenedAccountBridgeTokens {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpenedAccountBridgeTokens")
            .field("tokens", &self.tokens)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Input payload for committing a verified `login_result` against an in-flight attempt.
pub struct CompleteBridgeLogin<'a> {
    pub connection_name: &'a str,
    pub account_id: &'a str,
    pub tokens: &'a SensitiveAccountBridgeTokens,
    pub expires_at: u64,
}

/// Filter and keyset cursor for listing persisted account bridge model catalog rows.
#[derive(Clone, Copy, Debug)]
pub struct AccountBridgeCatalogQuery<'a> {
    pub connection_id: Option<Uuid>,
    pub include_retired: bool,
    pub after_model_id: Option<&'a str>,
    pub limit: u32,
}

/// Input entry for updating one connection's persisted model catalog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountBridgeCatalogInput {
    pub model: String,
    pub name: String,
}

/// Persisted model catalog entry returned from read queries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountBridgeCatalogEntry {
    pub model_id: String,
    pub connection_id: Uuid,
    pub connection_revision: i64,
    pub connector: AccountBridgeConnector,
    pub model: String,
    pub name: String,
    pub catalog_revision: i64,
    pub retired: bool,
    pub enabled: bool,
    pub refreshed_at: OffsetDateTime,
}

/// Aggregate result of persisting a model catalog refresh.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountBridgeCatalogRefreshSummary {
    pub connection_revision: i64,
    pub active_count: usize,
    pub retired_count: usize,
    pub refreshed_at: OffsetDateTime,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StoredBridgeBindingRef<'a> {
    schema_version: u8,
    connection_id: String,
    connector_id: &'a str,
    account_id: &'a str,
    credential_generation: i64,
    auth_generation: i64,
    expires_at: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StoredBridgeBinding {
    schema_version: u8,
    connection_id: String,
    connector_id: String,
    account_id: String,
    credential_generation: i64,
    auth_generation: i64,
    expires_at: u64,
}

/// Active per-connection refresh session holding the PostgreSQL session advisory lock and durable
/// `rotation_pending` operation.
///
/// Dropping this session without calling [`Self::commit_refresh`] closes the detached DB session
/// and leaves `rotation_pending` durably persisted so Runs and duplicate refreshes refuse until
/// the user re-authenticates via a fresh login attempt.
pub struct AccountBridgeRefreshSession {
    session: Arc<DetachedSession>,
    vault: CredentialRecordVault,
    audit_key: SecretBytes,
    auth: AuthContext,
    deployment: DeploymentId,
    tenant: TenantId,
    connection_id: Uuid,
    connector: AccountBridgeConnector,
    account_id: String,
    expected_revision: i64,
    auth_generation: i64,
    operation_id: Uuid,
    old_secret_id: Uuid,
    from_generation: i64,
    to_generation: i64,
    admitted: bool,
    cancel: CancellationToken,
    deadline: Instant,
}

impl AccountBridgeRefreshSession {
    #[must_use]
    pub const fn operation_id(&self) -> Uuid {
        self.operation_id
    }

    #[must_use]
    pub const fn from_generation(&self) -> i64 {
        self.from_generation
    }

    #[must_use]
    pub const fn to_generation(&self) -> i64 {
        self.to_generation
    }

    fn row_scope(&self) -> AuthorityRowScope<'_> {
        AuthorityRowScope {
            auth: &self.auth,
            deployment: &self.deployment,
            tenant: &self.tenant,
            connection_id: self.connection_id,
            expected_revision: self.expected_revision,
            auth_generation: self.auth_generation,
        }
    }

    /// Record durable send admission (`token_admitted_at`) immediately before dispatching the
    /// `refresh` frame to the plugin.
    pub async fn admit_refresh_send(&mut self) -> Result<(), AccountBridgeAuthorityError> {
        if self.admitted {
            return Err(AccountBridgeAuthorityError::ReconciliationRequired);
        }
        let session = Arc::clone(&self.session);
        let scope = self.row_scope();
        let operation_id = self.operation_id;
        let from_gen = self.from_generation;
        let to_gen = self.to_generation;
        let audit_key = self.audit_key.expose();
        let connector = self.connector;
        let account_id = self.account_id.as_str();
        let cancel = self.cancel.clone();
        let deadline = self.deadline;
        bounded_bridge_op(&session, &cancel, deadline, async {
            let mut guard = session.lock_client(&cancel, deadline).await?;
            let client = guard
                .as_mut()
                .ok_or(AccountBridgeAuthorityError::Unavailable)?;
            let tx = client
                .transaction()
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
            shared::verify_actor_tx(&tx, scope.auth, scope.auth_generation).await?;
            let conn = load_connection_for_update_tx(&tx, &scope).await?;
            if conn.connector != connector
                || conn.account_id != account_id
                || conn.state != AccountBridgeConnectionState::RotationPending
                || conn.pending_operation_id != Some(operation_id)
                || conn.revision != scope.expected_revision
                || conn.auth_generation != scope.auth_generation
                || conn.credential_generation != from_gen
                || conn.current_secret_id != Some(self.old_secret_id)
            {
                return Err(AccountBridgeAuthorityError::Conflict);
            }
            shared::admit_operation_send_tx(
                ACCOUNT_BRIDGE_TABLES,
                &tx,
                &scope,
                operation_id,
                from_gen,
                to_gen,
            )
            .await?;
            shared::append_authority_audit_tx(
                &tx,
                scope.auth,
                ACCOUNT_BRIDGE_TABLES.audit_target_kind,
                scope.connection_id,
                audit_key,
                "account_bridge_rotation_send_admitted",
            )
            .await?;
            tx.commit()
                .await
                .map_err(|_| AccountBridgeAuthorityError::CommitUnknown)
        })
        .await?;
        self.admitted = true;
        Ok(())
    }

    /// Stage, readback-verify, commit, and post-commit-verify refreshed opaque tokens and their
    /// plugin-supplied refresh timestamp (`expires_at` Unix seconds).
    pub async fn commit_refresh(
        self,
        new_tokens: &SensitiveAccountBridgeTokens,
        expires_at: u64,
    ) -> Result<AccountBridgeConnectionSummary, AccountBridgeAuthorityError> {
        if !self.admitted {
            return Err(AccountBridgeAuthorityError::ReconciliationRequired);
        }
        let scope = self.row_scope();
        let new_secret_id = Uuid::now_v7();
        let encrypted = seal_bridge_tokens(
            &self.vault,
            new_secret_id,
            &self.auth,
            self.connection_id,
            self.connector,
            &self.account_id,
            self.to_generation,
            self.auth_generation,
            new_tokens,
            expires_at,
        )?;
        let session = Arc::clone(&self.session);
        let cancel = self.cancel.clone();
        let deadline = self.deadline;

        // 1. Stage candidate secret & mark operation staged.
        bounded_bridge_op(&session, &cancel, deadline, async {
            let mut guard = session.lock_client(&cancel, deadline).await?;
            let client = guard
                .as_mut()
                .ok_or(AccountBridgeAuthorityError::Unavailable)?;
            let tx = client
                .transaction()
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
            shared::verify_actor_tx(&tx, scope.auth, scope.auth_generation).await?;
            let conn = load_connection_for_update_tx(&tx, &scope).await?;
            if conn.connector != self.connector
                || conn.account_id != self.account_id
                || conn.state != AccountBridgeConnectionState::RotationPending
                || conn.pending_operation_id != Some(self.operation_id)
                || conn.revision != self.expected_revision
                || conn.auth_generation != self.auth_generation
                || conn.credential_generation != self.from_generation
                || conn.current_secret_id != Some(self.old_secret_id)
            {
                return Err(AccountBridgeAuthorityError::Conflict);
            }
            let op =
                shared::load_operation_tx(ACCOUNT_BRIDGE_TABLES, &tx, &scope, self.operation_id)
                    .await?;
            if op.state != "pending"
                || op.from_generation != self.from_generation
                || op.to_generation != self.to_generation
                || op.candidate_secret_id.is_some()
                || op.token_admitted_at.is_none()
            {
                return Err(AccountBridgeAuthorityError::ReconciliationRequired);
            }
            let now: OffsetDateTime = tx
                .query_one("SELECT clock_timestamp()", &[])
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?
                .try_get(0)
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            shared::stage_candidate_secret_tx(
                ACCOUNT_BRIDGE_TABLES,
                &tx,
                &scope,
                self.operation_id,
                new_secret_id,
                self.from_generation,
                self.to_generation,
                &encrypted,
                now,
            )
            .await?;
            shared::append_authority_audit_tx(
                &tx,
                scope.auth,
                ACCOUNT_BRIDGE_TABLES.audit_target_kind,
                self.connection_id,
                self.audit_key.expose(),
                "account_bridge_rotation_staged",
            )
            .await?;
            tx.commit()
                .await
                .map_err(|_| AccountBridgeAuthorityError::CommitUnknown)
        })
        .await?;

        // 2. Readback staged secret before finalizing CAS.
        session.begin(&cancel, deadline).await?;
        let staged_readback = async {
            let op = shared::load_operation_row(
                ACCOUNT_BRIDGE_TABLES,
                &session,
                &scope,
                self.operation_id,
                false,
                &cancel,
                deadline,
            )
            .await?;
            if op.state != "staged"
                || op.candidate_secret_id != Some(new_secret_id)
                || op.from_generation != self.from_generation
                || op.to_generation != self.to_generation
                || op.token_admitted_at.is_none()
            {
                return Err(AccountBridgeAuthorityError::ReconciliationRequired);
            }
            shared::load_secret_ciphertext(
                ACCOUNT_BRIDGE_TABLES,
                &session,
                &scope,
                new_secret_id,
                self.to_generation,
                &cancel,
                deadline,
            )
            .await
            .map_err(AccountBridgeAuthorityError::from)
        }
        .await;
        let rollback = session.rollback(&cancel, deadline).await;
        let stored_staged = match (staged_readback, rollback) {
            (Ok(ciphertext), Ok(())) => ciphertext,
            _ => return Err(AccountBridgeAuthorityError::ReconciliationRequired),
        };
        let opened_staged = open_bridge_tokens(
            &self.vault,
            new_secret_id,
            &stored_staged,
            &self.auth,
            self.connection_id,
            self.connector,
            &self.account_id,
            self.to_generation,
            self.auth_generation,
        )?;
        if opened_staged.tokens.as_json_bytes() != new_tokens.as_json_bytes()
            || opened_staged.expires_at != expires_at
        {
            return Err(AccountBridgeAuthorityError::Corrupt);
        }
        drop(opened_staged);

        // 3. Finalize rotation: operation committed, connection ready, old secret retired, audit.
        bounded_bridge_op(&session, &cancel, deadline, async {
            let mut guard = session.lock_client(&cancel, deadline).await?;
            let client = guard
                .as_mut()
                .ok_or(AccountBridgeAuthorityError::Unavailable)?;
            let tx = client
                .transaction()
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
            shared::verify_actor_tx(&tx, scope.auth, scope.auth_generation).await?;
            let conn = load_connection_for_update_tx(&tx, &scope).await?;
            if conn.connector != self.connector
                || conn.account_id != self.account_id
                || conn.state != AccountBridgeConnectionState::RotationPending
                || conn.pending_operation_id != Some(self.operation_id)
                || conn.revision != self.expected_revision
                || conn.auth_generation != self.auth_generation
                || conn.credential_generation != self.from_generation
                || conn.current_secret_id != Some(self.old_secret_id)
            {
                return Err(AccountBridgeAuthorityError::Conflict);
            }
            let op =
                shared::load_operation_tx(ACCOUNT_BRIDGE_TABLES, &tx, &scope, self.operation_id)
                    .await?;
            if op.state != "staged"
                || op.candidate_secret_id != Some(new_secret_id)
                || op.from_generation != self.from_generation
                || op.to_generation != self.to_generation
                || op.token_admitted_at.is_none()
            {
                return Err(AccountBridgeAuthorityError::ReconciliationRequired);
            }
            let now: OffsetDateTime = tx
                .query_one("SELECT clock_timestamp()", &[])
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?
                .try_get(0)
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            shared::finalize_rotation_tx(
                ACCOUNT_BRIDGE_TABLES,
                &tx,
                &scope,
                self.operation_id,
                self.old_secret_id,
                new_secret_id,
                self.from_generation,
                self.to_generation,
                now,
            )
            .await?;
            shared::append_authority_audit_tx(
                &tx,
                scope.auth,
                ACCOUNT_BRIDGE_TABLES.audit_target_kind,
                self.connection_id,
                self.audit_key.expose(),
                "account_bridge_rotation_committed",
            )
            .await?;
            tx.commit()
                .await
                .map_err(|_| AccountBridgeAuthorityError::CommitUnknown)
        })
        .await?;

        // 4. Post-commit readback verification.
        session.begin(&cancel, deadline).await?;
        let final_readback = async {
            session.verify_actor(&self.auth, &cancel, deadline, true).await?;
            let row = session
                .query_opt(
                    "SELECT id,name,connector_id,account_id,enabled,revision,credential_generation,\
                     auth_generation,state,current_secret_id,pending_operation_id,created_at,updated_at \
                     FROM public.account_bridge_connections \
                     WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
                       AND enabled AND deleted_at IS NULL FOR SHARE",
                    &[
                        &self.connection_id,
                        &self.deployment.as_str(),
                        &self.tenant.as_str(),
                        &self.auth.actor().as_str(),
                    ],
                    &cancel,
                    deadline,
                )
                .await?
                .ok_or(AccountBridgeAuthorityError::CommitUnknown)?;
            let summary = decode_connection_summary(&row)?;
            let current_secret_id: Option<Uuid> = row
                .try_get("current_secret_id")
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            let pending_op: Option<Uuid> = row
                .try_get("pending_operation_id")
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            if summary.state != AccountBridgeConnectionState::Ready
                || summary.credential_generation != self.to_generation
                || summary.revision != self.expected_revision
                || summary.auth_generation != self.auth_generation
                || current_secret_id != Some(new_secret_id)
                || pending_op.is_some()
            {
                return Err(AccountBridgeAuthorityError::CommitUnknown);
            }
            let ciphertext = shared::load_secret_ciphertext(
                ACCOUNT_BRIDGE_TABLES,
                &session,
                &scope,
                new_secret_id,
                self.to_generation,
                &cancel,
                deadline,
            )
            .await?;
            Ok::<_, AccountBridgeAuthorityError>((summary, ciphertext))
        }
        .await;
        let rollback = session.rollback(&cancel, deadline).await;
        session.schedule_close();
        let (summary, ciphertext) = match (final_readback, rollback) {
            (Ok(value), Ok(())) => value,
            _ => return Err(AccountBridgeAuthorityError::CommitUnknown),
        };
        let verified = open_bridge_tokens(
            &self.vault,
            new_secret_id,
            &ciphertext,
            &self.auth,
            self.connection_id,
            self.connector,
            &self.account_id,
            self.to_generation,
            self.auth_generation,
        )?;
        if verified.tokens.as_json_bytes() != new_tokens.as_json_bytes()
            || verified.expires_at != expires_at
        {
            return Err(AccountBridgeAuthorityError::CommitUnknown);
        }
        Ok(summary)
    }
}

impl Drop for AccountBridgeRefreshSession {
    fn drop(&mut self) {
        self.session.schedule_close();
    }
}

impl fmt::Debug for AccountBridgeRefreshSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AccountBridgeRefreshSession")
            .field("connection_id", &self.connection_id)
            .field("operation_id", &self.operation_id)
            .field("from_generation", &self.from_generation)
            .field("to_generation", &self.to_generation)
            .field("admitted", &self.admitted)
            .finish()
    }
}

/// PostgreSQL + Vault authority store for built-in Account Bridge connections, login attempts,
/// strict refresh rotations, local disconnect, and persisted model catalogs.
pub struct PostgresAccountBridgeStore {
    pool: DatabasePool,
    vault: CredentialRecordVault,
    deployment: DeploymentId,
    tenant: TenantId,
    audit_key: SecretBytes,
}

impl PostgresAccountBridgeStore {
    /// Validate scope and key invariants once at construction.
    pub fn new(
        pool: DatabasePool,
        vault: CredentialRecordVault,
        deployment: DeploymentId,
        tenant: TenantId,
        audit_key: SecretBytes,
    ) -> Result<Self, AccountBridgeAuthorityError> {
        if deployment.as_str().is_empty()
            || tenant.as_str().is_empty()
            || audit_key.expose().len() < 32
            || !vault.matches_tenant(&tenant)
        {
            return Err(AccountBridgeAuthorityError::InvalidInput);
        }
        Ok(Self {
            pool,
            vault,
            deployment,
            tenant,
            audit_key,
        })
    }

    fn check_auth(&self, auth: &AuthContext) -> Result<i64, AccountBridgeAuthorityError> {
        if auth.deployment() != &self.deployment
            || auth.tenant() != &self.tenant
            || !(auth.has_role(Role::User) || auth.has_role(Role::Admin))
        {
            return Err(AccountBridgeAuthorityError::NotVisible);
        }
        i64::try_from(auth.auth_generation().get())
            .map_err(|_| AccountBridgeAuthorityError::NotVisible)
    }

    fn clamp_deadline(deadline: Instant) -> Result<Instant, AccountBridgeAuthorityError> {
        let now = Instant::now();
        if deadline <= now {
            return Err(AccountBridgeAuthorityError::Timeout);
        }
        Ok(deadline.min(now + OPERATION_MAX))
    }

    /// Persist a new login attempt (`expires_at = created_at + interval '10 minutes'`) before
    /// sending `login_start` to the plugin.
    pub async fn begin_login_attempt(
        &self,
        auth: &AuthContext,
        connector: AccountBridgeConnector,
        target_connection_id: Option<Uuid>,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<CreatedBridgeLoginAttempt, AccountBridgeAuthorityError> {
        let auth_generation = self.check_auth(auth)?;
        let deadline = Self::clamp_deadline(deadline)?;
        let attempt_id = Uuid::now_v7();
        let session = DetachedSession::acquire(&self.pool, cancel, deadline).await?;
        let outcome = bounded_bridge_op(&session, cancel, deadline, async {
            let mut guard = session.lock_client(cancel, deadline).await?;
            let client = guard
                .as_mut()
                .ok_or(AccountBridgeAuthorityError::Unavailable)?;
            let tx = client
                .transaction()
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
            shared::verify_actor_tx(&tx, auth, auth_generation).await?;
            if let Some(cid) = target_connection_id {
                let row = tx
                    .query_opt(
                        "SELECT connector_id FROM public.account_bridge_connections \
                         WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
                           AND deleted_at IS NULL FOR SHARE",
                        &[
                            &cid,
                            &self.deployment.as_str(),
                            &self.tenant.as_str(),
                            &auth.actor().as_str(),
                        ],
                    )
                    .await
                    .map_err(|_| AccountBridgeAuthorityError::Unavailable)?
                    .ok_or(AccountBridgeAuthorityError::NotVisible)?;
                let existing_connector: String = row
                    .try_get("connector_id")
                    .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
                if existing_connector != connector.as_str() {
                    return Err(AccountBridgeAuthorityError::Conflict);
                }
            }
            let times = tx
                .query_one(
                    "WITH t AS (SELECT clock_timestamp() AS now) \
                     SELECT now, now + interval '10 minutes' AS expires_at FROM t",
                    &[],
                )
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
            let now: OffsetDateTime = times
                .try_get("now")
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            let expires_at: OffsetDateTime = times
                .try_get("expires_at")
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            tx.execute(
                "UPDATE public.account_bridge_login_attempts \
                 SET state='expired',completed_at=coalesce(completed_at,$4),updated_at=$4 \
                 WHERE deployment_id=$1 AND tenant_id=$2 AND owner_user_id=$3 \
                   AND state='pending' AND expires_at<=$4",
                &[
                    &self.deployment.as_str(),
                    &self.tenant.as_str(),
                    &auth.actor().as_str(),
                    &now,
                ],
            )
            .await
            .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
            tx.execute(
                "INSERT INTO public.account_bridge_login_attempts(\
                    id,deployment_id,tenant_id,owner_user_id,connector_id,connection_id,\
                    state,created_at,expires_at,completed_at,updated_at\
                 ) VALUES($1,$2,$3,$4,$5,$6,'pending',$7,$8,NULL,$7)",
                &[
                    &attempt_id,
                    &self.deployment.as_str(),
                    &self.tenant.as_str(),
                    &auth.actor().as_str(),
                    &connector.as_str(),
                    &target_connection_id,
                    &now,
                    &expires_at,
                ],
            )
            .await
            .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
            shared::append_authority_audit_tx(
                &tx,
                auth,
                "account_bridge_login_attempt",
                attempt_id,
                self.audit_key.expose(),
                "account_bridge_login_started",
            )
            .await?;
            tx.commit()
                .await
                .map_err(|_| AccountBridgeAuthorityError::CommitUnknown)?;
            Ok(CreatedBridgeLoginAttempt {
                attempt_id,
                deployment: self.deployment.clone(),
                tenant: self.tenant.clone(),
                owner_user_id: auth.actor().clone(),
                connector,
                target_connection_id,
                initiated_auth_generation: auth_generation,
                created_at: now,
                expires_at,
            })
        })
        .await;
        session.schedule_close();
        outcome
    }

    /// Transition one pending login attempt to `cancelled`.
    pub async fn cancel_login_attempt(
        &self,
        auth: &AuthContext,
        attempt_id: Uuid,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<(), AccountBridgeAuthorityError> {
        self.terminate_login_attempt(
            auth,
            attempt_id,
            "cancelled",
            "account_bridge_login_cancelled",
            cancel,
            deadline,
        )
        .await
    }

    /// Transition one pending login attempt to `failed`.
    pub async fn fail_login_attempt(
        &self,
        auth: &AuthContext,
        attempt_id: Uuid,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<(), AccountBridgeAuthorityError> {
        self.terminate_login_attempt(
            auth,
            attempt_id,
            "failed",
            "account_bridge_login_failed",
            cancel,
            deadline,
        )
        .await
    }

    /// Atomically transition one pending login attempt to `expired` when `clock_timestamp() >= expires_at`.
    pub async fn expire_login_attempt(
        &self,
        auth: &AuthContext,
        attempt_id: Uuid,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<bool, AccountBridgeAuthorityError> {
        let auth_generation = self.check_auth(auth)?;
        let deadline = Self::clamp_deadline(deadline)?;
        let session = DetachedSession::acquire(&self.pool, cancel, deadline).await?;
        let outcome = bounded_bridge_op(&session, cancel, deadline, async {
            let mut guard = session.lock_client(cancel, deadline).await?;
            let client = guard
                .as_mut()
                .ok_or(AccountBridgeAuthorityError::Unavailable)?;
            let tx = client
                .transaction()
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
            shared::verify_actor_tx(&tx, auth, auth_generation).await?;
            let row = tx
                .query_opt(
                    "SELECT state, expires_at FROM public.account_bridge_login_attempts \
                     WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
                     FOR UPDATE",
                    &[
                        &attempt_id,
                        &self.deployment.as_str(),
                        &self.tenant.as_str(),
                        &auth.actor().as_str(),
                    ],
                )
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?
                .ok_or(AccountBridgeAuthorityError::NotVisible)?;
            let state: String = row
                .try_get("state")
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            let expires_at: OffsetDateTime = row
                .try_get("expires_at")
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            if state != "pending" {
                return Ok(false);
            }
            let now: OffsetDateTime = tx
                .query_one("SELECT clock_timestamp()", &[])
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?
                .try_get(0)
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            if now < expires_at {
                return Ok(false);
            }
            let affected = tx
                .execute(
                    "UPDATE public.account_bridge_login_attempts \
                     SET state='expired',completed_at=coalesce(completed_at,$5),updated_at=$5 \
                     WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
                       AND state='pending' AND expires_at<=$5",
                    &[
                        &attempt_id,
                        &self.deployment.as_str(),
                        &self.tenant.as_str(),
                        &auth.actor().as_str(),
                        &now,
                    ],
                )
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
            if affected == 1 {
                shared::append_authority_audit_tx(
                    &tx,
                    auth,
                    "account_bridge_login_attempt",
                    attempt_id,
                    self.audit_key.expose(),
                    "account_bridge_login_expired",
                )
                .await?;
            }
            tx.commit()
                .await
                .map_err(|_| AccountBridgeAuthorityError::CommitUnknown)?;
            Ok(affected == 1)
        })
        .await;
        session.schedule_close();
        outcome
    }

    async fn terminate_login_attempt(
        &self,
        auth: &AuthContext,
        attempt_id: Uuid,
        terminal_state: &'static str,
        audit_change: &'static str,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<(), AccountBridgeAuthorityError> {
        let auth_generation = self.check_auth(auth)?;
        let deadline = Self::clamp_deadline(deadline)?;
        let session = DetachedSession::acquire(&self.pool, cancel, deadline).await?;
        let outcome = bounded_bridge_op(&session, cancel, deadline, async {
            let mut guard = session.lock_client(cancel, deadline).await?;
            let client = guard
                .as_mut()
                .ok_or(AccountBridgeAuthorityError::Unavailable)?;
            let tx = client
                .transaction()
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
            shared::verify_actor_tx(&tx, auth, auth_generation).await?;
            let row = tx
                .query_opt(
                    "SELECT state FROM public.account_bridge_login_attempts \
                     WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
                     FOR UPDATE",
                    &[
                        &attempt_id,
                        &self.deployment.as_str(),
                        &self.tenant.as_str(),
                        &auth.actor().as_str(),
                    ],
                )
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?
                .ok_or(AccountBridgeAuthorityError::NotVisible)?;
            let state: String = row
                .try_get("state")
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            if state != "pending" {
                return Err(AccountBridgeAuthorityError::AttemptClosed);
            }
            let now: OffsetDateTime = tx
                .query_one("SELECT clock_timestamp()", &[])
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?
                .try_get(0)
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            let affected = tx
                .execute(
                    "UPDATE public.account_bridge_login_attempts \
                     SET state=$5,completed_at=$6,updated_at=$6 \
                     WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
                       AND state='pending'",
                    &[
                        &attempt_id,
                        &self.deployment.as_str(),
                        &self.tenant.as_str(),
                        &auth.actor().as_str(),
                        &terminal_state,
                        &now,
                    ],
                )
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
            if affected != 1 {
                return Err(AccountBridgeAuthorityError::AttemptClosed);
            }
            shared::append_authority_audit_tx(
                &tx,
                auth,
                "account_bridge_login_attempt",
                attempt_id,
                self.audit_key.expose(),
                audit_change,
            )
            .await?;
            tx.commit()
                .await
                .map_err(|_| AccountBridgeAuthorityError::CommitUnknown)
        })
        .await;
        session.schedule_close();
        outcome
    }

    /// Read one non-secret login attempt summary owned by `auth`.
    pub async fn get_login_attempt(
        &self,
        auth: &AuthContext,
        attempt_id: Uuid,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<AccountBridgeLoginAttemptSummary, AccountBridgeAuthorityError> {
        let _auth_generation = self.check_auth(auth)?;
        let deadline = Self::clamp_deadline(deadline)?;
        let session = DetachedSession::acquire(&self.pool, cancel, deadline).await?;
        let outcome = async {
            session.begin(cancel, deadline).await?;
            let read = async {
                session.verify_actor(auth, cancel, deadline, true).await?;
                let row = session
                    .query_opt(
                        "SELECT id,connector_id,connection_id,state,created_at,expires_at,completed_at,updated_at \
                         FROM public.account_bridge_login_attempts \
                         WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
                         FOR SHARE",
                        &[
                            &attempt_id,
                            &self.deployment.as_str(),
                            &self.tenant.as_str(),
                            &auth.actor().as_str(),
                        ],
                        cancel,
                        deadline,
                    )
                    .await?
                    .ok_or(AccountBridgeAuthorityError::NotVisible)?;
                decode_attempt_summary(&row)
            }
            .await;
            let rollback = session.rollback(cancel, deadline).await;
            match (read, rollback) {
                (Ok(summary), Ok(())) => Ok(summary),
                (Err(err), _) => Err(err),
                (Ok(_), Err(err)) => Err(err.into()),
            }
        }
        .await;
        session.schedule_close();
        outcome
    }

    /// Commit `login_result` for an in-flight attempt, persisting opaque tokens exclusively in
    /// Vault, updating or creating the connection, and verifying post-commit binding readback.
    ///
    /// Rejects late callbacks after cancel/failure/10-minute expiry (`AttemptClosed`) and rejects
    /// pre-restore attempts whose `initiated_auth_generation` no longer matches `public.users`.
    pub async fn complete_login_attempt(
        &self,
        auth: &AuthContext,
        attempt: CreatedBridgeLoginAttempt,
        completion: CompleteBridgeLogin<'_>,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<AccountBridgeConnectionSummary, AccountBridgeAuthorityError> {
        let CompleteBridgeLogin {
            connection_name,
            account_id,
            tokens,
            expires_at,
        } = completion;
        let current_auth_generation = self.check_auth(auth)?;
        if attempt.deployment != self.deployment
            || attempt.tenant != self.tenant
            || &attempt.owner_user_id != auth.actor()
        {
            return Err(AccountBridgeAuthorityError::NotVisible);
        }
        if attempt.initiated_auth_generation != current_auth_generation {
            return Err(AccountBridgeAuthorityError::AuthRequired);
        }
        if !bounded_text(connection_name, 100) || !bounded_text(account_id, 256) {
            return Err(AccountBridgeAuthorityError::InvalidInput);
        }
        let deadline = Self::clamp_deadline(deadline)?;
        let session = DetachedSession::acquire(&self.pool, cancel, deadline).await?;
        if let Some(target_cid) = attempt.target_connection_id {
            session
                .advisory_lock(
                    shared::advisory_key(ACCOUNT_BRIDGE_LOCK_DOMAIN, target_cid),
                    cancel,
                    deadline,
                )
                .await?;
        }
        let committed = bounded_bridge_op(&session, cancel, deadline, async {
            let mut guard = session.lock_client(cancel, deadline).await?;
            let client = guard
                .as_mut()
                .ok_or(AccountBridgeAuthorityError::Unavailable)?;
            let tx = client
                .transaction()
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
            shared::verify_actor_tx(&tx, auth, current_auth_generation).await?;
            let now: OffsetDateTime = tx
                .query_one("SELECT clock_timestamp()", &[])
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?
                .try_get(0)
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            let attempt_row = tx
                .query_opt(
                    "SELECT connector_id,connection_id,state,expires_at \
                     FROM public.account_bridge_login_attempts \
                     WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
                     FOR UPDATE",
                    &[
                        &attempt.attempt_id,
                        &self.deployment.as_str(),
                        &self.tenant.as_str(),
                        &auth.actor().as_str(),
                    ],
                )
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?
                .ok_or(AccountBridgeAuthorityError::NotVisible)?;
            let db_connector: String = attempt_row
                .try_get("connector_id")
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            let db_conn_id: Option<Uuid> = attempt_row
                .try_get("connection_id")
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            let db_state: String = attempt_row
                .try_get("state")
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            let db_expires_at: OffsetDateTime = attempt_row
                .try_get("expires_at")
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            if db_connector != attempt.connector.as_str()
                || db_conn_id != attempt.target_connection_id
            {
                return Err(AccountBridgeAuthorityError::Corrupt);
            }
            if db_state != "pending" {
                return Err(AccountBridgeAuthorityError::AttemptClosed);
            }
            if now >= db_expires_at {
                tx.execute(
                    "UPDATE public.account_bridge_login_attempts \
                     SET state='expired',completed_at=$5,updated_at=$5 \
                     WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
                       AND state='pending'",
                    &[
                        &attempt.attempt_id,
                        &self.deployment.as_str(),
                        &self.tenant.as_str(),
                        &auth.actor().as_str(),
                        &now,
                    ],
                )
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
                tx.commit()
                    .await
                    .map_err(|_| AccountBridgeAuthorityError::CommitUnknown)?;
                return Err(AccountBridgeAuthorityError::AttemptClosed);
            }

            let secret_id = Uuid::now_v7();
            let (connection_id, expected_revision, credential_generation, audit_change) =
                if let Some(cid) = attempt.target_connection_id {
                    let row = tx
                        .query_opt(
                            "SELECT connector_id,account_id,revision,credential_generation \
                             FROM public.account_bridge_connections \
                             WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
                               AND deleted_at IS NULL FOR UPDATE",
                            &[
                                &cid,
                                &self.deployment.as_str(),
                                &self.tenant.as_str(),
                                &auth.actor().as_str(),
                            ],
                        )
                        .await
                        .map_err(|_| AccountBridgeAuthorityError::Unavailable)?
                        .ok_or(AccountBridgeAuthorityError::Conflict)?;
                    let existing_connector: String = row
                        .try_get("connector_id")
                        .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
                    let existing_account_id: String = row
                        .try_get("account_id")
                        .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
                    let existing_revision: i64 = row
                        .try_get("revision")
                        .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
                    if existing_connector != attempt.connector.as_str() {
                        return Err(AccountBridgeAuthorityError::Conflict);
                    }
                    let next_revision = if existing_account_id == account_id {
                        existing_revision
                    } else {
                        existing_revision
                            .checked_add(1)
                            .ok_or(AccountBridgeAuthorityError::Conflict)?
                    };
                    let next_generation: i64 = tx
                        .query_one(
                            "SELECT GREATEST(\
                                 c.credential_generation,\
                                 coalesce((SELECT max(s.credential_generation) FROM public.account_bridge_secrets s WHERE s.connection_id=c.id),0),\
                                 coalesce((SELECT max(o.to_generation) FROM public.account_bridge_operations o WHERE o.connection_id=c.id),0)\
                             ) + 1 \
                             FROM public.account_bridge_connections c WHERE c.id=$1",
                            &[&cid],
                        )
                        .await
                        .map_err(|_| AccountBridgeAuthorityError::Unavailable)?
                        .try_get(0)
                        .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
                    shared::clear_pending_operations_and_retire_secrets_tx(
                        ACCOUNT_BRIDGE_TABLES,
                        &tx,
                        cid,
                        &self.deployment,
                        &self.tenant,
                        auth,
                        now,
                    )
                    .await?;
                    let encrypted = seal_bridge_tokens(
                        &self.vault,
                        secret_id,
                        auth,
                        cid,
                        attempt.connector,
                        account_id,
                        next_generation,
                        current_auth_generation,
                        tokens,
                        expires_at,
                    )?;
                    tx.execute(
                        "INSERT INTO public.account_bridge_secrets(\
                            id,connection_id,deployment_id,tenant_id,owner_user_id,\
                            credential_generation,encrypted_value,created_at\
                         ) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
                        &[
                            &secret_id,
                            &cid,
                            &self.deployment.as_str(),
                            &self.tenant.as_str(),
                            &auth.actor().as_str(),
                            &next_generation,
                            &encrypted,
                            &now,
                        ],
                    )
                    .await
                    .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
                    let affected = tx
                        .execute(
                            "UPDATE public.account_bridge_connections \
                             SET name=$2,account_id=$3,enabled=true,revision=$4,\
                                 credential_generation=$5,auth_generation=$6,\
                                 state='ready',current_secret_id=$7,pending_operation_id=NULL,\
                                 updated_at=$8 \
                             WHERE id=$1 AND deployment_id=$9 AND tenant_id=$10 AND owner_user_id=$11 \
                               AND deleted_at IS NULL",
                            &[
                                &cid,
                                &connection_name,
                                &account_id,
                                &next_revision,
                                &next_generation,
                                &current_auth_generation,
                                &secret_id,
                                &now,
                                &self.deployment.as_str(),
                                &self.tenant.as_str(),
                                &auth.actor().as_str(),
                            ],
                        )
                        .await
                        .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
                    if affected != 1 {
                        return Err(AccountBridgeAuthorityError::Conflict);
                    }
                    (
                        cid,
                        next_revision,
                        next_generation,
                        "account_bridge_connection_reauthenticated",
                    )
                } else {
                    let cid = Uuid::now_v7();
                    let encrypted = seal_bridge_tokens(
                        &self.vault,
                        secret_id,
                        auth,
                        cid,
                        attempt.connector,
                        account_id,
                        1,
                        current_auth_generation,
                        tokens,
                        expires_at,
                    )?;
                    tx.execute(
                        "INSERT INTO public.account_bridge_connections(\
                            id,deployment_id,tenant_id,owner_user_id,name,connector_id,account_id,\
                            enabled,revision,credential_generation,auth_generation,state,\
                            current_secret_id,pending_operation_id,created_at,updated_at\
                         ) VALUES($1,$2,$3,$4,$5,$6,$7,true,1,1,$8,'ready',$9,NULL,$10,$10)",
                        &[
                            &cid,
                            &self.deployment.as_str(),
                            &self.tenant.as_str(),
                            &auth.actor().as_str(),
                            &connection_name,
                            &attempt.connector.as_str(),
                            &account_id,
                            &current_auth_generation,
                            &secret_id,
                            &now,
                        ],
                    )
                    .await
                    .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
                    tx.execute(
                        "INSERT INTO public.account_bridge_secrets(\
                            id,connection_id,deployment_id,tenant_id,owner_user_id,\
                            credential_generation,encrypted_value,created_at\
                         ) VALUES($1,$2,$3,$4,$5,1,$6,$7)",
                        &[
                            &secret_id,
                            &cid,
                            &self.deployment.as_str(),
                            &self.tenant.as_str(),
                            &auth.actor().as_str(),
                            &encrypted,
                            &now,
                        ],
                    )
                    .await
                    .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
                    (cid, 1_i64, 1_i64, "account_bridge_connection_enrolled")
                };

            let affected = tx
                .execute(
                    "UPDATE public.account_bridge_login_attempts \
                     SET state='completed',connection_id=$5,completed_at=$6,updated_at=$6 \
                     WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
                       AND state='pending'",
                    &[
                        &attempt.attempt_id,
                        &self.deployment.as_str(),
                        &self.tenant.as_str(),
                        &auth.actor().as_str(),
                        &connection_id,
                        &now,
                    ],
                )
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
            if affected != 1 {
                return Err(AccountBridgeAuthorityError::AttemptClosed);
            }
            shared::append_authority_audit_tx(
                &tx,
                auth,
                ACCOUNT_BRIDGE_TABLES.audit_target_kind,
                connection_id,
                self.audit_key.expose(),
                audit_change,
            )
            .await?;
            tx.commit()
                .await
                .map_err(|_| AccountBridgeAuthorityError::CommitUnknown)?;
            Ok((
                connection_id,
                secret_id,
                expected_revision,
                credential_generation,
            ))
        })
        .await;
        session.schedule_close();
        let (connection_id, secret_id, expected_revision, credential_generation) = committed?;

        // Mandatory post-commit binding readback on a fresh detached session.
        let verify = DetachedSession::acquire(&self.pool, cancel, deadline).await?;
        let verified = async {
            verify.begin(cancel, deadline).await?;
            let readback = async {
                verify.verify_actor(auth, cancel, deadline, true).await?;
                let row = verify
                    .query_opt(
                        "SELECT id,name,connector_id,account_id,enabled,revision,credential_generation,\
                         auth_generation,state,current_secret_id,pending_operation_id,created_at,updated_at \
                         FROM public.account_bridge_connections \
                         WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
                           AND enabled AND deleted_at IS NULL FOR SHARE",
                        &[
                            &connection_id,
                            &self.deployment.as_str(),
                            &self.tenant.as_str(),
                            &auth.actor().as_str(),
                        ],
                        cancel,
                        deadline,
                    )
                    .await?
                    .ok_or(AccountBridgeAuthorityError::CommitUnknown)?;
                let summary = decode_connection_summary(&row)?;
                let current_secret_id: Option<Uuid> = row
                    .try_get("current_secret_id")
                    .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
                let pending_op: Option<Uuid> = row
                    .try_get("pending_operation_id")
                    .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
                if summary.state != AccountBridgeConnectionState::Ready
                    || summary.connector != attempt.connector
                    || summary.account_id != account_id
                    || summary.name != connection_name
                    || summary.revision != expected_revision
                    || summary.credential_generation != credential_generation
                    || summary.auth_generation != current_auth_generation
                    || current_secret_id != Some(secret_id)
                    || pending_op.is_some()
                {
                    return Err(AccountBridgeAuthorityError::CommitUnknown);
                }
                let scope = AuthorityRowScope {
                    auth,
                    deployment: &self.deployment,
                    tenant: &self.tenant,
                    connection_id,
                    expected_revision,
                    auth_generation: current_auth_generation,
                };
                let ciphertext = shared::load_secret_ciphertext(
                    ACCOUNT_BRIDGE_TABLES,
                    &verify,
                    &scope,
                    secret_id,
                    credential_generation,
                    cancel,
                    deadline,
                )
                .await?;
                Ok::<_, AccountBridgeAuthorityError>((summary, ciphertext))
            }
            .await;
            let rollback = verify.rollback(cancel, deadline).await;
            match (readback, rollback) {
                (Ok(pair), Ok(())) => Ok(pair),
                _ => Err(AccountBridgeAuthorityError::CommitUnknown),
            }
        }
        .await;
        verify.schedule_close();
        let (summary, ciphertext) = verified?;
        let opened = open_bridge_tokens(
            &self.vault,
            secret_id,
            &ciphertext,
            auth,
            connection_id,
            attempt.connector,
            account_id,
            credential_generation,
            current_auth_generation,
        )?;
        if opened.tokens.as_json_bytes() != tokens.as_json_bytes()
            || opened.expires_at != expires_at
        {
            return Err(AccountBridgeAuthorityError::CommitUnknown);
        }
        Ok(summary)
    }

    /// Verify actor currency, connection operability, and `auth_generation` alignment, then open
    /// the current Vault token set for `credential_load` before Run start.
    ///
    /// Refuses post-restore or invalidated connections with [`AccountBridgeAuthorityError::AuthRequired`]
    /// and unresolved refreshes with [`AccountBridgeAuthorityError::RotationPending`].
    pub async fn load_ready_credentials(
        &self,
        auth: &AuthContext,
        connection_id: Uuid,
        expected_revision: Option<i64>,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<
        (AccountBridgeConnectionSummary, OpenedAccountBridgeTokens),
        AccountBridgeAuthorityError,
    > {
        let current_auth_generation = self.check_auth(auth)?;
        if expected_revision.is_some_and(|rev| rev <= 0) {
            return Err(AccountBridgeAuthorityError::InvalidInput);
        }
        let deadline = Self::clamp_deadline(deadline)?;
        let session = DetachedSession::acquire(&self.pool, cancel, deadline).await?;
        let loaded = async {
            session.begin(cancel, deadline).await?;
            let read = async {
                session.verify_actor(auth, cancel, deadline, true).await?;
                let row = session
                    .query_opt(
                        "SELECT id,name,connector_id,account_id,enabled,revision,credential_generation,\
                         auth_generation,state,current_secret_id,pending_operation_id,created_at,updated_at \
                         FROM public.account_bridge_connections \
                         WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
                           AND enabled AND deleted_at IS NULL FOR SHARE",
                        &[
                            &connection_id,
                            &self.deployment.as_str(),
                            &self.tenant.as_str(),
                            &auth.actor().as_str(),
                        ],
                        cancel,
                        deadline,
                    )
                    .await?
                    .ok_or(AccountBridgeAuthorityError::NotVisible)?;
                let summary = decode_connection_summary(&row)?;
                let current_secret_id: Option<Uuid> = row
                    .try_get("current_secret_id")
                    .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
                let pending_op: Option<Uuid> = row
                    .try_get("pending_operation_id")
                    .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
                if summary.auth_generation != current_auth_generation
                    || summary.state == AccountBridgeConnectionState::AuthRequired
                {
                    return Err(AccountBridgeAuthorityError::AuthRequired);
                }
                match summary.state {
                    AccountBridgeConnectionState::Ready => {}
                    AccountBridgeConnectionState::RotationPending => {
                        return Err(AccountBridgeAuthorityError::RotationPending);
                    }
                    AccountBridgeConnectionState::Missing => {
                        return Err(AccountBridgeAuthorityError::Conflict);
                    }
                    AccountBridgeConnectionState::AuthRequired => {
                        return Err(AccountBridgeAuthorityError::AuthRequired);
                    }
                }
                if expected_revision.is_some_and(|rev| rev != summary.revision) {
                    return Err(AccountBridgeAuthorityError::Conflict);
                }
                if pending_op.is_some() {
                    return Err(AccountBridgeAuthorityError::Corrupt);
                }
                let secret_id = current_secret_id.ok_or(AccountBridgeAuthorityError::Corrupt)?;
                let scope = AuthorityRowScope {
                    auth,
                    deployment: &self.deployment,
                    tenant: &self.tenant,
                    connection_id,
                    expected_revision: summary.revision,
                    auth_generation: current_auth_generation,
                };
                let ciphertext = shared::load_secret_ciphertext(
                    ACCOUNT_BRIDGE_TABLES,
                    &session,
                    &scope,
                    secret_id,
                    summary.credential_generation,
                    cancel,
                    deadline,
                )
                .await?;
                Ok::<_, AccountBridgeAuthorityError>((summary, secret_id, ciphertext))
            }
            .await;
            let rollback = session.rollback(cancel, deadline).await;
            match (read, rollback) {
                (Ok(triple), Ok(())) => Ok(triple),
                (Err(err), _) => Err(err),
                (Ok(_), Err(err)) => Err(err.into()),
            }
        }
        .await;
        session.schedule_close();
        let (summary, secret_id, ciphertext) = loaded?;
        let tokens = open_bridge_tokens(
            &self.vault,
            secret_id,
            &ciphertext,
            auth,
            connection_id,
            summary.connector,
            &summary.account_id,
            summary.credential_generation,
            current_auth_generation,
        )?;
        Ok((summary, tokens))
    }

    /// Acquire the per-connection advisory lock, verify operability, open current tokens, and
    /// durably commit `rotation_pending` + `account_bridge_operations(pending)` BEFORE any
    /// `refresh` frame is sent to the plugin.
    pub async fn begin_refresh(
        &self,
        auth: &AuthContext,
        connection_id: Uuid,
        expected_revision: i64,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<(AccountBridgeRefreshSession, OpenedAccountBridgeTokens), AccountBridgeAuthorityError>
    {
        let current_auth_generation = self.check_auth(auth)?;
        if expected_revision <= 0 {
            return Err(AccountBridgeAuthorityError::InvalidInput);
        }
        let deadline = Self::clamp_deadline(deadline)?;
        let session = DetachedSession::acquire(&self.pool, cancel, deadline).await?;
        if let Err(error) = session
            .advisory_lock(
                shared::advisory_key(ACCOUNT_BRIDGE_LOCK_DOMAIN, connection_id),
                cancel,
                deadline,
            )
            .await
        {
            session.schedule_close();
            return Err(error.into());
        }
        let operation_id = Uuid::now_v7();
        let scope = AuthorityRowScope {
            auth,
            deployment: &self.deployment,
            tenant: &self.tenant,
            connection_id,
            expected_revision,
            auth_generation: current_auth_generation,
        };
        let begun = bounded_bridge_op(&session, cancel, deadline, async {
            let mut guard = session.lock_client(cancel, deadline).await?;
            let client = guard
                .as_mut()
                .ok_or(AccountBridgeAuthorityError::Unavailable)?;
            let tx = client
                .transaction()
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
            shared::verify_actor_tx(&tx, auth, current_auth_generation).await?;
            let conn = load_connection_for_update_tx(&tx, &scope).await?;
            if conn.auth_generation != current_auth_generation
                || conn.state == AccountBridgeConnectionState::AuthRequired
            {
                return Err(AccountBridgeAuthorityError::AuthRequired);
            }
            match conn.state {
                AccountBridgeConnectionState::Ready => {}
                AccountBridgeConnectionState::RotationPending => {
                    return Err(AccountBridgeAuthorityError::RotationPending);
                }
                AccountBridgeConnectionState::Missing => {
                    return Err(AccountBridgeAuthorityError::Conflict);
                }
                AccountBridgeConnectionState::AuthRequired => {
                    return Err(AccountBridgeAuthorityError::AuthRequired);
                }
            }
            if conn.revision != expected_revision || conn.pending_operation_id.is_some() {
                return Err(AccountBridgeAuthorityError::Conflict);
            }
            let old_secret_id = conn
                .current_secret_id
                .ok_or(AccountBridgeAuthorityError::Corrupt)?;
            let secret_row = tx
                .query_opt(
                    "SELECT encrypted_value FROM public.account_bridge_secrets \
                     WHERE id=$1 AND connection_id=$2 AND deployment_id=$3 AND tenant_id=$4 \
                       AND owner_user_id=$5 AND credential_generation=$6 AND retired_at IS NULL \
                     FOR SHARE",
                    &[
                        &old_secret_id,
                        &connection_id,
                        &self.deployment.as_str(),
                        &self.tenant.as_str(),
                        &auth.actor().as_str(),
                        &conn.credential_generation,
                    ],
                )
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?
                .ok_or(AccountBridgeAuthorityError::Corrupt)?;
            let ciphertext: String = secret_row
                .try_get("encrypted_value")
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            let current_tokens = open_bridge_tokens(
                &self.vault,
                old_secret_id,
                &ciphertext,
                auth,
                connection_id,
                conn.connector,
                &conn.account_id,
                conn.credential_generation,
                current_auth_generation,
            )?;
            let to_generation = conn
                .credential_generation
                .checked_add(1)
                .ok_or(AccountBridgeAuthorityError::Conflict)?;
            let now: OffsetDateTime = tx
                .query_one("SELECT clock_timestamp()", &[])
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?
                .try_get(0)
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            shared::insert_pending_rotation_tx(
                ACCOUNT_BRIDGE_TABLES,
                &tx,
                &scope,
                operation_id,
                conn.credential_generation,
                to_generation,
                now,
            )
            .await?;
            shared::append_authority_audit_tx(
                &tx,
                auth,
                ACCOUNT_BRIDGE_TABLES.audit_target_kind,
                connection_id,
                self.audit_key.expose(),
                "account_bridge_rotation_begun",
            )
            .await?;
            tx.commit()
                .await
                .map_err(|_| AccountBridgeAuthorityError::CommitUnknown)?;
            Ok((
                conn.connector,
                conn.account_id,
                old_secret_id,
                conn.credential_generation,
                to_generation,
                current_tokens,
            ))
        })
        .await;
        match begun {
            Ok((
                connector,
                account_id,
                old_secret_id,
                from_generation,
                to_generation,
                current_tokens,
            )) => Ok((
                AccountBridgeRefreshSession {
                    session,
                    vault: self.vault.clone(),
                    audit_key: SecretBytes::new(self.audit_key.expose().to_vec()),
                    auth: auth.clone(),
                    deployment: self.deployment.clone(),
                    tenant: self.tenant.clone(),
                    connection_id,
                    connector,
                    account_id,
                    expected_revision,
                    auth_generation: current_auth_generation,
                    operation_id,
                    old_secret_id,
                    from_generation,
                    to_generation,
                    admitted: false,
                    cancel: cancel.clone(),
                    deadline,
                },
                current_tokens,
            )),
            Err(error) => {
                session.schedule_close();
                Err(error)
            }
        }
    }

    /// Durably complete local disconnect: extract current tokens in memory only when operable (for
    /// one best-effort post-commit `revoke` frame), cancel pending attempts, clear pending/staged
    /// operations, retire all secrets (`retired_at` without `DELETE`), bump
    /// `credential_generation` and `revision`, soft-delete & disable the connection (`missing`),
    /// and append `configuration.changed` audit.
    pub async fn disconnect_local(
        &self,
        auth: &AuthContext,
        connection_id: Uuid,
        expected_revision: Option<i64>,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<DisconnectLocalOutcome, AccountBridgeAuthorityError> {
        let current_auth_generation = self.check_auth(auth)?;
        if expected_revision.is_some_and(|rev| rev <= 0) {
            return Err(AccountBridgeAuthorityError::InvalidInput);
        }
        let deadline = Self::clamp_deadline(deadline)?;
        let session = DetachedSession::acquire(&self.pool, cancel, deadline).await?;
        if let Err(error) = session
            .advisory_lock(
                shared::advisory_key(ACCOUNT_BRIDGE_LOCK_DOMAIN, connection_id),
                cancel,
                deadline,
            )
            .await
        {
            session.schedule_close();
            return Err(error.into());
        }
        let outcome = bounded_bridge_op(&session, cancel, deadline, async {
            let mut guard = session.lock_client(cancel, deadline).await?;
            let client = guard
                .as_mut()
                .ok_or(AccountBridgeAuthorityError::Unavailable)?;
            let tx = client
                .transaction()
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
            shared::verify_actor_tx(&tx, auth, current_auth_generation).await?;
            let row = tx
                .query_opt(
                    "SELECT connector_id,account_id,enabled,revision,credential_generation,\
                     auth_generation,state,current_secret_id \
                     FROM public.account_bridge_connections \
                     WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
                       AND deleted_at IS NULL FOR UPDATE",
                    &[
                        &connection_id,
                        &self.deployment.as_str(),
                        &self.tenant.as_str(),
                        &auth.actor().as_str(),
                    ],
                )
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?
                .ok_or(AccountBridgeAuthorityError::NotVisible)?;
            let connector_raw: String = row
                .try_get("connector_id")
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            let connector = AccountBridgeConnector::parse(&connector_raw)
                .ok_or(AccountBridgeAuthorityError::Corrupt)?;
            let account_id: String = row
                .try_get("account_id")
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            let enabled: bool = row
                .try_get("enabled")
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            let revision: i64 = row
                .try_get("revision")
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            if expected_revision.is_some_and(|expected| expected != revision) {
                return Err(AccountBridgeAuthorityError::Conflict);
            }
            let cred_gen: i64 = row
                .try_get("credential_generation")
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            let conn_auth_gen: i64 = row
                .try_get("auth_generation")
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            let state_raw: String = row
                .try_get("state")
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            let state = AccountBridgeConnectionState::parse(&state_raw)
                .ok_or(AccountBridgeAuthorityError::Corrupt)?;
            let current_secret_id: Option<Uuid> = row
                .try_get("current_secret_id")
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;

            let revoke_tokens = if enabled
                && state == AccountBridgeConnectionState::Ready
                && conn_auth_gen == current_auth_generation
                && let Some(secret_id) = current_secret_id
            {
                let secret_row = tx
                    .query_opt(
                        "SELECT encrypted_value FROM public.account_bridge_secrets \
                         WHERE id=$1 AND connection_id=$2 AND deployment_id=$3 AND tenant_id=$4 \
                           AND owner_user_id=$5 AND credential_generation=$6 AND retired_at IS NULL \
                         FOR SHARE",
                        &[
                            &secret_id,
                            &connection_id,
                            &self.deployment.as_str(),
                            &self.tenant.as_str(),
                            &auth.actor().as_str(),
                            &cred_gen,
                        ],
                    )
                    .await
                    .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
                match secret_row {
                    Some(secret) => {
                        let ciphertext: String = secret
                            .try_get("encrypted_value")
                            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
                        open_bridge_tokens(
                            &self.vault,
                            secret_id,
                            &ciphertext,
                            auth,
                            connection_id,
                            connector,
                            &account_id,
                            cred_gen,
                            current_auth_generation,
                        )
                        .ok()
                        .map(|opened| opened.tokens)
                    }
                    None => None,
                }
            } else {
                None
            };

            let now: OffsetDateTime = tx
                .query_one("SELECT clock_timestamp()", &[])
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?
                .try_get(0)
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            tx.execute(
                "UPDATE public.account_bridge_login_attempts \
                 SET state='cancelled',completed_at=coalesce(completed_at,$5),updated_at=$5 \
                 WHERE connection_id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
                   AND state='pending'",
                &[
                    &connection_id,
                    &self.deployment.as_str(),
                    &self.tenant.as_str(),
                    &auth.actor().as_str(),
                    &now,
                ],
            )
            .await
            .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
            shared::clear_pending_operations_and_retire_secrets_tx(
                ACCOUNT_BRIDGE_TABLES,
                &tx,
                connection_id,
                &self.deployment,
                &self.tenant,
                auth,
                now,
            )
            .await?;
            let next_generation: i64 = tx
                .query_one(
                    "SELECT GREATEST(\
                         c.credential_generation,\
                         coalesce((SELECT max(s.credential_generation) FROM public.account_bridge_secrets s WHERE s.connection_id=c.id),0),\
                         coalesce((SELECT max(o.to_generation) FROM public.account_bridge_operations o WHERE o.connection_id=c.id),0)\
                     ) + 1 \
                     FROM public.account_bridge_connections c WHERE c.id=$1",
                    &[&connection_id],
                )
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?
                .try_get(0)
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            let next_revision = revision
                .checked_add(1)
                .ok_or(AccountBridgeAuthorityError::Conflict)?;
            let affected = tx
                .execute(
                    "UPDATE public.account_bridge_connections \
                     SET credential_generation=$2,revision=$3,state='missing',\
                         current_secret_id=NULL,pending_operation_id=NULL,\
                         enabled=false,deleted_at=$4,updated_at=$4 \
                     WHERE id=$1 AND deployment_id=$5 AND tenant_id=$6 AND owner_user_id=$7 \
                       AND deleted_at IS NULL",
                    &[
                        &connection_id,
                        &next_generation,
                        &next_revision,
                        &now,
                        &self.deployment.as_str(),
                        &self.tenant.as_str(),
                        &auth.actor().as_str(),
                    ],
                )
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
            if affected != 1 {
                return Err(AccountBridgeAuthorityError::Conflict);
            }
            shared::append_authority_audit_tx(
                &tx,
                auth,
                ACCOUNT_BRIDGE_TABLES.audit_target_kind,
                connection_id,
                self.audit_key.expose(),
                "account_bridge_connection_disconnected",
            )
            .await?;
            tx.commit()
                .await
                .map_err(|_| AccountBridgeAuthorityError::CommitUnknown)?;
            Ok(DisconnectLocalOutcome {
                connection_id,
                connector,
                revision: next_revision,
                credential_generation: next_generation,
                revoke_tokens,
            })
        })
        .await;
        session.schedule_close();
        outcome
    }

    /// List all non-deleted account bridge connections for the authenticated owner without touching
    /// secret ciphertext rows, folding any stale `auth_generation` row to `AuthRequired`.
    pub async fn list_connections(
        &self,
        auth: &AuthContext,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<Vec<AccountBridgeConnectionSummary>, AccountBridgeAuthorityError> {
        let current_auth_generation = self.check_auth(auth)?;
        let deadline = Self::clamp_deadline(deadline)?;
        let session = DetachedSession::acquire(&self.pool, cancel, deadline).await?;
        let outcome = async {
            session.begin(cancel, deadline).await?;
            let read = async {
                session.verify_actor(auth, cancel, deadline, true).await?;
                let rows = session
                    .query(
                        "SELECT id,name,connector_id,account_id,enabled,revision,credential_generation,\
                         auth_generation,state,created_at,updated_at \
                         FROM public.account_bridge_connections \
                         WHERE deployment_id=$1 AND tenant_id=$2 AND owner_user_id=$3 \
                           AND deleted_at IS NULL \
                         ORDER BY created_at ASC, id ASC",
                        &[
                            &self.deployment.as_str(),
                            &self.tenant.as_str(),
                            &auth.actor().as_str(),
                        ],
                        cancel,
                        deadline,
                    )
                    .await?;
                rows.iter()
                    .map(|row| {
                        let mut summary = decode_connection_summary(row)?;
                        if summary.auth_generation != current_auth_generation {
                            summary.state = AccountBridgeConnectionState::AuthRequired;
                        }
                        Ok(summary)
                    })
                    .collect::<Result<Vec<_>, _>>()
            }
            .await;
            let rollback = session.rollback(cancel, deadline).await;
            match (read, rollback) {
                (Ok(list), Ok(())) => Ok(list),
                (Err(err), _) => Err(err),
                (Ok(_), Err(err)) => Err(err.into()),
            }
        }
        .await;
        session.schedule_close();
        outcome
    }

    /// Read one non-deleted account bridge connection owned by `auth`, folding stale
    /// `auth_generation` to `AuthRequired`.
    pub async fn get_connection(
        &self,
        auth: &AuthContext,
        connection_id: Uuid,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<AccountBridgeConnectionSummary, AccountBridgeAuthorityError> {
        let current_auth_generation = self.check_auth(auth)?;
        let deadline = Self::clamp_deadline(deadline)?;
        let session = DetachedSession::acquire(&self.pool, cancel, deadline).await?;
        let outcome = async {
            session.begin(cancel, deadline).await?;
            let read = async {
                session.verify_actor(auth, cancel, deadline, true).await?;
                let row = session
                    .query_opt(
                        "SELECT id,name,connector_id,account_id,enabled,revision,credential_generation,\
                         auth_generation,state,created_at,updated_at \
                         FROM public.account_bridge_connections \
                         WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
                           AND deleted_at IS NULL FOR SHARE",
                        &[
                            &connection_id,
                            &self.deployment.as_str(),
                            &self.tenant.as_str(),
                            &auth.actor().as_str(),
                        ],
                        cancel,
                        deadline,
                    )
                    .await?
                    .ok_or(AccountBridgeAuthorityError::NotVisible)?;
                let mut summary = decode_connection_summary(&row)?;
                if summary.auth_generation != current_auth_generation {
                    summary.state = AccountBridgeConnectionState::AuthRequired;
                }
                Ok::<_, AccountBridgeAuthorityError>(summary)
            }
            .await;
            let rollback = session.rollback(cancel, deadline).await;
            match (read, rollback) {
                (Ok(summary), Ok(())) => Ok(summary),
                (Err(err), _) => Err(err),
                (Ok(_), Err(err)) => Err(err.into()),
            }
        }
        .await;
        session.schedule_close();
        outcome
    }

    /// Replace one ready connection's persisted model catalog inventory.
    ///
    /// `catalog_revision` starts at `1` and increments only when `retired` flips `false <-> true`;
    /// display-name-only refreshes preserve `catalog_revision`. When
    /// `expected_credential_generation` is supplied (`spec revision R495`), the `FOR SHARE` row
    /// check also rejects stale-generation writes so an older login or refresh cannot overwrite a
    /// newer re-login's catalog.
    #[allow(clippy::too_many_arguments)]
    pub async fn refresh_model_catalog(
        &self,
        auth: &AuthContext,
        connection_id: Uuid,
        expected_revision: i64,
        expected_credential_generation: Option<i64>,
        items: &[AccountBridgeCatalogInput],
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<AccountBridgeCatalogRefreshSummary, AccountBridgeAuthorityError> {
        let current_auth_generation = self.check_auth(auth)?;
        if expected_revision <= 0
            || expected_credential_generation.is_some_and(|expected_gen| expected_gen <= 0)
            || items.len() > MAX_ACCOUNT_BRIDGE_CATALOG_ITEMS
        {
            return Err(AccountBridgeAuthorityError::InvalidInput);
        }
        let mut normalized = BTreeMap::new();
        let mut seen_models = HashSet::with_capacity(items.len());
        for item in items {
            if !valid_catalog_model(&item.model)
                || !bounded_text(&item.name, MAX_MODEL_NAME_BYTES)
                || !seen_models.insert(item.model.as_str())
            {
                return Err(AccountBridgeAuthorityError::InvalidInput);
            }
            let model_id = format!("account_bridge:{connection_id}:{}", item.model);
            if model_id.len() > MAX_MODEL_ID_BYTES {
                return Err(AccountBridgeAuthorityError::InvalidInput);
            }
            normalized.insert(model_id, (item.model.as_str(), item.name.as_str()));
        }
        let deadline = Self::clamp_deadline(deadline)?;
        let session = DetachedSession::acquire(&self.pool, cancel, deadline).await?;
        let outcome = bounded_bridge_op(&session, cancel, deadline, async {
            let mut guard = session.lock_client(cancel, deadline).await?;
            let client = guard
                .as_mut()
                .ok_or(AccountBridgeAuthorityError::Unavailable)?;
            let tx = client
                .transaction()
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
            shared::verify_actor_tx(&tx, auth, current_auth_generation).await?;
            let conn_row = tx
                .query_opt(
                    "SELECT enabled,revision,credential_generation,auth_generation,state \
                     FROM public.account_bridge_connections \
                     WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
                       AND deleted_at IS NULL FOR SHARE",
                    &[
                        &connection_id,
                        &self.deployment.as_str(),
                        &self.tenant.as_str(),
                        &auth.actor().as_str(),
                    ],
                )
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?
                .ok_or(AccountBridgeAuthorityError::NotVisible)?;
            let enabled: bool = conn_row
                .try_get("enabled")
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            let revision: i64 = conn_row
                .try_get("revision")
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            let credential_generation: i64 = conn_row
                .try_get("credential_generation")
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            let conn_auth_gen: i64 = conn_row
                .try_get("auth_generation")
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            let state_raw: String = conn_row
                .try_get("state")
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
            let state = AccountBridgeConnectionState::parse(&state_raw)
                .ok_or(AccountBridgeAuthorityError::Corrupt)?;
            if !enabled {
                return Err(AccountBridgeAuthorityError::NotVisible);
            }
            if conn_auth_gen != current_auth_generation
                || state == AccountBridgeConnectionState::AuthRequired
            {
                return Err(AccountBridgeAuthorityError::AuthRequired);
            }
            if state == AccountBridgeConnectionState::RotationPending {
                return Err(AccountBridgeAuthorityError::RotationPending);
            }
            if state != AccountBridgeConnectionState::Ready
                || revision != expected_revision
                || expected_credential_generation
                    .is_some_and(|expected_gen| credential_generation != expected_gen)
            {
                return Err(AccountBridgeAuthorityError::Conflict);
            }
            let existing_rows = tx
                .query(
                    "SELECT model_id,name,catalog_revision,retired \
                     FROM public.account_bridge_model_catalogs \
                     WHERE connection_id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
                     ORDER BY model_id COLLATE \"C\" FOR UPDATE",
                    &[
                        &connection_id,
                        &self.deployment.as_str(),
                        &self.tenant.as_str(),
                        &auth.actor().as_str(),
                    ],
                )
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
            let mut existing = BTreeMap::new();
            for row in existing_rows {
                let model_id: String = row
                    .try_get("model_id")
                    .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
                let name: String = row
                    .try_get("name")
                    .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
                let catalog_revision: i64 = row
                    .try_get("catalog_revision")
                    .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
                let retired: bool = row
                    .try_get("retired")
                    .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
                existing.insert(model_id, (name, catalog_revision, retired));
            }
            let now: OffsetDateTime = tx
                .query_one("SELECT clock_timestamp()", &[])
                .await
                .map_err(|_| AccountBridgeAuthorityError::Unavailable)?
                .try_get(0)
                .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;

            for (model_id, (model, name)) in &normalized {
                if let Some((_prev_name, prev_rev, prev_retired)) = existing.get(model_id) {
                    let next_rev = if *prev_retired {
                        prev_rev
                            .checked_add(1)
                            .ok_or(AccountBridgeAuthorityError::Conflict)?
                    } else {
                        *prev_rev
                    };
                    tx.execute(
                        "UPDATE public.account_bridge_model_catalogs \
                         SET name=$2,catalog_revision=$3,retired=false,refreshed_at=$4,updated_at=$4 \
                         WHERE model_id=$1 AND connection_id=$5 AND deployment_id=$6 AND tenant_id=$7 AND owner_user_id=$8",
                        &[
                            model_id,
                            name,
                            &next_rev,
                            &now,
                            &connection_id,
                            &self.deployment.as_str(),
                            &self.tenant.as_str(),
                            &auth.actor().as_str(),
                        ],
                    )
                    .await
                    .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
                } else {
                    tx.execute(
                        "INSERT INTO public.account_bridge_model_catalogs(\
                            model_id,connection_id,deployment_id,tenant_id,owner_user_id,\
                            model,name,catalog_revision,retired,refreshed_at,created_at,updated_at\
                         ) VALUES($1,$2,$3,$4,$5,$6,$7,1,false,$8,$8,$8)",
                        &[
                            model_id,
                            &connection_id,
                            &self.deployment.as_str(),
                            &self.tenant.as_str(),
                            &auth.actor().as_str(),
                            model,
                            name,
                            &now,
                        ],
                    )
                    .await
                    .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
                }
            }

            let mut retired_count = 0usize;
            for (model_id, (_prev_name, prev_rev, prev_retired)) in &existing {
                if !normalized.contains_key(model_id) {
                    retired_count += 1;
                    if !*prev_retired {
                        let next_rev = prev_rev
                            .checked_add(1)
                            .ok_or(AccountBridgeAuthorityError::Conflict)?;
                        tx.execute(
                            "UPDATE public.account_bridge_model_catalogs \
                             SET retired=true,catalog_revision=$2,refreshed_at=$3,updated_at=$3 \
                             WHERE model_id=$1 AND connection_id=$4 AND deployment_id=$5 AND tenant_id=$6 AND owner_user_id=$7",
                            &[
                                model_id,
                                &next_rev,
                                &now,
                                &connection_id,
                                &self.deployment.as_str(),
                                &self.tenant.as_str(),
                                &auth.actor().as_str(),
                            ],
                        )
                        .await
                        .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
                    } else {
                        tx.execute(
                            "UPDATE public.account_bridge_model_catalogs \
                             SET refreshed_at=$2,updated_at=$2 \
                             WHERE model_id=$1 AND connection_id=$3 AND deployment_id=$4 AND tenant_id=$5 AND owner_user_id=$6",
                            &[
                                model_id,
                                &now,
                                &connection_id,
                                &self.deployment.as_str(),
                                &self.tenant.as_str(),
                                &auth.actor().as_str(),
                            ],
                        )
                        .await
                        .map_err(|_| AccountBridgeAuthorityError::Unavailable)?;
                    }
                }
            }
            tx.commit()
                .await
                .map_err(|_| AccountBridgeAuthorityError::CommitUnknown)?;
            Ok(AccountBridgeCatalogRefreshSummary {
                connection_revision: expected_revision,
                active_count: normalized.len(),
                retired_count,
                refreshed_at: now,
            })
        })
        .await;
        session.schedule_close();
        outcome
    }

    /// Read persisted account bridge model catalog entries in `"C"` collation keyset order.
    pub async fn list_model_catalog(
        &self,
        auth: &AuthContext,
        query: AccountBridgeCatalogQuery<'_>,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<Vec<AccountBridgeCatalogEntry>, AccountBridgeAuthorityError> {
        let AccountBridgeCatalogQuery {
            connection_id,
            include_retired,
            after_model_id,
            limit,
        } = query;
        let current_auth_generation = self.check_auth(auth)?;
        if limit == 0 || limit > MAX_ACCOUNT_BRIDGE_CATALOG_PAGE_SIZE {
            return Err(AccountBridgeAuthorityError::InvalidInput);
        }
        if after_model_id
            .is_some_and(|cursor| cursor.is_empty() || cursor.len() > MAX_MODEL_ID_BYTES)
        {
            return Err(AccountBridgeAuthorityError::InvalidInput);
        }
        let deadline = Self::clamp_deadline(deadline)?;
        let limit_i64 = i64::from(limit);
        let session = DetachedSession::acquire(&self.pool, cancel, deadline).await?;
        let outcome = async {
            session.begin(cancel, deadline).await?;
            let read = async {
                session.verify_actor(auth, cancel, deadline, true).await?;
                let rows = session
                    .query(
                        "SELECT m.model_id,m.connection_id,c.revision AS connection_revision,\
                         c.connector_id,c.enabled AS connection_enabled,c.state AS connection_state,\
                         c.auth_generation AS connection_auth_generation,\
                         m.model,m.name,m.catalog_revision,m.retired,m.refreshed_at \
                         FROM public.account_bridge_model_catalogs m \
                         JOIN public.account_bridge_connections c \
                           ON c.id=m.connection_id AND c.deployment_id=m.deployment_id \
                          AND c.tenant_id=m.tenant_id AND c.owner_user_id=m.owner_user_id \
                         WHERE m.deployment_id=$1 AND m.tenant_id=$2 AND m.owner_user_id=$3 \
                           AND c.deleted_at IS NULL \
                           AND ($4::uuid IS NULL OR m.connection_id=$4) \
                           AND ($5::boolean OR NOT m.retired) \
                           AND ($6::text IS NULL OR m.model_id COLLATE \"C\" > $6 COLLATE \"C\") \
                         ORDER BY m.model_id COLLATE \"C\" ASC \
                         LIMIT $7",
                        &[
                            &self.deployment.as_str(),
                            &self.tenant.as_str(),
                            &auth.actor().as_str(),
                            &connection_id,
                            &include_retired,
                            &after_model_id,
                            &limit_i64,
                        ],
                        cancel,
                        deadline,
                    )
                    .await?;
                rows.iter()
                    .map(|row| decode_catalog_entry(row, current_auth_generation))
                    .collect::<Result<Vec<_>, _>>()
            }
            .await;
            let rollback = session.rollback(cancel, deadline).await;
            match (read, rollback) {
                (Ok(entries), Ok(())) => Ok(entries),
                (Err(err), _) => Err(err),
                (Ok(_), Err(err)) => Err(err.into()),
            }
        }
        .await;
        session.schedule_close();
        outcome
    }
}

struct LockedConnectionRow {
    connector: AccountBridgeConnector,
    account_id: String,
    revision: i64,
    credential_generation: i64,
    auth_generation: i64,
    state: AccountBridgeConnectionState,
    current_secret_id: Option<Uuid>,
    pending_operation_id: Option<Uuid>,
}

async fn load_connection_for_update_tx(
    tx: &deadpool_postgres::Transaction<'_>,
    scope: &AuthorityRowScope<'_>,
) -> Result<LockedConnectionRow, AccountBridgeAuthorityError> {
    let row = tx
        .query_opt(
            "SELECT connector_id,account_id,revision,credential_generation,auth_generation,\
             state,current_secret_id,pending_operation_id \
             FROM public.account_bridge_connections \
             WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
               AND enabled AND deleted_at IS NULL FOR UPDATE",
            &[
                &scope.connection_id,
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
            ],
        )
        .await
        .map_err(|_| AccountBridgeAuthorityError::Unavailable)?
        .ok_or(AccountBridgeAuthorityError::NotVisible)?;
    let connector_raw: String = row
        .try_get("connector_id")
        .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
    let connector = AccountBridgeConnector::parse(&connector_raw)
        .ok_or(AccountBridgeAuthorityError::Corrupt)?;
    let state_raw: String = row
        .try_get("state")
        .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
    let state = AccountBridgeConnectionState::parse(&state_raw)
        .ok_or(AccountBridgeAuthorityError::Corrupt)?;
    Ok(LockedConnectionRow {
        connector,
        account_id: row
            .try_get("account_id")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
        revision: row
            .try_get("revision")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
        credential_generation: row
            .try_get("credential_generation")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
        auth_generation: row
            .try_get("auth_generation")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
        state,
        current_secret_id: row
            .try_get("current_secret_id")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
        pending_operation_id: row
            .try_get("pending_operation_id")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
    })
}

fn decode_connection_summary(
    row: &Row,
) -> Result<AccountBridgeConnectionSummary, AccountBridgeAuthorityError> {
    let connector_raw: String = row
        .try_get("connector_id")
        .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
    let connector = AccountBridgeConnector::parse(&connector_raw)
        .ok_or(AccountBridgeAuthorityError::Corrupt)?;
    let state_raw: String = row
        .try_get("state")
        .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
    let state = AccountBridgeConnectionState::parse(&state_raw)
        .ok_or(AccountBridgeAuthorityError::Corrupt)?;
    Ok(AccountBridgeConnectionSummary {
        id: row
            .try_get("id")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
        name: row
            .try_get("name")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
        connector,
        account_id: row
            .try_get("account_id")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
        enabled: row
            .try_get("enabled")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
        revision: row
            .try_get("revision")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
        credential_generation: row
            .try_get("credential_generation")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
        auth_generation: row
            .try_get("auth_generation")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
        state,
        created_at: row
            .try_get("created_at")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
        updated_at: row
            .try_get("updated_at")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
    })
}

fn decode_attempt_summary(
    row: &Row,
) -> Result<AccountBridgeLoginAttemptSummary, AccountBridgeAuthorityError> {
    let connector_raw: String = row
        .try_get("connector_id")
        .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
    let connector = AccountBridgeConnector::parse(&connector_raw)
        .ok_or(AccountBridgeAuthorityError::Corrupt)?;
    let state_raw: String = row
        .try_get("state")
        .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
    let state = AccountBridgeLoginAttemptState::parse(&state_raw)
        .ok_or(AccountBridgeAuthorityError::Corrupt)?;
    Ok(AccountBridgeLoginAttemptSummary {
        id: row
            .try_get("id")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
        connector,
        connection_id: row
            .try_get("connection_id")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
        state,
        created_at: row
            .try_get("created_at")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
        expires_at: row
            .try_get("expires_at")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
        completed_at: row
            .try_get("completed_at")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
        updated_at: row
            .try_get("updated_at")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
    })
}

fn decode_catalog_entry(
    row: &Row,
    current_auth_generation: i64,
) -> Result<AccountBridgeCatalogEntry, AccountBridgeAuthorityError> {
    let connector_raw: String = row
        .try_get("connector_id")
        .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
    let connector = AccountBridgeConnector::parse(&connector_raw)
        .ok_or(AccountBridgeAuthorityError::Corrupt)?;
    let conn_enabled: bool = row
        .try_get("connection_enabled")
        .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
    let conn_state_raw: String = row
        .try_get("connection_state")
        .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
    let conn_state = AccountBridgeConnectionState::parse(&conn_state_raw)
        .ok_or(AccountBridgeAuthorityError::Corrupt)?;
    let conn_auth_generation: i64 = row
        .try_get("connection_auth_generation")
        .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
    let retired: bool = row
        .try_get("retired")
        .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
    let enabled = !retired
        && conn_enabled
        && conn_state == AccountBridgeConnectionState::Ready
        && conn_auth_generation == current_auth_generation;
    Ok(AccountBridgeCatalogEntry {
        model_id: row
            .try_get("model_id")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
        connection_id: row
            .try_get("connection_id")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
        connection_revision: row
            .try_get("connection_revision")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
        connector,
        model: row
            .try_get("model")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
        name: row
            .try_get("name")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
        catalog_revision: row
            .try_get("catalog_revision")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
        retired,
        enabled,
        refreshed_at: row
            .try_get("refreshed_at")
            .map_err(|_| AccountBridgeAuthorityError::Corrupt)?,
    })
}

fn map_port_error(
    error: AccountBridgeAuthorityError,
) -> openmybot_application::account_bridge::AccountBridgeAuthorityPortError {
    use openmybot_application::account_bridge::AccountBridgeAuthorityPortError as PortErr;
    match error {
        AccountBridgeAuthorityError::InvalidInput => PortErr::InvalidInput,
        AccountBridgeAuthorityError::NotVisible => PortErr::NotVisible,
        AccountBridgeAuthorityError::Conflict => PortErr::Conflict,
        AccountBridgeAuthorityError::AuthRequired => PortErr::AuthRequired,
        AccountBridgeAuthorityError::RotationPending => PortErr::RotationPending,
        AccountBridgeAuthorityError::AttemptClosed => PortErr::AttemptClosed,
        AccountBridgeAuthorityError::Unavailable => PortErr::Unavailable,
        AccountBridgeAuthorityError::Cancelled => PortErr::Cancelled,
        AccountBridgeAuthorityError::Timeout => PortErr::Timeout,
        AccountBridgeAuthorityError::CommitUnknown => PortErr::CommitUnknown,
        AccountBridgeAuthorityError::ReconciliationRequired => PortErr::ReconciliationRequired,
        AccountBridgeAuthorityError::Corrupt => PortErr::Corrupt,
    }
}

fn summary_to_record(
    summary: AccountBridgeConnectionSummary,
) -> openmybot_application::account_bridge::AccountBridgeConnectionRecord {
    openmybot_application::account_bridge::AccountBridgeConnectionRecord {
        id: summary.id,
        name: summary.name,
        connector: summary.connector,
        account_id: summary.account_id,
        enabled: summary.enabled,
        revision: summary.revision,
        credential_generation: summary.credential_generation,
        state: summary.state,
        created_at: summary.created_at,
        updated_at: summary.updated_at,
    }
}

fn attempt_to_record(
    summary: AccountBridgeLoginAttemptSummary,
) -> openmybot_application::account_bridge::AccountBridgeLoginAttemptRecord {
    openmybot_application::account_bridge::AccountBridgeLoginAttemptRecord {
        id: summary.id,
        connector: summary.connector,
        connection_id: summary.connection_id,
        state: summary.state,
        created_at: summary.created_at,
        expires_at: summary.expires_at,
        completed_at: summary.completed_at,
    }
}

#[async_trait::async_trait]
impl openmybot_application::account_bridge::AccountBridgeRefreshHandle
    for AccountBridgeRefreshSession
{
    fn operation_id(&self) -> Uuid {
        self.operation_id
    }

    fn source_generation(&self) -> i64 {
        self.from_generation
    }

    fn target_generation(&self) -> i64 {
        self.to_generation
    }

    async fn admit_refresh_send(
        &mut self,
    ) -> Result<(), openmybot_application::account_bridge::AccountBridgeAuthorityPortError> {
        Self::admit_refresh_send(self).await.map_err(map_port_error)
    }

    async fn commit_refresh(
        self: Box<Self>,
        new_token_set: &SecretBytes,
        expires_at: u64,
    ) -> Result<
        openmybot_application::account_bridge::AccountBridgeConnectionRecord,
        openmybot_application::account_bridge::AccountBridgeAuthorityPortError,
    > {
        let tokens = SensitiveAccountBridgeTokens::from_json_bytes(new_token_set.expose())
            .map_err(map_port_error)?;
        (*self)
            .commit_refresh(&tokens, expires_at)
            .await
            .map(summary_to_record)
            .map_err(map_port_error)
    }
}

#[async_trait::async_trait]
impl openmybot_application::account_bridge::AccountBridgeAuthority for PostgresAccountBridgeStore {
    async fn begin_login_attempt(
        &self,
        auth: &AuthContext,
        connector: AccountBridgeConnector,
        target_connection_id: Option<Uuid>,
    ) -> Result<
        openmybot_application::account_bridge::AccountBridgeAttemptPermit,
        openmybot_application::account_bridge::AccountBridgeAuthorityPortError,
    > {
        let cancel = CancellationToken::new();
        let attempt = Self::begin_login_attempt(
            self,
            auth,
            connector,
            target_connection_id,
            &cancel,
            Instant::now() + OPERATION_MAX,
        )
        .await
        .map_err(map_port_error)?;
        Ok(
            openmybot_application::account_bridge::AccountBridgeAttemptPermit::new(
                attempt.attempt_id(),
                attempt.connector(),
                attempt.target_connection_id(),
                attempt.created_at(),
                attempt.expires_at(),
                attempt,
            ),
        )
    }

    async fn get_login_attempt(
        &self,
        auth: &AuthContext,
        attempt_id: Uuid,
    ) -> Result<
        openmybot_application::account_bridge::AccountBridgeLoginAttemptRecord,
        openmybot_application::account_bridge::AccountBridgeAuthorityPortError,
    > {
        let cancel = CancellationToken::new();
        Self::get_login_attempt(
            self,
            auth,
            attempt_id,
            &cancel,
            Instant::now() + OPERATION_MAX,
        )
        .await
        .map(attempt_to_record)
        .map_err(map_port_error)
    }

    async fn cancel_login_attempt(
        &self,
        auth: &AuthContext,
        attempt_id: Uuid,
    ) -> Result<(), openmybot_application::account_bridge::AccountBridgeAuthorityPortError> {
        let cancel = CancellationToken::new();
        Self::cancel_login_attempt(
            self,
            auth,
            attempt_id,
            &cancel,
            Instant::now() + OPERATION_MAX,
        )
        .await
        .map_err(map_port_error)
    }

    async fn fail_login_attempt(
        &self,
        auth: &AuthContext,
        attempt_id: Uuid,
    ) -> Result<(), openmybot_application::account_bridge::AccountBridgeAuthorityPortError> {
        let cancel = CancellationToken::new();
        Self::fail_login_attempt(
            self,
            auth,
            attempt_id,
            &cancel,
            Instant::now() + OPERATION_MAX,
        )
        .await
        .map_err(map_port_error)
    }

    async fn expire_login_attempt(
        &self,
        auth: &AuthContext,
        attempt_id: Uuid,
    ) -> Result<bool, openmybot_application::account_bridge::AccountBridgeAuthorityPortError> {
        let cancel = CancellationToken::new();
        Self::expire_login_attempt(
            self,
            auth,
            attempt_id,
            &cancel,
            Instant::now() + OPERATION_MAX,
        )
        .await
        .map_err(map_port_error)
    }

    async fn complete_login_attempt(
        &self,
        auth: &AuthContext,
        permit: openmybot_application::account_bridge::AccountBridgeAttemptPermit,
        completion: openmybot_application::account_bridge::AccountBridgeLoginCompletion<'_>,
    ) -> Result<
        openmybot_application::account_bridge::AccountBridgeConnectionRecord,
        openmybot_application::account_bridge::AccountBridgeAuthorityPortError,
    > {
        let attempt = permit
            .into_inner::<CreatedBridgeLoginAttempt>()
            .map_err(|_| {
                openmybot_application::account_bridge::AccountBridgeAuthorityPortError::Corrupt
            })?;
        let tokens = SensitiveAccountBridgeTokens::from_json_bytes(completion.token_set.expose())
            .map_err(map_port_error)?;
        let cancel = CancellationToken::new();
        Self::complete_login_attempt(
            self,
            auth,
            attempt,
            CompleteBridgeLogin {
                connection_name: completion.connection_name,
                account_id: completion.account_id,
                tokens: &tokens,
                expires_at: completion.expires_at,
            },
            &cancel,
            Instant::now() + OPERATION_MAX,
        )
        .await
        .map(summary_to_record)
        .map_err(map_port_error)
    }

    async fn list_connections(
        &self,
        auth: &AuthContext,
    ) -> Result<
        Vec<openmybot_application::account_bridge::AccountBridgeConnectionRecord>,
        openmybot_application::account_bridge::AccountBridgeAuthorityPortError,
    > {
        let cancel = CancellationToken::new();
        Self::list_connections(self, auth, &cancel, Instant::now() + OPERATION_MAX)
            .await
            .map(|rows| rows.into_iter().map(summary_to_record).collect())
            .map_err(map_port_error)
    }

    async fn get_connection(
        &self,
        auth: &AuthContext,
        connection_id: Uuid,
    ) -> Result<
        openmybot_application::account_bridge::AccountBridgeConnectionRecord,
        openmybot_application::account_bridge::AccountBridgeAuthorityPortError,
    > {
        let cancel = CancellationToken::new();
        Self::get_connection(
            self,
            auth,
            connection_id,
            &cancel,
            Instant::now() + OPERATION_MAX,
        )
        .await
        .map(summary_to_record)
        .map_err(map_port_error)
    }

    async fn disconnect_local(
        &self,
        auth: &AuthContext,
        connection_id: Uuid,
        expected_revision: i64,
    ) -> Result<
        openmybot_application::account_bridge::AccountBridgeDisconnectRecord,
        openmybot_application::account_bridge::AccountBridgeAuthorityPortError,
    > {
        let cancel = CancellationToken::new();
        let outcome = Self::disconnect_local(
            self,
            auth,
            connection_id,
            Some(expected_revision),
            &cancel,
            Instant::now() + OPERATION_MAX,
        )
        .await
        .map_err(map_port_error)?;
        Ok(
            openmybot_application::account_bridge::AccountBridgeDisconnectRecord {
                connection_id: outcome.connection_id,
                connector: outcome.connector,
                revision: outcome.revision,
                credential_generation: outcome.credential_generation,
                revoke_token_set: outcome
                    .revoke_tokens
                    .map(|tokens| SecretBytes::new(tokens.as_json_bytes().to_vec())),
            },
        )
    }

    async fn load_ready_credentials(
        &self,
        auth: &AuthContext,
        connection_id: Uuid,
        expected_revision: Option<i64>,
    ) -> Result<
        openmybot_application::account_bridge::AccountBridgeReadyCredentials,
        openmybot_application::account_bridge::AccountBridgeAuthorityPortError,
    > {
        let cancel = CancellationToken::new();
        let (summary, opened) = Self::load_ready_credentials(
            self,
            auth,
            connection_id,
            expected_revision,
            &cancel,
            Instant::now() + OPERATION_MAX,
        )
        .await
        .map_err(map_port_error)?;
        Ok(
            openmybot_application::account_bridge::AccountBridgeReadyCredentials {
                connection: summary_to_record(summary),
                token_set: SecretBytes::new(opened.tokens.as_json_bytes().to_vec()),
                expires_at: opened.expires_at,
            },
        )
    }

    async fn begin_refresh(
        &self,
        auth: &AuthContext,
        connection_id: Uuid,
        expected_revision: i64,
    ) -> Result<
        openmybot_application::account_bridge::AccountBridgeRefreshStart,
        openmybot_application::account_bridge::AccountBridgeAuthorityPortError,
    > {
        let cancel = CancellationToken::new();
        let (session, opened) = Self::begin_refresh(
            self,
            auth,
            connection_id,
            expected_revision,
            &cancel,
            Instant::now() + OPERATION_MAX,
        )
        .await
        .map_err(map_port_error)?;
        Ok(
            openmybot_application::account_bridge::AccountBridgeRefreshStart {
                session: Box::new(session),
                current_token_set: SecretBytes::new(opened.tokens.as_json_bytes().to_vec()),
                expires_at: opened.expires_at,
            },
        )
    }

    async fn refresh_model_catalog(
        &self,
        auth: &AuthContext,
        connection_id: Uuid,
        expected_revision: i64,
        expected_credential_generation: Option<i64>,
        items: &[openmybot_application::account_bridge::AccountBridgeCatalogItemInput],
    ) -> Result<
        openmybot_application::account_bridge::AccountBridgeCatalogRefreshRecord,
        openmybot_application::account_bridge::AccountBridgeAuthorityPortError,
    > {
        let cancel = CancellationToken::new();
        let mapped: Vec<AccountBridgeCatalogInput> = items
            .iter()
            .map(|item| AccountBridgeCatalogInput {
                model: item.model.clone(),
                name: item.name.clone(),
            })
            .collect();
        let summary = Self::refresh_model_catalog(
            self,
            auth,
            connection_id,
            expected_revision,
            expected_credential_generation,
            &mapped,
            &cancel,
            Instant::now() + OPERATION_MAX,
        )
        .await
        .map_err(map_port_error)?;
        Ok(
            openmybot_application::account_bridge::AccountBridgeCatalogRefreshRecord {
                connection_revision: summary.connection_revision,
                active_count: summary.active_count,
                retired_count: summary.retired_count,
                refreshed_at: summary.refreshed_at,
            },
        )
    }

    async fn list_model_catalog(
        &self,
        auth: &AuthContext,
        connection_id: Option<Uuid>,
        include_retired: bool,
        after_model_id: Option<&str>,
        limit: u32,
    ) -> Result<
        Vec<openmybot_application::account_bridge::AccountBridgeCatalogRow>,
        openmybot_application::account_bridge::AccountBridgeAuthorityPortError,
    > {
        let cancel = CancellationToken::new();
        let entries = Self::list_model_catalog(
            self,
            auth,
            AccountBridgeCatalogQuery {
                connection_id,
                include_retired,
                after_model_id,
                limit,
            },
            &cancel,
            Instant::now() + OPERATION_MAX,
        )
        .await
        .map_err(map_port_error)?;
        Ok(entries
            .into_iter()
            .map(
                |entry| openmybot_application::account_bridge::AccountBridgeCatalogRow {
                    model_id: entry.model_id,
                    connection_id: entry.connection_id,
                    connection_revision: entry.connection_revision,
                    connector: entry.connector,
                    model: entry.model,
                    name: entry.name,
                    catalog_revision: entry.catalog_revision,
                    retired: entry.retired,
                    enabled: entry.enabled,
                    refreshed_at: entry.refreshed_at,
                },
            )
            .collect())
    }
}

#[allow(clippy::too_many_arguments)]
fn seal_bridge_tokens(
    vault: &CredentialRecordVault,
    secret_id: Uuid,
    auth: &AuthContext,
    connection_id: Uuid,
    connector: AccountBridgeConnector,
    account_id: &str,
    credential_generation: i64,
    auth_generation: i64,
    tokens: &SensitiveAccountBridgeTokens,
    expires_at: u64,
) -> Result<String, AccountBridgeAuthorityError> {
    if credential_generation <= 0 || auth_generation < 0 {
        return Err(AccountBridgeAuthorityError::InvalidInput);
    }
    let header = StoredBridgeBindingRef {
        schema_version: 1,
        connection_id: connection_id.to_string(),
        connector_id: connector.as_str(),
        account_id,
        credential_generation,
        auth_generation,
        expires_at,
    };
    let mut header_count = BoundedCountWriter::new(1_023);
    serde_json::to_writer(&mut header_count, &header)
        .map_err(|_| AccountBridgeAuthorityError::InvalidInput)?;
    let token_bytes = tokens.as_json_bytes();
    let total_len = header_count
        .bytes
        .checked_add(1)
        .and_then(|n| n.checked_add(token_bytes.len()))
        .filter(|len| *len <= MAX_VAULT_ENVELOPE_BYTES)
        .ok_or(AccountBridgeAuthorityError::InvalidInput)?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(total_len));
    let fixed_capacity = plaintext.capacity();
    serde_json::to_writer(&mut *plaintext, &header)
        .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
    if plaintext.contains(&b'\n') {
        return Err(AccountBridgeAuthorityError::Corrupt);
    }
    plaintext.push(b'\n');
    plaintext.extend_from_slice(token_bytes);
    if plaintext.len() != total_len || plaintext.capacity() != fixed_capacity {
        return Err(AccountBridgeAuthorityError::Corrupt);
    }
    vault
        .seal(
            &secret_id,
            SecretKind::Model,
            SecretPrincipal::Actor(auth.actor().clone()),
            shared::vault_service_principal(connection_id),
            &SecretBytes::new(plaintext.to_vec()),
        )
        .map_err(|_| AccountBridgeAuthorityError::Corrupt)
}

#[allow(clippy::too_many_arguments)]
fn open_bridge_tokens(
    vault: &CredentialRecordVault,
    secret_id: Uuid,
    encrypted: &str,
    auth: &AuthContext,
    connection_id: Uuid,
    connector: AccountBridgeConnector,
    account_id: &str,
    credential_generation: i64,
    expected_auth_generation: i64,
) -> Result<OpenedAccountBridgeTokens, AccountBridgeAuthorityError> {
    let opened = vault
        .open(
            &secret_id,
            SecretKind::Model,
            SecretPrincipal::Actor(auth.actor().clone()),
            shared::vault_service_principal(connection_id),
            encrypted,
        )
        .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
    if opened.needs_migration() {
        return Err(AccountBridgeAuthorityError::Corrupt);
    }
    let plaintext = opened.into_secret();
    let bytes = plaintext.expose();
    if bytes.len() > MAX_VAULT_ENVELOPE_BYTES {
        return Err(AccountBridgeAuthorityError::Corrupt);
    }
    let split = bytes
        .iter()
        .position(|byte| *byte == b'\n')
        .ok_or(AccountBridgeAuthorityError::Corrupt)?;
    let (header_bytes, rest) = bytes.split_at(split);
    let token_bytes = &rest[1..];
    let binding: StoredBridgeBinding =
        serde_json::from_slice(header_bytes).map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
    if binding.schema_version != 1
        || binding.connection_id != connection_id.to_string()
        || binding.connector_id != connector.as_str()
        || binding.account_id != account_id
        || binding.credential_generation != credential_generation
        || binding.auth_generation != expected_auth_generation
    {
        return Err(AccountBridgeAuthorityError::Corrupt);
    }
    let tokens = SensitiveAccountBridgeTokens::from_json_bytes(token_bytes)
        .map_err(|_| AccountBridgeAuthorityError::Corrupt)?;
    Ok(OpenedAccountBridgeTokens {
        tokens,
        expires_at: binding.expires_at,
    })
}

async fn bounded_bridge_op<T>(
    session: &Arc<DetachedSession>,
    cancel: &CancellationToken,
    deadline: Instant,
    future: impl std::future::Future<Output = Result<T, AccountBridgeAuthorityError>>,
) -> Result<T, AccountBridgeAuthorityError> {
    shared::bounded_operation(
        session,
        cancel,
        deadline,
        || AccountBridgeAuthorityError::Cancelled,
        || AccountBridgeAuthorityError::Timeout,
        |error| {
            matches!(
                error,
                AccountBridgeAuthorityError::Cancelled
                    | AccountBridgeAuthorityError::Timeout
                    | AccountBridgeAuthorityError::Unavailable
                    | AccountBridgeAuthorityError::CommitUnknown
            )
        },
        future,
    )
    .await
}

fn bounded_text(value: &str, max_bytes: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_bytes
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

fn valid_catalog_model(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_MODEL_BYTES
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmybot_contracts::auth::{AuthContextBuilder, AuthGeneration};
    use openmybot_domain::vault::{KeyVersion, WrappingKey};

    fn auth_ctx(actor: &str, generation: u64) -> AuthContext {
        AuthContextBuilder::from_verified_session(
            DeploymentId::new("dep-bridge"),
            TenantId::new("tenant-bridge"),
            ActorId::new(actor),
            AuthGeneration::new(generation),
            false,
        )
        .with_role(Role::User)
        .build()
    }

    fn vault() -> CredentialRecordVault {
        CredentialRecordVault::single_key(
            TenantId::new("tenant-bridge"),
            KeyVersion::new(1),
            WrappingKey::from_bytes(vec![0x57; 32]).unwrap(),
        )
    }

    #[test]
    fn opaque_token_set_enforces_json_object_and_exact_64kib_boundary_with_redacted_debug() {
        let sentinel = "BRIDGE-OPAQUE-SECRET-TOKEN-VALUE";
        let valid = SensitiveAccountBridgeTokens::from_json_bytes(
            format!(r#"{{"access_token":"{sentinel}","nested":{{"k":1}}}}"#).as_bytes(),
        )
        .expect("valid opaque JSON object accepted");
        assert!(!format!("{valid:?}").contains(sentinel));
        assert!(format!("{valid:?}").contains("[redacted]"));

        // Non-object JSON values, invalid UTF-8, lone UTF-16 surrogates, and duplicate keys
        // (top-level, escaped, or nested) must all be rejected at entry.
        for bad in [
            br#"[]"#.as_slice(),
            br#""string""#.as_slice(),
            br#"123"#.as_slice(),
            br#"null"#.as_slice(),
            br#"true"#.as_slice(),
            br#"{"a":1}{"b":2}"#.as_slice(),
            br#""#.as_slice(),
            b"{\"k\":\"\xff\"}".as_slice(),
            br#"{"k":"\uD800"}"#.as_slice(),
            br#"{"\uD800":"v"}"#.as_slice(),
            br#"{"k":1,"k":2}"#.as_slice(),
            br#"{"a":1,"\u0061":2}"#.as_slice(),
            br#"{"outer":{"k":1,"k":2}}"#.as_slice(),
            br#"{"arr":[{"k":1,"k":2}]}"#.as_slice(),
        ] {
            assert_eq!(
                SensitiveAccountBridgeTokens::from_json_bytes(bad).unwrap_err(),
                AccountBridgeAuthorityError::InvalidInput
            );
        }

        // Valid escaped Unicode, surrogate pairs, numbers, booleans, arrays, and null are accepted.
        let complex = SensitiveAccountBridgeTokens::from_json_bytes(
            br#"{"emoji":"\uD83D\uDE00","n":null,"b":true,"nums":[1,-2,3.5]}"#,
        )
        .expect("valid complex JSON object accepted");
        assert!(complex.as_json_str().contains(r"\uD83D\uDE00"));

        // Exact 65_536-byte JSON object accepted; 65_537-byte rejected.
        let prefix = br#"{"k":""#;
        let suffix = br#""}"#;
        let mut at_limit = Vec::with_capacity(MAX_ACCOUNT_BRIDGE_TOKEN_SET_BYTES);
        at_limit.extend_from_slice(prefix);
        at_limit.resize(MAX_ACCOUNT_BRIDGE_TOKEN_SET_BYTES - suffix.len(), b'a');
        at_limit.extend_from_slice(suffix);
        assert_eq!(at_limit.len(), MAX_ACCOUNT_BRIDGE_TOKEN_SET_BYTES);
        let parsed = SensitiveAccountBridgeTokens::from_json_bytes(&at_limit)
            .expect("exact 64 KiB opaque token set must succeed");
        assert_eq!(parsed.as_json_bytes(), at_limit.as_slice());

        let mut over_limit = Vec::with_capacity(MAX_ACCOUNT_BRIDGE_TOKEN_SET_BYTES + 1);
        over_limit.extend_from_slice(prefix);
        over_limit.resize(MAX_ACCOUNT_BRIDGE_TOKEN_SET_BYTES + 1 - suffix.len(), b'a');
        over_limit.extend_from_slice(suffix);
        assert_eq!(over_limit.len(), MAX_ACCOUNT_BRIDGE_TOKEN_SET_BYTES + 1);
        assert_eq!(
            SensitiveAccountBridgeTokens::from_json_bytes(&over_limit).unwrap_err(),
            AccountBridgeAuthorityError::InvalidInput
        );
    }

    #[test]
    fn vault_envelope_binds_exact_generations_connector_account_and_owner() {
        let v = vault();
        let auth = auth_ctx("alice", 7);
        let conn = Uuid::from_u128(0x0057);
        let secret_id = Uuid::new_v4();
        let access_sentinel = "BRIDGE-UNIT-ACCESS-SENTINEL-0057";
        let refresh_sentinel = "BRIDGE-UNIT-REFRESH-SENTINEL-0057";
        let expires_at = 1_893_456_789_u64;
        let tokens = SensitiveAccountBridgeTokens::from_json_bytes(
            format!(
                r#"{{"access":"{access_sentinel}","refresh":"{refresh_sentinel}","vendor_meta":{{"plan":"pro"}}}}"#
            )
            .as_bytes(),
        )
        .unwrap();
        let sealed = seal_bridge_tokens(
            &v,
            secret_id,
            &auth,
            conn,
            AccountBridgeConnector::Openai,
            "acct-openai-1",
            3,
            7,
            &tokens,
            expires_at,
        )
        .unwrap();
        assert!(!sealed.contains(access_sentinel));
        assert!(!sealed.contains(refresh_sentinel));

        let opened = open_bridge_tokens(
            &v,
            secret_id,
            &sealed,
            &auth,
            conn,
            AccountBridgeConnector::Openai,
            "acct-openai-1",
            3,
            7,
        )
        .unwrap();
        assert_eq!(opened.tokens.as_json_bytes(), tokens.as_json_bytes());
        assert_eq!(opened.expires_at, expires_at);

        // Auth generation mismatch (e.g., after restore advancing users.auth_generation) fails.
        assert_eq!(
            open_bridge_tokens(
                &v,
                secret_id,
                &sealed,
                &auth_ctx("alice", 8),
                conn,
                AccountBridgeConnector::Openai,
                "acct-openai-1",
                3,
                8,
            )
            .unwrap_err(),
            AccountBridgeAuthorityError::Corrupt
        );
        // Credential generation, connector, account, secret_id, owner mismatches all fail.
        assert_eq!(
            open_bridge_tokens(
                &v,
                secret_id,
                &sealed,
                &auth,
                conn,
                AccountBridgeConnector::Anthropic,
                "acct-openai-1",
                3,
                7,
            )
            .unwrap_err(),
            AccountBridgeAuthorityError::Corrupt
        );
        assert_eq!(
            open_bridge_tokens(
                &v,
                secret_id,
                &sealed,
                &auth,
                conn,
                AccountBridgeConnector::Openai,
                "acct-other",
                3,
                7,
            )
            .unwrap_err(),
            AccountBridgeAuthorityError::Corrupt
        );
        assert_eq!(
            open_bridge_tokens(
                &v,
                secret_id,
                &sealed,
                &auth,
                conn,
                AccountBridgeConnector::Openai,
                "acct-openai-1",
                4,
                7,
            )
            .unwrap_err(),
            AccountBridgeAuthorityError::Corrupt
        );
        assert_eq!(
            open_bridge_tokens(
                &v,
                secret_id,
                &sealed,
                &auth_ctx("bob", 7),
                conn,
                AccountBridgeConnector::Openai,
                "acct-openai-1",
                3,
                7,
            )
            .unwrap_err(),
            AccountBridgeAuthorityError::Corrupt
        );
    }

    #[test]
    fn advisory_lock_domains_are_distinct_for_same_connection_uuid() {
        let id = Uuid::from_u128(0xdead_beef);
        assert_ne!(
            shared::advisory_key(shared::SDK_GATEWAY_LOCK_DOMAIN, id),
            shared::advisory_key(ACCOUNT_BRIDGE_LOCK_DOMAIN, id)
        );
    }
}
