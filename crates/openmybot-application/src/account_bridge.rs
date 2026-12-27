//! Application domain ports, use-case coordinator, and service boundary for built-in Account
//! Bridge administration and persisted model catalog queries (`spec revision R486`).
//!
//! Business state transitions live exclusively here; `openmybot-desktop` and `openmybot-infra` supply
//! transport, browser-opening, plugin-frame, and PostgreSQL/Vault adapters without duplicating
//! rules.

use std::any::Any;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use openmybot_contracts::account_bridge::{
    ACCOUNT_BRIDGE_MODEL_CATALOG_PAGE_SIZE, AccountBridgeConnection,
    AccountBridgeConnectionDisconnected, AccountBridgeConnectionList, AccountBridgeConnectionState,
    AccountBridgeConnector, AccountBridgeLoginAttempt, AccountBridgeLoginAttemptState,
    AccountBridgeLoginChallenge, AccountBridgeModelCatalogEntry, AccountBridgeModelCatalogPage,
    AccountBridgeModelCatalogPageRequest, AccountBridgeModelCatalogRefresh,
    AccountBridgeRemoteRevocation, BeginAccountBridgeLogin, DisconnectAccountBridgeConnection,
    MAX_ACCOUNT_BRIDGE_ACCOUNT_ID_BYTES, MAX_ACCOUNT_BRIDGE_CONNECTION_NAME_BYTES,
    MAX_ACCOUNT_BRIDGE_CONNECTIONS, MAX_ACCOUNT_BRIDGE_MODEL_BYTES,
    MAX_ACCOUNT_BRIDGE_MODEL_ID_BYTES, MAX_ACCOUNT_BRIDGE_MODEL_NAME_BYTES,
    MAX_ACCOUNT_BRIDGE_USER_CODE_BYTES, MAX_ACCOUNT_BRIDGE_VERIFICATION_URL_BYTES,
    RefreshAccountBridgeModelCatalog, decode_account_bridge_catalog_cursor,
    encode_account_bridge_catalog_cursor,
};
use openmybot_contracts::auth::{AuthContext, Role};
use openmybot_contracts::error::AppError;
use openmybot_contracts::ids::ActorId;
use openmybot_contracts::model_connections::ModelConnectionSource;
use openmybot_domain::vault::SecretBytes;
use time::OffsetDateTime;
use url::Url;
pub use uuid::Uuid;

/// Maximum model entries accepted from one plugin `models` reply.
pub const MAX_ACCOUNT_BRIDGE_FETCHED_MODELS: usize = 1_000;

/// Bounded timeout for the sole permit-holding initial model catalog sync right after
/// `complete_login_attempt` succeeds inside `get_login` (`spec revision R495`).
const INITIAL_CATALOG_SYNC_TIMEOUT: Duration = Duration::from_secs(10);

/// Challenge returned by [`AccountBridgePlugin::login_start`] or [`AccountBridgePlugin::login_poll`].
///
/// Custom [`fmt::Debug`] redacts `authorization_url` so OAuth state/nonce values never enter logs.
pub enum AccountBridgePluginChallenge {
    /// Host opens `authorization_url` directly in the system browser; never forwarded to the renderer.
    Browser {
        /// Strict `https://` vendor OAuth URL.
        authorization_url: String,
    },
    /// Host shows `user_code` next to `verification_url` and best-effort opens the URL.
    DeviceCode {
        /// Strict `https://` vendor device verification URL.
        verification_url: String,
        /// Short user-visible verification code.
        user_code: String,
    },
}

impl fmt::Debug for AccountBridgePluginChallenge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Browser { .. } => {
                formatter.write_str("AccountBridgePluginChallenge::Browser([redacted])")
            }
            Self::DeviceCode {
                verification_url,
                user_code,
            } => formatter
                .debug_struct("AccountBridgePluginChallenge::DeviceCode")
                .field("verification_url", verification_url)
                .field("user_code", user_code)
                .finish(),
        }
    }
}

/// Poll outcome returned by [`AccountBridgePlugin::login_poll`].
pub enum AccountBridgePluginPoll {
    /// Login is still waiting on the user or vendor.
    Pending(AccountBridgePluginChallenge),
    /// Vendor completed login and returned an opaque JSON-object token set and refresh timestamp.
    Completed {
        /// Vendor account identifier.
        account_id: String,
        /// Opaque UTF-8 JSON-object token set bytes held in zeroizing memory.
        token_set: SecretBytes,
        /// Unix seconds when the host should refresh.
        expires_at: u64,
    },
}

impl fmt::Debug for AccountBridgePluginPoll {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pending(challenge) => formatter
                .debug_tuple("AccountBridgePluginPoll::Pending")
                .field(challenge)
                .finish(),
            Self::Completed {
                account_id,
                expires_at,
                ..
            } => formatter
                .debug_struct("AccountBridgePluginPoll::Completed")
                .field("account_id", account_id)
                .field("token_set", &"[redacted]")
                .field("expires_at", expires_at)
                .finish(),
        }
    }
}

/// Refreshed opaque token set and refresh timestamp returned by [`AccountBridgePlugin::refresh`].
pub struct AccountBridgePluginRefreshed {
    /// Opaque UTF-8 JSON-object token set bytes held in zeroizing memory.
    pub token_set: SecretBytes,
    /// Unix seconds when the host should refresh next.
    pub expires_at: u64,
}

impl fmt::Debug for AccountBridgePluginRefreshed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AccountBridgePluginRefreshed")
            .field("token_set", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// One model entry returned by [`AccountBridgePlugin::fetch_models`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountBridgeFetchedModel {
    /// Connector model identifier.
    pub id: String,
    /// User-visible display name.
    pub display_name: String,
}

/// Closed error family for [`AccountBridgePlugin`]; never carries upstream bodies or tokens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountBridgePluginError {
    /// Active access credentials expired and require a single strict refresh.
    CredentialExpired,
    /// Vendor rejected authorization or login credentials.
    AuthInvalid,
    /// Upstream vendor or plugin returned malformed or failing output.
    VendorFailure,
    /// Plugin subprocess or runtime dependency is unavailable.
    Unavailable,
    /// Operation was cancelled before completion.
    Cancelled,
    /// Operation exceeded its bounded deadline.
    Timeout,
}

/// Host plugin adapter port for built-in Account Bridge operations (implemented on top of the
/// supervisor in `069` without adding `openmybot-account-bridge` as a dependency of this crate).
#[async_trait]
pub trait AccountBridgePlugin: Send + Sync {
    /// Send `login_start` for a host-persisted attempt.
    async fn login_start(
        &self,
        attempt_id: Uuid,
        connector: AccountBridgeConnector,
    ) -> Result<AccountBridgePluginChallenge, AccountBridgePluginError>;

    /// Send `login_poll` for an in-flight attempt.
    async fn login_poll(
        &self,
        attempt_id: Uuid,
    ) -> Result<AccountBridgePluginPoll, AccountBridgePluginError>;

    /// Send `login_cancel` so the plugin tears down any callback listener.
    async fn login_cancel(&self, attempt_id: Uuid) -> Result<(), AccountBridgePluginError>;

    /// Load `current_token_set` at `credential_generation` and execute one `refresh` exchange.
    async fn refresh(
        &self,
        connection_id: Uuid,
        connector: AccountBridgeConnector,
        credential_generation: u64,
        current_token_set: &SecretBytes,
    ) -> Result<AccountBridgePluginRefreshed, AccountBridgePluginError>;

    /// Load `token_set` at `credential_generation` and query the connector's available models.
    async fn fetch_models(
        &self,
        connection_id: Uuid,
        connector: AccountBridgeConnector,
        credential_generation: u64,
        token_set: &SecretBytes,
    ) -> Result<Vec<AccountBridgeFetchedModel>, AccountBridgePluginError>;

    /// Send a single, non-retried post-disconnect `revoke` call and report its independent outcome.
    async fn revoke(
        &self,
        connection_id: Uuid,
        connector: AccountBridgeConnector,
        token_set: &SecretBytes,
    ) -> AccountBridgeRemoteRevocation;
}

/// Closed error for [`AccountBridgeBrowserOpener`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountBridgeBrowserOpenError {
    /// System browser could not be launched within the bounded timeout.
    Unavailable,
}

/// Native host port for opening a validated `https://` URL in the user's system browser.
#[async_trait]
pub trait AccountBridgeBrowserOpener: Send + Sync {
    /// Open one already-validated `https://` URL directly without a shell.
    async fn open_https_url(&self, https_url: &str) -> Result<(), AccountBridgeBrowserOpenError>;
}

/// Validate one external OAuth/device URL strictly before calling [`AccountBridgeBrowserOpener`]
/// or exposing a `DeviceCode` verification URL.
#[must_use]
pub fn validate_account_bridge_https_url(raw: &str) -> bool {
    if raw.is_empty()
        || raw.len() > MAX_ACCOUNT_BRIDGE_VERIFICATION_URL_BYTES
        || raw.starts_with('-')
        || raw.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return false;
    }
    let Ok(parsed) = Url::parse(raw) else {
        return false;
    };
    parsed.scheme() == "https"
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.has_host()
}

/// Non-`Clone`, non-serializable opaque permit tying one persisted login attempt to its active
/// owner session in [`AccountBridgeCoordinator`].
pub struct AccountBridgeAttemptPermit {
    attempt_id: Uuid,
    connector: AccountBridgeConnector,
    target_connection_id: Option<Uuid>,
    created_at: OffsetDateTime,
    expires_at: OffsetDateTime,
    inner: Box<dyn Any + Send + Sync>,
}

impl AccountBridgeAttemptPermit {
    /// Construct an opaque permit wrapping an authority-specific token (for `AccountBridgeAuthority`
    /// implementations).
    #[must_use]
    pub fn new<T: Send + Sync + 'static>(
        attempt_id: Uuid,
        connector: AccountBridgeConnector,
        target_connection_id: Option<Uuid>,
        created_at: OffsetDateTime,
        expires_at: OffsetDateTime,
        inner: T,
    ) -> Self {
        Self {
            attempt_id,
            connector,
            target_connection_id,
            created_at,
            expires_at,
            inner: Box::new(inner),
        }
    }

    /// Host-minted login attempt UUID.
    #[must_use]
    pub const fn attempt_id(&self) -> Uuid {
        self.attempt_id
    }

    /// Connector bound to this attempt.
    #[must_use]
    pub const fn connector(&self) -> AccountBridgeConnector {
        self.connector
    }

    /// Existing connection UUID when re-authenticating, or `None` when enrolling.
    #[must_use]
    pub const fn target_connection_id(&self) -> Option<Uuid> {
        self.target_connection_id
    }

    /// Persisted attempt creation timestamp.
    #[must_use]
    pub const fn created_at(&self) -> OffsetDateTime {
        self.created_at
    }

    /// Persisted 10-minute expiration timestamp.
    #[must_use]
    pub const fn expires_at(&self) -> OffsetDateTime {
        self.expires_at
    }

    /// Consume the permit and downcast its authority-private inner handle.
    pub fn into_inner<T: Send + Sync + 'static>(self) -> Result<T, Self> {
        match self.inner.downcast::<T>() {
            Ok(boxed) => Ok(*boxed),
            Err(inner) => Err(Self {
                attempt_id: self.attempt_id,
                connector: self.connector,
                target_connection_id: self.target_connection_id,
                created_at: self.created_at,
                expires_at: self.expires_at,
                inner,
            }),
        }
    }
}

impl fmt::Debug for AccountBridgeAttemptPermit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AccountBridgeAttemptPermit")
            .field("attempt_id", &self.attempt_id)
            .field("connector", &self.connector)
            .field("target_connection_id", &self.target_connection_id)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Non-secret connection record projected by [`AccountBridgeAuthority`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountBridgeConnectionRecord {
    /// Connection UUID.
    pub id: Uuid,
    /// User-visible connection display name.
    pub name: String,
    /// Built-in connector identifier.
    pub connector: AccountBridgeConnector,
    /// Vendor account identifier.
    pub account_id: String,
    /// Whether the connection is enabled.
    pub enabled: bool,
    /// Positive connection revision.
    pub revision: i64,
    /// Positive credential generation.
    pub credential_generation: i64,
    /// Effective state for the current actor generation (`auth_generation` mismatch already folded to `AuthRequired`).
    pub state: AccountBridgeConnectionState,
    /// Creation timestamp.
    pub created_at: OffsetDateTime,
    /// Last update timestamp.
    pub updated_at: OffsetDateTime,
}

impl AccountBridgeConnectionRecord {
    fn into_dto(self) -> AccountBridgeConnection {
        AccountBridgeConnection {
            id: self.id.to_string(),
            source: ModelConnectionSource::AccountBridge,
            name: self.name,
            connector: self.connector,
            account_id: self.account_id,
            enabled: self.enabled,
            revision: self.revision,
            credential_generation: self.credential_generation,
            needs_login: self.state != AccountBridgeConnectionState::Ready,
            state: self.state,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

/// Non-secret login attempt record projected by [`AccountBridgeAuthority`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountBridgeLoginAttemptRecord {
    /// Attempt UUID.
    pub id: Uuid,
    /// Built-in connector identifier.
    pub connector: AccountBridgeConnector,
    /// Target or committed connection UUID.
    pub connection_id: Option<Uuid>,
    /// Persisted lifecycle state.
    pub state: AccountBridgeLoginAttemptState,
    /// Creation timestamp.
    pub created_at: OffsetDateTime,
    /// 10-minute expiration timestamp.
    pub expires_at: OffsetDateTime,
    /// Terminal completion timestamp.
    pub completed_at: Option<OffsetDateTime>,
}

/// Input payload for [`AccountBridgeAuthority::complete_login_attempt`].
pub struct AccountBridgeLoginCompletion<'a> {
    /// Validated user-visible connection name.
    pub connection_name: &'a str,
    /// Validated vendor account identifier.
    pub account_id: &'a str,
    /// Opaque UTF-8 JSON-object token set bytes.
    pub token_set: &'a SecretBytes,
    /// Unix seconds when the host should refresh.
    pub expires_at: u64,
}

/// Ready connection credentials opened from Vault for plugin operations.
pub struct AccountBridgeReadyCredentials {
    /// Current ready connection record.
    pub connection: AccountBridgeConnectionRecord,
    /// Opaque UTF-8 JSON-object token set bytes.
    pub token_set: SecretBytes,
    /// Persisted refresh timestamp (`Unix seconds`).
    pub expires_at: u64,
}

impl fmt::Debug for AccountBridgeReadyCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AccountBridgeReadyCredentials")
            .field("connection", &self.connection)
            .field("token_set", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Active strict refresh session handle holding the durable `rotation_pending` state and advisory
/// lock. Dropping without [`Self::commit_refresh`] leaves `rotation_pending` durably persisted.
#[async_trait]
pub trait AccountBridgeRefreshHandle: Send + Sync {
    /// Persisted refresh operation UUID.
    fn operation_id(&self) -> Uuid;
    /// Credential generation held before refresh.
    fn source_generation(&self) -> i64;
    /// Next credential generation reserved for refresh commit.
    fn target_generation(&self) -> i64;
    /// Durably mark `token_admitted_at` immediately before dispatching `refresh` to the plugin.
    async fn admit_refresh_send(&mut self) -> Result<(), AccountBridgeAuthorityPortError>;
    /// Stage, readback-verify, commit, and post-commit-verify refreshed opaque tokens and `expires_at`.
    async fn commit_refresh(
        self: Box<Self>,
        new_token_set: &SecretBytes,
        expires_at: u64,
    ) -> Result<AccountBridgeConnectionRecord, AccountBridgeAuthorityPortError>;
}

/// Opened strict refresh start bundle returned by [`AccountBridgeAuthority::begin_refresh`].
pub struct AccountBridgeRefreshStart {
    /// Active strict refresh handle.
    pub session: Box<dyn AccountBridgeRefreshHandle>,
    /// Current opaque token set loaded from Vault.
    pub current_token_set: SecretBytes,
    /// Persisted refresh timestamp (`Unix seconds`).
    pub expires_at: u64,
}

impl fmt::Debug for AccountBridgeRefreshStart {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AccountBridgeRefreshStart")
            .field("operation_id", &self.session.operation_id())
            .field("source_generation", &self.session.source_generation())
            .field("target_generation", &self.session.target_generation())
            .field("current_token_set", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Local disconnect outcome returned by [`AccountBridgeAuthority::disconnect_local`].
pub struct AccountBridgeDisconnectRecord {
    /// Disconnected connection UUID.
    pub connection_id: Uuid,
    /// Built-in connector.
    pub connector: AccountBridgeConnector,
    /// New positive revision.
    pub revision: i64,
    /// New positive credential generation.
    pub credential_generation: i64,
    /// Present only when the connection was operable before local disconnect, for one-shot revoke.
    pub revoke_token_set: Option<SecretBytes>,
}

impl fmt::Debug for AccountBridgeDisconnectRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AccountBridgeDisconnectRecord")
            .field("connection_id", &self.connection_id)
            .field("connector", &self.connector)
            .field("revision", &self.revision)
            .field("credential_generation", &self.credential_generation)
            .field("has_revoke_token_set", &self.revoke_token_set.is_some())
            .finish()
    }
}

/// Validated model catalog entry input passed to [`AccountBridgeAuthority::refresh_model_catalog`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountBridgeCatalogItemInput {
    /// Connector model identifier.
    pub model: String,
    /// Trimmed display name.
    pub name: String,
}

/// Persisted model catalog row returned by [`AccountBridgeAuthority::list_model_catalog`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountBridgeCatalogRow {
    /// Exact `account_bridge:<connection_id>:<model>`.
    pub model_id: String,
    /// Owning connection UUID.
    pub connection_id: Uuid,
    /// Owning connection revision.
    pub connection_revision: i64,
    /// Built-in connector.
    pub connector: AccountBridgeConnector,
    /// Connector model identifier.
    pub model: String,
    /// Display name.
    pub name: String,
    /// Positive catalog entry revision.
    pub catalog_revision: i64,
    /// Whether the model is retired.
    pub retired: bool,
    /// True iff `!retired` and the owning connection is enabled, ready, and current-generation.
    pub enabled: bool,
    /// Last refresh timestamp.
    pub refreshed_at: OffsetDateTime,
}

/// Summary returned by [`AccountBridgeAuthority::refresh_model_catalog`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountBridgeCatalogRefreshRecord {
    /// Verified connection revision at commit.
    pub connection_revision: i64,
    /// Active persisted model count.
    pub active_count: usize,
    /// Retired persisted model count.
    pub retired_count: usize,
    /// Authoritative commit timestamp.
    pub refreshed_at: OffsetDateTime,
}

/// Closed persistence authority error family for [`AccountBridgeAuthority`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountBridgeAuthorityPortError {
    /// Input failed boundary validation.
    InvalidInput,
    /// Connection or attempt does not exist or belongs to another actor.
    NotVisible,
    /// Connection or attempt requires re-authentication (`auth_generation` mismatch or `auth_required`).
    AuthRequired,
    /// Connection is stuck in `rotation_pending` until re-authenticated.
    RotationPending,
    /// Login attempt is already closed (`completed`, `cancelled`, `expired`, or `failed`).
    AttemptClosed,
    /// Optimistic concurrency revision or state conflict.
    Conflict,
    /// Database or Vault dependency unavailable.
    Unavailable,
    /// Operation cancelled.
    Cancelled,
    /// Operation timed out.
    Timeout,
    /// In-flight state requires reconciliation before retrying.
    ReconciliationRequired,
    /// Commit acknowledgement was lost; outcome is unknown.
    CommitUnknown,
    /// Stored state failed integrity/binding verification.
    Corrupt,
}

/// Persistent PostgreSQL + Vault authority port for built-in Account Bridge operations.
#[async_trait]
pub trait AccountBridgeAuthority: Send + Sync {
    /// Persist a new 10-minute login attempt before sending `login_start` to the plugin.
    async fn begin_login_attempt(
        &self,
        auth: &AuthContext,
        connector: AccountBridgeConnector,
        target_connection_id: Option<Uuid>,
    ) -> Result<AccountBridgeAttemptPermit, AccountBridgeAuthorityPortError>;

    /// Read one persisted login attempt owned by `auth`.
    async fn get_login_attempt(
        &self,
        auth: &AuthContext,
        attempt_id: Uuid,
    ) -> Result<AccountBridgeLoginAttemptRecord, AccountBridgeAuthorityPortError>;

    /// Transition one pending login attempt to `cancelled`.
    async fn cancel_login_attempt(
        &self,
        auth: &AuthContext,
        attempt_id: Uuid,
    ) -> Result<(), AccountBridgeAuthorityPortError>;

    /// Transition one pending login attempt to `failed`.
    async fn fail_login_attempt(
        &self,
        auth: &AuthContext,
        attempt_id: Uuid,
    ) -> Result<(), AccountBridgeAuthorityPortError>;

    /// Atomically transition one pending login attempt to `expired` when `clock_timestamp() >= expires_at`.
    /// Returns `Ok(true)` iff this call transitioned the row from `pending` to `expired`.
    async fn expire_login_attempt(
        &self,
        auth: &AuthContext,
        attempt_id: Uuid,
    ) -> Result<bool, AccountBridgeAuthorityPortError>;

    /// Commit verified login credentials into Vault + PostgreSQL, consuming `permit`.
    async fn complete_login_attempt(
        &self,
        auth: &AuthContext,
        permit: AccountBridgeAttemptPermit,
        completion: AccountBridgeLoginCompletion<'_>,
    ) -> Result<AccountBridgeConnectionRecord, AccountBridgeAuthorityPortError>;

    /// List all non-deleted connections owned by `auth` (folding stale `auth_generation` to `AuthRequired`).
    async fn list_connections(
        &self,
        auth: &AuthContext,
    ) -> Result<Vec<AccountBridgeConnectionRecord>, AccountBridgeAuthorityPortError>;

    /// Read one non-deleted connection owned by `auth` (folding stale `auth_generation` to `AuthRequired`).
    async fn get_connection(
        &self,
        auth: &AuthContext,
        connection_id: Uuid,
    ) -> Result<AccountBridgeConnectionRecord, AccountBridgeAuthorityPortError>;

    /// Durably disconnect locally (verifying `expected_revision`), retiring secrets without `DELETE`.
    async fn disconnect_local(
        &self,
        auth: &AuthContext,
        connection_id: Uuid,
        expected_revision: i64,
    ) -> Result<AccountBridgeDisconnectRecord, AccountBridgeAuthorityPortError>;

    /// Open ready Vault credentials + `expires_at` after verifying actor currency and operability.
    async fn load_ready_credentials(
        &self,
        auth: &AuthContext,
        connection_id: Uuid,
        expected_revision: Option<i64>,
    ) -> Result<AccountBridgeReadyCredentials, AccountBridgeAuthorityPortError>;

    /// Durably begin strict refresh (`rotation_pending` + advisory lock) before dispatching `refresh`.
    async fn begin_refresh(
        &self,
        auth: &AuthContext,
        connection_id: Uuid,
        expected_revision: i64,
    ) -> Result<AccountBridgeRefreshStart, AccountBridgeAuthorityPortError>;

    /// Replace one ready connection's persisted model catalog inventory.
    ///
    /// When `expected_credential_generation` is `Some(expected_gen)` (`spec revision R495`),
    /// the write transaction rejects stale-generation writes with `Conflict`.
    async fn refresh_model_catalog(
        &self,
        auth: &AuthContext,
        connection_id: Uuid,
        expected_revision: i64,
        expected_credential_generation: Option<i64>,
        items: &[AccountBridgeCatalogItemInput],
    ) -> Result<AccountBridgeCatalogRefreshRecord, AccountBridgeAuthorityPortError>;

    /// List persisted model catalog rows in `"C"` collation keyset order.
    async fn list_model_catalog(
        &self,
        auth: &AuthContext,
        connection_id: Option<Uuid>,
        include_retired: bool,
        after_model_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<AccountBridgeCatalogRow>, AccountBridgeAuthorityPortError>;
}

/// Object-safe administration service mounted on [`crate::OpenMyBotApplication`].
#[async_trait]
pub trait AccountBridgeAdministration: Send + Sync {
    /// Handle [`openmybot_contracts::command::AppCommand::ListAccountBridgeConnections`].
    async fn list_connections(
        &self,
        auth: &AuthContext,
    ) -> Result<AccountBridgeConnectionList, AppError>;

    /// Handle [`openmybot_contracts::command::AppCommand::BeginAccountBridgeLogin`].
    async fn begin_login(
        &self,
        auth: &AuthContext,
        input: BeginAccountBridgeLogin,
    ) -> Result<AccountBridgeLoginAttempt, AppError>;

    /// Handle [`openmybot_contracts::command::AppCommand::GetAccountBridgeLogin`].
    async fn get_login(
        &self,
        auth: &AuthContext,
        attempt_id: String,
    ) -> Result<AccountBridgeLoginAttempt, AppError>;

    /// Handle [`openmybot_contracts::command::AppCommand::CancelAccountBridgeLogin`].
    async fn cancel_login(
        &self,
        auth: &AuthContext,
        attempt_id: String,
    ) -> Result<AccountBridgeLoginAttempt, AppError>;

    /// Handle [`openmybot_contracts::command::AppCommand::DisconnectAccountBridgeConnection`].
    async fn disconnect_connection(
        &self,
        auth: &AuthContext,
        input: DisconnectAccountBridgeConnection,
    ) -> Result<AccountBridgeConnectionDisconnected, AppError>;

    /// Handle [`openmybot_contracts::command::AppCommand::RefreshAccountBridgeModelCatalog`].
    async fn refresh_model_catalog(
        &self,
        auth: &AuthContext,
        input: RefreshAccountBridgeModelCatalog,
    ) -> Result<AccountBridgeModelCatalogRefresh, AppError>;

    /// Handle [`openmybot_contracts::command::AppCommand::ListAccountBridgeModelCatalog`].
    async fn list_model_catalog(
        &self,
        auth: &AuthContext,
        request: AccountBridgeModelCatalogPageRequest,
    ) -> Result<AccountBridgeModelCatalogPage, AppError>;
}

struct InFlightAttempt {
    permit: AccountBridgeAttemptPermit,
    owner_actor: ActorId,
    requested_name: Option<String>,
    challenge: AccountBridgeLoginChallenge,
}

type AttemptSlot = Arc<tokio::sync::Mutex<Option<InFlightAttempt>>>;

/// Single use-case coordinator orchestrating [`AccountBridgeAuthority`], [`AccountBridgePlugin`],
/// and [`AccountBridgeBrowserOpener`] across all seven Account Bridge commands.
pub struct AccountBridgeCoordinator {
    authority: Arc<dyn AccountBridgeAuthority>,
    plugin: Arc<dyn AccountBridgePlugin>,
    browser_opener: Arc<dyn AccountBridgeBrowserOpener>,
    slots: Mutex<BTreeMap<Uuid, AttemptSlot>>,
}

impl AccountBridgeCoordinator {
    /// Assemble the coordinator from its three typed ports.
    #[must_use]
    pub fn new(
        authority: Arc<dyn AccountBridgeAuthority>,
        plugin: Arc<dyn AccountBridgePlugin>,
        browser_opener: Arc<dyn AccountBridgeBrowserOpener>,
    ) -> Self {
        Self {
            authority,
            plugin,
            browser_opener,
            slots: Mutex::new(BTreeMap::new()),
        }
    }

    fn insert_slot(&self, attempt_id: Uuid, in_flight: InFlightAttempt) {
        let mut map = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, slot| slot.try_lock().map_or(true, |guard| guard.is_some()));
        map.insert(
            attempt_id,
            Arc::new(tokio::sync::Mutex::new(Some(in_flight))),
        );
    }

    fn get_slot(&self, attempt_id: Uuid) -> Option<AttemptSlot> {
        let map = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&attempt_id).cloned()
    }

    fn remove_slot(&self, attempt_id: Uuid) {
        let mut map = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&attempt_id);
    }

    async fn perform_strict_refresh(
        &self,
        auth: &AuthContext,
        connection_id: Uuid,
        expected_revision: i64,
        connector: AccountBridgeConnector,
    ) -> Result<(i64, SecretBytes), AppError> {
        let mut start = self
            .authority
            .begin_refresh(auth, connection_id, expected_revision)
            .await
            .map_err(map_authority_error)?;
        let from_gen =
            u64::try_from(start.session.source_generation()).map_err(|_| unavailable())?;
        start
            .session
            .admit_refresh_send()
            .await
            .map_err(map_authority_error)?;
        match self
            .plugin
            .refresh(connection_id, connector, from_gen, &start.current_token_set)
            .await
        {
            Ok(refreshed) => {
                let updated = start
                    .session
                    .commit_refresh(&refreshed.token_set, refreshed.expires_at)
                    .await
                    .map_err(map_authority_error)?;
                Ok((updated.credential_generation, refreshed.token_set))
            }
            Err(error) => {
                // Intentionally drop `start.session` without committing: connection stays durably
                // `rotation_pending` so no stale refresh token is ever re-sent.
                drop(start);
                Err(map_plugin_error(error))
            }
        }
    }

    async fn sanitize_challenge_on_start(
        &self,
        challenge: AccountBridgePluginChallenge,
    ) -> Result<AccountBridgeLoginChallenge, AppError> {
        match challenge {
            AccountBridgePluginChallenge::Browser { authorization_url } => {
                if !validate_account_bridge_https_url(&authorization_url) {
                    return Err(vendor_failure());
                }
                self.browser_opener
                    .open_https_url(&authorization_url)
                    .await
                    .map_err(|_| browser_unavailable())?;
                Ok(AccountBridgeLoginChallenge::Browser)
            }
            AccountBridgePluginChallenge::DeviceCode {
                verification_url,
                user_code,
            } => {
                if !validate_account_bridge_https_url(&verification_url)
                    || !bounded_text(&user_code, MAX_ACCOUNT_BRIDGE_USER_CODE_BYTES)
                {
                    return Err(vendor_failure());
                }
                let _ = self.browser_opener.open_https_url(&verification_url).await;
                Ok(AccountBridgeLoginChallenge::DeviceCode {
                    verification_url,
                    user_code,
                })
            }
        }
    }

    fn sanitize_challenge_on_poll(
        challenge: AccountBridgePluginChallenge,
    ) -> Result<AccountBridgeLoginChallenge, AppError> {
        match challenge {
            AccountBridgePluginChallenge::Browser { authorization_url } => {
                if !validate_account_bridge_https_url(&authorization_url) {
                    return Err(vendor_failure());
                }
                Ok(AccountBridgeLoginChallenge::Browser)
            }
            AccountBridgePluginChallenge::DeviceCode {
                verification_url,
                user_code,
            } => {
                if !validate_account_bridge_https_url(&verification_url)
                    || !bounded_text(&user_code, MAX_ACCOUNT_BRIDGE_USER_CODE_BYTES)
                {
                    return Err(vendor_failure());
                }
                Ok(AccountBridgeLoginChallenge::DeviceCode {
                    verification_url,
                    user_code,
                })
            }
        }
    }
}

#[async_trait]
impl AccountBridgeAdministration for AccountBridgeCoordinator {
    async fn list_connections(
        &self,
        auth: &AuthContext,
    ) -> Result<AccountBridgeConnectionList, AppError> {
        require_actor(auth)?;
        let rows = self
            .authority
            .list_connections(auth)
            .await
            .map_err(map_authority_error)?;
        if rows.len() > MAX_ACCOUNT_BRIDGE_CONNECTIONS {
            return Err(unavailable());
        }
        let connections = rows
            .into_iter()
            .map(AccountBridgeConnectionRecord::into_dto)
            .collect();
        let list = AccountBridgeConnectionList { connections };
        if !list.is_valid() {
            return Err(unavailable());
        }
        Ok(list)
    }

    async fn begin_login(
        &self,
        auth: &AuthContext,
        input: BeginAccountBridgeLogin,
    ) -> Result<AccountBridgeLoginAttempt, AppError> {
        require_actor(auth)?;
        if !input.is_valid() {
            return Err(AppError::MalformedPayload { field: "body" });
        }
        let target_connection_id = match input.connection_id.as_deref() {
            Some(raw) => Some(parse_uuid(raw, "connection_id")?),
            None => None,
        };
        let requested_name = match (input.name, target_connection_id) {
            (Some(name), _) => Some(name),
            (None, Some(cid)) => {
                let existing = self
                    .authority
                    .get_connection(auth, cid)
                    .await
                    .map_err(map_authority_error)?;
                if existing.connector != input.connector {
                    return Err(connection_conflict());
                }
                Some(existing.name)
            }
            (None, None) => None,
        };

        let permit = self
            .authority
            .begin_login_attempt(auth, input.connector, target_connection_id)
            .await
            .map_err(map_authority_error)?;
        let attempt_id = permit.attempt_id();
        let created_at = permit.created_at();
        let expires_at = permit.expires_at();

        let plugin_challenge = match self.plugin.login_start(attempt_id, input.connector).await {
            Ok(challenge) => challenge,
            Err(error) => {
                let _ = self.plugin.login_cancel(attempt_id).await;
                let _ = self.authority.fail_login_attempt(auth, attempt_id).await;
                return Err(map_plugin_error(error));
            }
        };

        let public_challenge = match self.sanitize_challenge_on_start(plugin_challenge).await {
            Ok(challenge) => challenge,
            Err(error) => {
                let _ = self.plugin.login_cancel(attempt_id).await;
                if matches!(
                    error,
                    AppError::DependencyUnavailable {
                        dependency: "account_bridge_browser"
                    }
                ) {
                    let _ = self.authority.cancel_login_attempt(auth, attempt_id).await;
                } else {
                    let _ = self.authority.fail_login_attempt(auth, attempt_id).await;
                }
                return Err(error);
            }
        };

        self.insert_slot(
            attempt_id,
            InFlightAttempt {
                permit,
                owner_actor: auth.actor().clone(),
                requested_name,
                challenge: public_challenge.clone(),
            },
        );

        let reply = AccountBridgeLoginAttempt {
            attempt_id: attempt_id.to_string(),
            connector: input.connector,
            connection_id: target_connection_id.map(|id| id.to_string()),
            state: AccountBridgeLoginAttemptState::Pending,
            challenge: Some(public_challenge),
            connection: None,
            created_at,
            expires_at,
            completed_at: None,
        };
        if !reply.is_valid() {
            return Err(unavailable());
        }
        Ok(reply)
    }

    async fn get_login(
        &self,
        auth: &AuthContext,
        attempt_id_raw: String,
    ) -> Result<AccountBridgeLoginAttempt, AppError> {
        require_actor(auth)?;
        let attempt_id = parse_uuid(&attempt_id_raw, "attempt_id")?;

        // Check authorization and attempt existence before touching any in-memory slot.
        let record = self
            .authority
            .get_login_attempt(auth, attempt_id)
            .await
            .map_err(map_authority_error)?;
        let slot_arc = self.get_slot(attempt_id);

        let Some(slot_arc) = slot_arc else {
            if record.state != AccountBridgeLoginAttemptState::Pending {
                return self.build_terminal_attempt_reply(auth, record, None).await;
            }
            // Host restarted or lost in-memory attempt permit; expire if overdue, else mark failed.
            if OffsetDateTime::now_utc() >= record.expires_at {
                let _ = self.authority.expire_login_attempt(auth, attempt_id).await;
            } else {
                let _ = self.authority.fail_login_attempt(auth, attempt_id).await;
            }
            let updated = self
                .authority
                .get_login_attempt(auth, attempt_id)
                .await
                .map_err(map_authority_error)?;
            return self.build_terminal_attempt_reply(auth, updated, None).await;
        };

        // Hold the per-attempt mutex before checking terminal state so concurrent pollers
        // serialize behind an in-flight `complete_login_attempt` + initial catalog sync
        // (`spec revision R495`).
        let mut guard = slot_arc.lock().await;
        let record = self
            .authority
            .get_login_attempt(auth, attempt_id)
            .await
            .map_err(map_authority_error)?;
        if record.state != AccountBridgeLoginAttemptState::Pending {
            *guard = None;
            drop(guard);
            self.remove_slot(attempt_id);
            return self.build_terminal_attempt_reply(auth, record, None).await;
        }

        if OffsetDateTime::now_utc() >= record.expires_at {
            let _ = self.authority.expire_login_attempt(auth, attempt_id).await;
            *guard = None;
            drop(guard);
            self.remove_slot(attempt_id);
            let _ = self.plugin.login_cancel(attempt_id).await;
            let updated = self
                .authority
                .get_login_attempt(auth, attempt_id)
                .await
                .map_err(map_authority_error)?;
            return self.build_terminal_attempt_reply(auth, updated, None).await;
        }

        if guard
            .as_ref()
            .is_none_or(|in_flight| &in_flight.owner_actor != auth.actor())
        {
            *guard = None;
            drop(guard);
            self.remove_slot(attempt_id);
            let _ = self.authority.fail_login_attempt(auth, attempt_id).await;
            let updated = self
                .authority
                .get_login_attempt(auth, attempt_id)
                .await
                .map_err(map_authority_error)?;
            return self.build_terminal_attempt_reply(auth, updated, None).await;
        }

        match self.plugin.login_poll(attempt_id).await {
            Ok(AccountBridgePluginPoll::Pending(plugin_challenge)) => {
                let sanitized = Self::sanitize_challenge_on_poll(plugin_challenge)?;
                if let Some(in_flight) = guard.as_mut() {
                    in_flight.challenge = sanitized.clone();
                }
                let reply = AccountBridgeLoginAttempt {
                    attempt_id: record.id.to_string(),
                    connector: record.connector,
                    connection_id: record.connection_id.map(|id| id.to_string()),
                    state: AccountBridgeLoginAttemptState::Pending,
                    challenge: Some(sanitized),
                    connection: None,
                    created_at: record.created_at,
                    expires_at: record.expires_at,
                    completed_at: None,
                };
                if !reply.is_valid() {
                    return Err(unavailable());
                }
                Ok(reply)
            }
            Ok(AccountBridgePluginPoll::Completed {
                account_id,
                token_set,
                expires_at,
            }) => {
                let Some(in_flight) = guard.take() else {
                    drop(guard);
                    self.remove_slot(attempt_id);
                    let updated = self
                        .authority
                        .get_login_attempt(auth, attempt_id)
                        .await
                        .map_err(map_authority_error)?;
                    return self.build_terminal_attempt_reply(auth, updated, None).await;
                };

                // Keep `guard` locked (and `slot_arc` installed) across `complete_login_attempt`
                // and `sync_initial_catalog_best_effort` so a concurrent poller neither races into
                // `fail_login_attempt` nor observes `Completed` before initial models are stored.
                if !bounded_text(&account_id, MAX_ACCOUNT_BRIDGE_ACCOUNT_ID_BYTES) {
                    let _ = self.authority.fail_login_attempt(auth, attempt_id).await;
                    drop(guard);
                    self.remove_slot(attempt_id);
                    return Err(vendor_failure());
                }
                let connection_name = in_flight
                    .requested_name
                    .unwrap_or_else(|| default_connection_name(record.connector, &account_id));
                match self
                    .authority
                    .complete_login_attempt(
                        auth,
                        in_flight.permit,
                        AccountBridgeLoginCompletion {
                            connection_name: &connection_name,
                            account_id: &account_id,
                            token_set: &token_set,
                            expires_at,
                        },
                    )
                    .await
                {
                    Ok(conn) => {
                        self.sync_initial_catalog_best_effort(auth, &conn, &token_set)
                            .await;
                        drop(guard);
                        self.remove_slot(attempt_id);
                        let updated = self
                            .authority
                            .get_login_attempt(auth, attempt_id)
                            .await
                            .map_err(map_authority_error)?;
                        self.build_terminal_attempt_reply(auth, updated, Some(conn))
                            .await
                    }
                    Err(AccountBridgeAuthorityPortError::AttemptClosed) => {
                        drop(guard);
                        self.remove_slot(attempt_id);
                        let updated = self
                            .authority
                            .get_login_attempt(auth, attempt_id)
                            .await
                            .map_err(map_authority_error)?;
                        self.build_terminal_attempt_reply(auth, updated, None).await
                    }
                    Err(AccountBridgeAuthorityPortError::AuthRequired) => {
                        let _ = self.authority.fail_login_attempt(auth, attempt_id).await;
                        drop(guard);
                        self.remove_slot(attempt_id);
                        Err(login_conflict())
                    }
                    Err(error) => {
                        drop(guard);
                        self.remove_slot(attempt_id);
                        Err(map_authority_error(error))
                    }
                }
            }
            Err(
                AccountBridgePluginError::AuthInvalid | AccountBridgePluginError::CredentialExpired,
            ) => {
                *guard = None;
                drop(guard);
                self.remove_slot(attempt_id);
                let _ = self.authority.fail_login_attempt(auth, attempt_id).await;
                let updated = self
                    .authority
                    .get_login_attempt(auth, attempt_id)
                    .await
                    .map_err(map_authority_error)?;
                self.build_terminal_attempt_reply(auth, updated, None).await
            }
            Err(error) => Err(map_plugin_error(error)),
        }
    }

    async fn cancel_login(
        &self,
        auth: &AuthContext,
        attempt_id_raw: String,
    ) -> Result<AccountBridgeLoginAttempt, AppError> {
        require_actor(auth)?;
        let attempt_id = parse_uuid(&attempt_id_raw, "attempt_id")?;
        let slot_arc = self.get_slot(attempt_id);
        let _guard = match slot_arc.as_ref() {
            Some(slot) => {
                let mut locked = slot.lock().await;
                *locked = None;
                Some(locked)
            }
            None => None,
        };
        self.remove_slot(attempt_id);

        let record = self
            .authority
            .get_login_attempt(auth, attempt_id)
            .await
            .map_err(map_authority_error)?;
        match record.state {
            AccountBridgeLoginAttemptState::Pending => {
                match self.authority.cancel_login_attempt(auth, attempt_id).await {
                    Ok(()) => {
                        let _ = self.plugin.login_cancel(attempt_id).await;
                        let updated = self
                            .authority
                            .get_login_attempt(auth, attempt_id)
                            .await
                            .map_err(map_authority_error)?;
                        self.build_terminal_attempt_reply(auth, updated, None).await
                    }
                    Err(AccountBridgeAuthorityPortError::AttemptClosed) => {
                        let updated = self
                            .authority
                            .get_login_attempt(auth, attempt_id)
                            .await
                            .map_err(map_authority_error)?;
                        if updated.state == AccountBridgeLoginAttemptState::Cancelled {
                            self.build_terminal_attempt_reply(auth, updated, None).await
                        } else {
                            Err(login_conflict())
                        }
                    }
                    Err(error) => Err(map_authority_error(error)),
                }
            }
            AccountBridgeLoginAttemptState::Cancelled => {
                let _ = self.plugin.login_cancel(attempt_id).await;
                self.build_terminal_attempt_reply(auth, record, None).await
            }
            AccountBridgeLoginAttemptState::Completed
            | AccountBridgeLoginAttemptState::Expired
            | AccountBridgeLoginAttemptState::Failed => Err(login_conflict()),
        }
    }

    async fn disconnect_connection(
        &self,
        auth: &AuthContext,
        input: DisconnectAccountBridgeConnection,
    ) -> Result<AccountBridgeConnectionDisconnected, AppError> {
        require_actor(auth)?;
        if !input.has_valid_connection_id() {
            return Err(AppError::MalformedPayload {
                field: "connection_id",
            });
        }
        if input.expected_connection_revision <= 0 {
            return Err(AppError::MalformedPayload {
                field: "expected_connection_revision",
            });
        }
        let connection_id = parse_uuid(&input.connection_id, "connection_id")?;
        let local = self
            .authority
            .disconnect_local(auth, connection_id, input.expected_connection_revision)
            .await
            .map_err(map_authority_error)?;
        let remote_revocation = match local.revoke_token_set.as_ref() {
            Some(tokens) => {
                self.plugin
                    .revoke(local.connection_id, local.connector, tokens)
                    .await
            }
            None => AccountBridgeRemoteRevocation::NotAttempted,
        };
        let receipt = AccountBridgeConnectionDisconnected {
            connection_id: local.connection_id.to_string(),
            connector: local.connector,
            revision: local.revision,
            credential_generation: local.credential_generation,
            local_disconnected: true,
            remote_revocation,
        };
        if !receipt.is_valid() {
            return Err(unavailable());
        }
        Ok(receipt)
    }

    async fn refresh_model_catalog(
        &self,
        auth: &AuthContext,
        input: RefreshAccountBridgeModelCatalog,
    ) -> Result<AccountBridgeModelCatalogRefresh, AppError> {
        require_actor(auth)?;
        if !input.has_valid_connection_id() {
            return Err(AppError::MalformedPayload {
                field: "connection_id",
            });
        }
        if input.expected_connection_revision <= 0 {
            return Err(AppError::MalformedPayload {
                field: "expected_connection_revision",
            });
        }
        let connection_id = parse_uuid(&input.connection_id, "connection_id")?;
        let ready = self
            .authority
            .load_ready_credentials(
                auth,
                connection_id,
                Some(input.expected_connection_revision),
            )
            .await
            .map_err(map_authority_error)?;
        let connector = ready.connection.connector;
        let now_unix = u64::try_from(OffsetDateTime::now_utc().unix_timestamp()).unwrap_or(0);

        let (active_gen, active_tokens, refreshed_once) = if now_unix >= ready.expires_at {
            let (new_gen, new_tokens) = self
                .perform_strict_refresh(
                    auth,
                    connection_id,
                    input.expected_connection_revision,
                    connector,
                )
                .await?;
            (new_gen, new_tokens, true)
        } else {
            (
                ready.connection.credential_generation,
                ready.token_set,
                false,
            )
        };

        let active_gen_u64 = u64::try_from(active_gen).map_err(|_| unavailable())?;
        let (final_gen, fetched) = match self
            .plugin
            .fetch_models(connection_id, connector, active_gen_u64, &active_tokens)
            .await
        {
            Ok(models) => (active_gen, models),
            Err(AccountBridgePluginError::CredentialExpired) if !refreshed_once => {
                let (new_gen, new_tokens) = self
                    .perform_strict_refresh(
                        auth,
                        connection_id,
                        input.expected_connection_revision,
                        connector,
                    )
                    .await?;
                let new_gen_u64 = u64::try_from(new_gen).map_err(|_| unavailable())?;
                let models = self
                    .plugin
                    .fetch_models(connection_id, connector, new_gen_u64, &new_tokens)
                    .await
                    .map_err(map_plugin_error)?;
                (new_gen, models)
            }
            Err(error) => return Err(map_plugin_error(error)),
        };

        let items = Self::validate_fetched_models(fetched)?;

        let summary = self
            .authority
            .refresh_model_catalog(
                auth,
                connection_id,
                input.expected_connection_revision,
                Some(final_gen),
                &items,
            )
            .await
            .map_err(map_authority_error)?;
        let active_count = u32::try_from(summary.active_count).map_err(|_| unavailable())?;
        let retired_count = u32::try_from(summary.retired_count).map_err(|_| unavailable())?;
        let receipt = AccountBridgeModelCatalogRefresh {
            connection_id: connection_id.to_string(),
            connection_revision: summary.connection_revision,
            active_count,
            retired_count,
            refreshed_at: summary.refreshed_at,
        };
        if !receipt.is_valid() {
            return Err(unavailable());
        }
        Ok(receipt)
    }

    async fn list_model_catalog(
        &self,
        auth: &AuthContext,
        request: AccountBridgeModelCatalogPageRequest,
    ) -> Result<AccountBridgeModelCatalogPage, AppError> {
        require_actor(auth)?;
        if !request.is_valid() {
            return Err(AppError::MalformedPayload { field: "query" });
        }
        let connection_id = match request.connection_id.as_deref() {
            Some(raw) => Some(parse_uuid(raw, "query")?),
            None => None,
        };
        let after_model_id = match request.cursor.as_deref() {
            Some(hex) => Some(
                decode_account_bridge_catalog_cursor(hex)
                    .ok_or(AppError::MalformedPayload { field: "query" })?,
            ),
            None => None,
        };
        let probe_limit =
            u32::try_from(ACCOUNT_BRIDGE_MODEL_CATALOG_PAGE_SIZE + 1).map_err(|_| unavailable())?;
        let mut rows = self
            .authority
            .list_model_catalog(
                auth,
                connection_id,
                request.include_retired,
                after_model_id.as_deref(),
                probe_limit,
            )
            .await
            .map_err(map_authority_error)?;
        let has_more = rows.len() > ACCOUNT_BRIDGE_MODEL_CATALOG_PAGE_SIZE;
        if has_more {
            rows.truncate(ACCOUNT_BRIDGE_MODEL_CATALOG_PAGE_SIZE);
        }
        let models: Vec<AccountBridgeModelCatalogEntry> = rows
            .into_iter()
            .map(|row| AccountBridgeModelCatalogEntry {
                source: ModelConnectionSource::AccountBridge,
                connection_id: row.connection_id.to_string(),
                connection_revision: row.connection_revision,
                connector: row.connector,
                model_id: row.model_id,
                catalog_revision: row.catalog_revision,
                name: row.name,
                model: row.model,
                image_input: None,
                retired: row.retired,
                enabled: row.enabled,
            })
            .collect();
        let next_cursor = if has_more {
            models
                .last()
                .map(|last| encode_account_bridge_catalog_cursor(&last.model_id))
        } else {
            None
        };
        let page = AccountBridgeModelCatalogPage {
            models,
            next_cursor,
        };
        if !page.is_valid() {
            return Err(unavailable());
        }
        Ok(page)
    }
}

impl AccountBridgeCoordinator {
    fn validate_fetched_models(
        fetched: Vec<AccountBridgeFetchedModel>,
    ) -> Result<Vec<AccountBridgeCatalogItemInput>, AppError> {
        if fetched.len() > MAX_ACCOUNT_BRIDGE_FETCHED_MODELS {
            return Err(vendor_failure());
        }
        let mut seen = HashSet::with_capacity(fetched.len());
        let mut items = Vec::with_capacity(fetched.len());
        for model in fetched {
            let trimmed_id = model.id.trim();
            let trimmed_name = model.display_name.trim();
            let model_id_len = "account_bridge:".len() + 36 + 1 + trimmed_id.len();
            if !bounded_text(trimmed_id, MAX_ACCOUNT_BRIDGE_MODEL_BYTES)
                || !bounded_text(trimmed_name, MAX_ACCOUNT_BRIDGE_MODEL_NAME_BYTES)
                || model_id_len > MAX_ACCOUNT_BRIDGE_MODEL_ID_BYTES
                || !seen.insert(trimmed_id.to_owned())
            {
                return Err(vendor_failure());
            }
            items.push(AccountBridgeCatalogItemInput {
                model: trimmed_id.to_owned(),
                name: trimmed_name.to_owned(),
            });
        }
        Ok(items)
    }

    /// Bounded, non-fatal initial model catalog sync invoked ONLY inside the sole
    /// permit-holding `complete_login_attempt -> Ok(conn)` branch (`spec revision R495`).
    ///
    /// Consumes the freshly minted connection and token set directly without ever invoking
    /// `perform_strict_refresh` / `plugin.refresh`, and never rolls back the completed login.
    async fn sync_initial_catalog_best_effort(
        &self,
        auth: &AuthContext,
        conn: &AccountBridgeConnectionRecord,
        token_set: &SecretBytes,
    ) {
        if !conn.enabled || conn.state != AccountBridgeConnectionState::Ready {
            return;
        }
        let Ok(cred_gen_u64) = u64::try_from(conn.credential_generation) else {
            return;
        };
        let sync_fut = async {
            let fetched = match self
                .plugin
                .fetch_models(conn.id, conn.connector, cred_gen_u64, token_set)
                .await
            {
                Ok(models) => models,
                Err(_) => return,
            };
            let Ok(items) = Self::validate_fetched_models(fetched) else {
                return;
            };
            let _ = self
                .authority
                .refresh_model_catalog(
                    auth,
                    conn.id,
                    conn.revision,
                    Some(conn.credential_generation),
                    &items,
                )
                .await;
        };
        let _ = tokio::time::timeout(INITIAL_CATALOG_SYNC_TIMEOUT, sync_fut).await;
    }

    async fn build_terminal_attempt_reply(
        &self,
        auth: &AuthContext,
        record: AccountBridgeLoginAttemptRecord,
        known_connection: Option<AccountBridgeConnectionRecord>,
    ) -> Result<AccountBridgeLoginAttempt, AppError> {
        let connection = if record.state == AccountBridgeLoginAttemptState::Completed {
            match known_connection {
                Some(conn) => Some(conn.into_dto()),
                None => match record.connection_id {
                    Some(cid) => self
                        .authority
                        .get_connection(auth, cid)
                        .await
                        .ok()
                        .map(AccountBridgeConnectionRecord::into_dto),
                    None => None,
                },
            }
        } else {
            None
        };
        let reply = AccountBridgeLoginAttempt {
            attempt_id: record.id.to_string(),
            connector: record.connector,
            connection_id: record.connection_id.map(|id| id.to_string()),
            state: record.state,
            challenge: None,
            connection,
            created_at: record.created_at,
            expires_at: record.expires_at,
            completed_at: record.completed_at,
        };
        if !reply.is_valid() {
            return Err(unavailable());
        }
        Ok(reply)
    }
}

fn require_actor(auth: &AuthContext) -> Result<(), AppError> {
    if !(auth.has_role(Role::User) || auth.has_role(Role::Admin)) {
        return Err(AppError::NotVisible);
    }
    Ok(())
}

fn parse_uuid(raw: &str, field: &'static str) -> Result<Uuid, AppError> {
    Uuid::parse_str(raw).map_err(|_| AppError::MalformedPayload { field })
}

fn bounded_text(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

fn default_connection_name(connector: AccountBridgeConnector, account_id: &str) -> String {
    let raw = format!("{}:{}", connector.as_str(), account_id.trim());
    if raw.len() <= MAX_ACCOUNT_BRIDGE_CONNECTION_NAME_BYTES {
        return raw;
    }
    let mut end = MAX_ACCOUNT_BRIDGE_CONNECTION_NAME_BYTES;
    while !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw[..end].trim_end().to_owned()
}

const fn unavailable() -> AppError {
    AppError::DependencyUnavailable {
        dependency: "account_bridge",
    }
}

const fn browser_unavailable() -> AppError {
    AppError::DependencyUnavailable {
        dependency: "account_bridge_browser",
    }
}

const fn vendor_failure() -> AppError {
    AppError::VendorFailure {
        vendor: "account_bridge",
    }
}

const fn connection_conflict() -> AppError {
    AppError::RequestConflict {
        resource: "account_bridge_connection",
    }
}

const fn login_conflict() -> AppError {
    AppError::RequestConflict {
        resource: "account_bridge_login",
    }
}

const fn map_plugin_error(error: AccountBridgePluginError) -> AppError {
    match error {
        AccountBridgePluginError::CredentialExpired | AccountBridgePluginError::AuthInvalid => {
            connection_conflict()
        }
        AccountBridgePluginError::VendorFailure => vendor_failure(),
        AccountBridgePluginError::Unavailable
        | AccountBridgePluginError::Cancelled
        | AccountBridgePluginError::Timeout => unavailable(),
    }
}

const fn map_authority_error(error: AccountBridgeAuthorityPortError) -> AppError {
    match error {
        AccountBridgeAuthorityPortError::InvalidInput => {
            AppError::MalformedPayload { field: "body" }
        }
        AccountBridgeAuthorityPortError::NotVisible => AppError::NotVisible,
        AccountBridgeAuthorityPortError::AuthRequired
        | AccountBridgeAuthorityPortError::RotationPending
        | AccountBridgeAuthorityPortError::Conflict => connection_conflict(),
        AccountBridgeAuthorityPortError::AttemptClosed => login_conflict(),
        AccountBridgeAuthorityPortError::ReconciliationRequired
        | AccountBridgeAuthorityPortError::CommitUnknown => {
            AppError::ReconciliationRequired { accepted: true }
        }
        AccountBridgeAuthorityPortError::Unavailable
        | AccountBridgeAuthorityPortError::Cancelled
        | AccountBridgeAuthorityPortError::Timeout
        | AccountBridgeAuthorityPortError::Corrupt => unavailable(),
    }
}

/// Dispatch helper: list built-in account bridge connections or fail closed (503).
pub async fn list_account_bridge_connections(
    service: Option<&dyn AccountBridgeAdministration>,
    auth: &AuthContext,
) -> Result<AccountBridgeConnectionList, AppError> {
    let service = service.ok_or_else(unavailable)?;
    service.list_connections(auth).await
}

/// Dispatch helper: begin a built-in account bridge login attempt or fail closed (503).
pub async fn begin_account_bridge_login(
    service: Option<&dyn AccountBridgeAdministration>,
    auth: &AuthContext,
    input: BeginAccountBridgeLogin,
) -> Result<AccountBridgeLoginAttempt, AppError> {
    let service = service.ok_or_else(unavailable)?;
    service.begin_login(auth, input).await
}

/// Dispatch helper: poll a built-in account bridge login attempt or fail closed (503).
pub async fn get_account_bridge_login(
    service: Option<&dyn AccountBridgeAdministration>,
    auth: &AuthContext,
    attempt_id: String,
) -> Result<AccountBridgeLoginAttempt, AppError> {
    let service = service.ok_or_else(unavailable)?;
    service.get_login(auth, attempt_id).await
}

/// Dispatch helper: cancel a built-in account bridge login attempt or fail closed (503).
pub async fn cancel_account_bridge_login(
    service: Option<&dyn AccountBridgeAdministration>,
    auth: &AuthContext,
    attempt_id: String,
) -> Result<AccountBridgeLoginAttempt, AppError> {
    let service = service.ok_or_else(unavailable)?;
    service.cancel_login(auth, attempt_id).await
}

/// Dispatch helper: disconnect a built-in account bridge connection or fail closed (503).
pub async fn disconnect_account_bridge_connection(
    service: Option<&dyn AccountBridgeAdministration>,
    auth: &AuthContext,
    input: DisconnectAccountBridgeConnection,
) -> Result<AccountBridgeConnectionDisconnected, AppError> {
    let service = service.ok_or_else(unavailable)?;
    service.disconnect_connection(auth, input).await
}

/// Dispatch helper: refresh one built-in account bridge connection's model catalog or fail closed (503).
pub async fn refresh_account_bridge_model_catalog(
    service: Option<&dyn AccountBridgeAdministration>,
    auth: &AuthContext,
    input: RefreshAccountBridgeModelCatalog,
) -> Result<AccountBridgeModelCatalogRefresh, AppError> {
    let service = service.ok_or_else(unavailable)?;
    service.refresh_model_catalog(auth, input).await
}

/// Dispatch helper: list persisted built-in account bridge model catalog or fail closed (503).
pub async fn list_account_bridge_model_catalog(
    service: Option<&dyn AccountBridgeAdministration>,
    auth: &AuthContext,
    request: AccountBridgeModelCatalogPageRequest,
) -> Result<AccountBridgeModelCatalogPage, AppError> {
    let service = service.ok_or_else(unavailable)?;
    service.list_model_catalog(auth, request).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmybot_contracts::auth::AuthGeneration;
    use openmybot_contracts::ids::{DeploymentId, TenantId};
    use std::collections::VecDeque;

    fn auth(actor: &str, roles: &[Role], gen_num: u64) -> AuthContext {
        AuthContext::for_test(
            DeploymentId::new("dep-bridge"),
            TenantId::new("tenant-bridge"),
            ActorId::new(actor),
            roles.iter().copied(),
            AuthGeneration::new(gen_num),
            false,
        )
    }

    struct FakeBrowser {
        fail: bool,
        opened: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl AccountBridgeBrowserOpener for FakeBrowser {
        async fn open_https_url(
            &self,
            https_url: &str,
        ) -> Result<(), AccountBridgeBrowserOpenError> {
            self.opened.lock().unwrap().push(https_url.to_owned());
            if self.fail {
                Err(AccountBridgeBrowserOpenError::Unavailable)
            } else {
                Ok(())
            }
        }
    }

    struct AsyncGate {
        entered: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    struct FakePlugin {
        start_challenge:
            Mutex<Option<Result<AccountBridgePluginChallenge, AccountBridgePluginError>>>,
        polls: Mutex<VecDeque<Result<AccountBridgePluginPoll, AccountBridgePluginError>>>,
        cancels: Mutex<Vec<Uuid>>,
        refresh_result:
            Mutex<Option<Result<AccountBridgePluginRefreshed, AccountBridgePluginError>>>,
        refresh_calls: Mutex<usize>,
        models_results:
            Mutex<VecDeque<Result<Vec<AccountBridgeFetchedModel>, AccountBridgePluginError>>>,
        fetch_models_calls: Mutex<usize>,
        fetch_models_gate: Mutex<Option<Arc<AsyncGate>>>,
        revoke_outcome: AccountBridgeRemoteRevocation,
        revoked_calls: Mutex<usize>,
    }

    impl FakePlugin {
        fn new() -> Self {
            Self {
                start_challenge: Mutex::new(Some(Ok(AccountBridgePluginChallenge::Browser {
                    authorization_url: "https://vendor.example/oauth?state=SECRET-NONCE".to_owned(),
                }))),
                polls: Mutex::new(VecDeque::new()),
                cancels: Mutex::new(Vec::new()),
                refresh_result: Mutex::new(None),
                refresh_calls: Mutex::new(0),
                models_results: Mutex::new(VecDeque::new()),
                fetch_models_calls: Mutex::new(0),
                fetch_models_gate: Mutex::new(None),
                revoke_outcome: AccountBridgeRemoteRevocation::Failed,
                revoked_calls: Mutex::new(0),
            }
        }
    }

    #[async_trait]
    impl AccountBridgePlugin for FakePlugin {
        async fn login_start(
            &self,
            _attempt_id: Uuid,
            _connector: AccountBridgeConnector,
        ) -> Result<AccountBridgePluginChallenge, AccountBridgePluginError> {
            self.start_challenge
                .lock()
                .unwrap()
                .take()
                .unwrap_or(Err(AccountBridgePluginError::Unavailable))
        }

        async fn login_poll(
            &self,
            _attempt_id: Uuid,
        ) -> Result<AccountBridgePluginPoll, AccountBridgePluginError> {
            self.polls
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Err(AccountBridgePluginError::Unavailable))
        }

        async fn login_cancel(&self, attempt_id: Uuid) -> Result<(), AccountBridgePluginError> {
            self.cancels.lock().unwrap().push(attempt_id);
            Ok(())
        }

        async fn refresh(
            &self,
            _connection_id: Uuid,
            _connector: AccountBridgeConnector,
            _credential_generation: u64,
            _current_token_set: &SecretBytes,
        ) -> Result<AccountBridgePluginRefreshed, AccountBridgePluginError> {
            *self.refresh_calls.lock().unwrap() += 1;
            self.refresh_result
                .lock()
                .unwrap()
                .take()
                .unwrap_or(Err(AccountBridgePluginError::Unavailable))
        }

        async fn fetch_models(
            &self,
            _connection_id: Uuid,
            _connector: AccountBridgeConnector,
            _credential_generation: u64,
            _token_set: &SecretBytes,
        ) -> Result<Vec<AccountBridgeFetchedModel>, AccountBridgePluginError> {
            *self.fetch_models_calls.lock().unwrap() += 1;
            let gate = self.fetch_models_gate.lock().unwrap().take();
            if let Some(gate) = gate {
                gate.entered.notify_waiters();
                gate.release.notified().await;
            }
            self.models_results
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Ok(Vec::new()))
        }

        async fn revoke(
            &self,
            _connection_id: Uuid,
            _connector: AccountBridgeConnector,
            _token_set: &SecretBytes,
        ) -> AccountBridgeRemoteRevocation {
            *self.revoked_calls.lock().unwrap() += 1;
            self.revoke_outcome
        }
    }

    struct StoredConn {
        record: AccountBridgeConnectionRecord,
        owner: ActorId,
        tokens: Option<SecretBytes>,
        expires_at: u64,
    }

    struct StoredAttempt {
        record: AccountBridgeLoginAttemptRecord,
        owner: ActorId,
    }

    #[derive(Default)]
    struct FakeAuthorityState {
        connections: BTreeMap<Uuid, StoredConn>,
        attempts: BTreeMap<Uuid, StoredAttempt>,
        catalog: Vec<AccountBridgeCatalogRow>,
        complete_gate: Option<Arc<AsyncGate>>,
    }

    struct FakeAuthority {
        state: Arc<Mutex<FakeAuthorityState>>,
    }

    impl FakeAuthority {
        fn new() -> Self {
            Self {
                state: Arc::new(Mutex::new(FakeAuthorityState::default())),
            }
        }
    }

    struct FakeRefreshHandle {
        state: Arc<Mutex<FakeAuthorityState>>,
        connection_id: Uuid,
        op_id: Uuid,
        from_gen: i64,
        to_gen: i64,
        admitted: bool,
    }

    #[async_trait]
    impl AccountBridgeRefreshHandle for FakeRefreshHandle {
        fn operation_id(&self) -> Uuid {
            self.op_id
        }

        fn source_generation(&self) -> i64 {
            self.from_gen
        }

        fn target_generation(&self) -> i64 {
            self.to_gen
        }

        async fn admit_refresh_send(&mut self) -> Result<(), AccountBridgeAuthorityPortError> {
            self.admitted = true;
            Ok(())
        }

        async fn commit_refresh(
            self: Box<Self>,
            new_token_set: &SecretBytes,
            expires_at: u64,
        ) -> Result<AccountBridgeConnectionRecord, AccountBridgeAuthorityPortError> {
            assert!(self.admitted);
            let mut state = self.state.lock().unwrap();
            let entry = state
                .connections
                .get_mut(&self.connection_id)
                .ok_or(AccountBridgeAuthorityPortError::NotVisible)?;
            entry.record.credential_generation = self.to_gen;
            entry.record.state = AccountBridgeConnectionState::Ready;
            entry.tokens = Some(SecretBytes::new(new_token_set.expose().to_vec()));
            entry.expires_at = expires_at;
            Ok(entry.record.clone())
        }
    }

    #[async_trait]
    impl AccountBridgeAuthority for FakeAuthority {
        async fn begin_login_attempt(
            &self,
            auth: &AuthContext,
            connector: AccountBridgeConnector,
            target_connection_id: Option<Uuid>,
        ) -> Result<AccountBridgeAttemptPermit, AccountBridgeAuthorityPortError> {
            let now = OffsetDateTime::now_utc();
            let expires = now + time::Duration::minutes(10);
            let id = Uuid::now_v7();
            let mut state = self.state.lock().unwrap();
            state.attempts.insert(
                id,
                StoredAttempt {
                    record: AccountBridgeLoginAttemptRecord {
                        id,
                        connector,
                        connection_id: target_connection_id,
                        state: AccountBridgeLoginAttemptState::Pending,
                        created_at: now,
                        expires_at: expires,
                        completed_at: None,
                    },
                    owner: auth.actor().clone(),
                },
            );
            Ok(AccountBridgeAttemptPermit::new(
                id,
                connector,
                target_connection_id,
                now,
                expires,
                id,
            ))
        }

        async fn get_login_attempt(
            &self,
            auth: &AuthContext,
            attempt_id: Uuid,
        ) -> Result<AccountBridgeLoginAttemptRecord, AccountBridgeAuthorityPortError> {
            let state = self.state.lock().unwrap();
            let stored = state
                .attempts
                .get(&attempt_id)
                .filter(|a| &a.owner == auth.actor())
                .ok_or(AccountBridgeAuthorityPortError::NotVisible)?;
            Ok(stored.record.clone())
        }

        async fn cancel_login_attempt(
            &self,
            auth: &AuthContext,
            attempt_id: Uuid,
        ) -> Result<(), AccountBridgeAuthorityPortError> {
            let mut state = self.state.lock().unwrap();
            let stored = state
                .attempts
                .get_mut(&attempt_id)
                .filter(|a| &a.owner == auth.actor())
                .ok_or(AccountBridgeAuthorityPortError::NotVisible)?;
            if stored.record.state != AccountBridgeLoginAttemptState::Pending {
                return Err(AccountBridgeAuthorityPortError::AttemptClosed);
            }
            stored.record.state = AccountBridgeLoginAttemptState::Cancelled;
            stored.record.completed_at = Some(OffsetDateTime::now_utc());
            Ok(())
        }

        async fn fail_login_attempt(
            &self,
            auth: &AuthContext,
            attempt_id: Uuid,
        ) -> Result<(), AccountBridgeAuthorityPortError> {
            let mut state = self.state.lock().unwrap();
            let stored = state
                .attempts
                .get_mut(&attempt_id)
                .filter(|a| &a.owner == auth.actor())
                .ok_or(AccountBridgeAuthorityPortError::NotVisible)?;
            if stored.record.state != AccountBridgeLoginAttemptState::Pending {
                return Err(AccountBridgeAuthorityPortError::AttemptClosed);
            }
            stored.record.state = AccountBridgeLoginAttemptState::Failed;
            stored.record.completed_at = Some(OffsetDateTime::now_utc());
            Ok(())
        }

        async fn expire_login_attempt(
            &self,
            auth: &AuthContext,
            attempt_id: Uuid,
        ) -> Result<bool, AccountBridgeAuthorityPortError> {
            let mut state = self.state.lock().unwrap();
            let stored = state
                .attempts
                .get_mut(&attempt_id)
                .filter(|a| &a.owner == auth.actor())
                .ok_or(AccountBridgeAuthorityPortError::NotVisible)?;
            if stored.record.state != AccountBridgeLoginAttemptState::Pending {
                return Ok(false);
            }
            stored.record.state = AccountBridgeLoginAttemptState::Expired;
            stored.record.completed_at = Some(OffsetDateTime::now_utc());
            Ok(true)
        }

        async fn complete_login_attempt(
            &self,
            auth: &AuthContext,
            permit: AccountBridgeAttemptPermit,
            completion: AccountBridgeLoginCompletion<'_>,
        ) -> Result<AccountBridgeConnectionRecord, AccountBridgeAuthorityPortError> {
            let gate = self.state.lock().unwrap().complete_gate.take();
            if let Some(gate) = gate {
                gate.entered.notify_waiters();
                gate.release.notified().await;
            }
            let now = OffsetDateTime::now_utc();
            let cid = permit.target_connection_id().unwrap_or_else(Uuid::now_v7);
            let mut state = self.state.lock().unwrap();
            let att = state
                .attempts
                .get_mut(&permit.attempt_id())
                .filter(|a| &a.owner == auth.actor())
                .ok_or(AccountBridgeAuthorityPortError::NotVisible)?;
            if att.record.state != AccountBridgeLoginAttemptState::Pending {
                return Err(AccountBridgeAuthorityPortError::AttemptClosed);
            }
            att.record.state = AccountBridgeLoginAttemptState::Completed;
            att.record.connection_id = Some(cid);
            att.record.completed_at = Some(now);
            let (revision, credential_generation, created_at) =
                if let Some(existing) = state.connections.get(&cid) {
                    let next_rev = if existing.record.account_id == completion.account_id {
                        existing.record.revision
                    } else {
                        existing.record.revision + 1
                    };
                    (
                        next_rev,
                        existing.record.credential_generation + 1,
                        existing.record.created_at,
                    )
                } else {
                    (1, 1, now)
                };
            let record = AccountBridgeConnectionRecord {
                id: cid,
                name: completion.connection_name.to_owned(),
                connector: permit.connector(),
                account_id: completion.account_id.to_owned(),
                enabled: true,
                revision,
                credential_generation,
                state: AccountBridgeConnectionState::Ready,
                created_at,
                updated_at: now,
            };
            state.connections.insert(
                cid,
                StoredConn {
                    record: record.clone(),
                    owner: auth.actor().clone(),
                    tokens: Some(SecretBytes::new(completion.token_set.expose().to_vec())),
                    expires_at: completion.expires_at,
                },
            );
            Ok(record)
        }

        async fn list_connections(
            &self,
            auth: &AuthContext,
        ) -> Result<Vec<AccountBridgeConnectionRecord>, AccountBridgeAuthorityPortError> {
            let state = self.state.lock().unwrap();
            Ok(state
                .connections
                .values()
                .filter(|c| &c.owner == auth.actor())
                .map(|c| c.record.clone())
                .collect())
        }

        async fn get_connection(
            &self,
            auth: &AuthContext,
            connection_id: Uuid,
        ) -> Result<AccountBridgeConnectionRecord, AccountBridgeAuthorityPortError> {
            let state = self.state.lock().unwrap();
            state
                .connections
                .get(&connection_id)
                .filter(|c| &c.owner == auth.actor())
                .map(|c| c.record.clone())
                .ok_or(AccountBridgeAuthorityPortError::NotVisible)
        }

        async fn disconnect_local(
            &self,
            auth: &AuthContext,
            connection_id: Uuid,
            expected_revision: i64,
        ) -> Result<AccountBridgeDisconnectRecord, AccountBridgeAuthorityPortError> {
            let mut state = self.state.lock().unwrap();
            let stored = state
                .connections
                .get(&connection_id)
                .filter(|c| &c.owner == auth.actor())
                .ok_or(AccountBridgeAuthorityPortError::NotVisible)?;
            if stored.record.revision != expected_revision {
                return Err(AccountBridgeAuthorityPortError::Conflict);
            }
            let removed = state.connections.remove(&connection_id).unwrap();
            Ok(AccountBridgeDisconnectRecord {
                connection_id,
                connector: removed.record.connector,
                revision: removed.record.revision + 1,
                credential_generation: removed.record.credential_generation + 1,
                revoke_token_set: removed.tokens,
            })
        }

        async fn load_ready_credentials(
            &self,
            auth: &AuthContext,
            connection_id: Uuid,
            expected_revision: Option<i64>,
        ) -> Result<AccountBridgeReadyCredentials, AccountBridgeAuthorityPortError> {
            let state = self.state.lock().unwrap();
            let stored = state
                .connections
                .get(&connection_id)
                .filter(|c| &c.owner == auth.actor())
                .ok_or(AccountBridgeAuthorityPortError::NotVisible)?;
            if stored.record.state == AccountBridgeConnectionState::RotationPending {
                return Err(AccountBridgeAuthorityPortError::RotationPending);
            }
            if stored.record.state != AccountBridgeConnectionState::Ready {
                return Err(AccountBridgeAuthorityPortError::AuthRequired);
            }
            if expected_revision.is_some_and(|r| r != stored.record.revision) {
                return Err(AccountBridgeAuthorityPortError::Conflict);
            }
            Ok(AccountBridgeReadyCredentials {
                connection: stored.record.clone(),
                token_set: SecretBytes::new(stored.tokens.as_ref().unwrap().expose().to_vec()),
                expires_at: stored.expires_at,
            })
        }

        async fn begin_refresh(
            &self,
            auth: &AuthContext,
            connection_id: Uuid,
            expected_revision: i64,
        ) -> Result<AccountBridgeRefreshStart, AccountBridgeAuthorityPortError> {
            let mut state = self.state.lock().unwrap();
            let stored = state
                .connections
                .get_mut(&connection_id)
                .filter(|c| &c.owner == auth.actor())
                .ok_or(AccountBridgeAuthorityPortError::NotVisible)?;
            if stored.record.revision != expected_revision {
                return Err(AccountBridgeAuthorityPortError::Conflict);
            }
            if stored.record.state == AccountBridgeConnectionState::RotationPending {
                return Err(AccountBridgeAuthorityPortError::RotationPending);
            }
            stored.record.state = AccountBridgeConnectionState::RotationPending;
            let from_gen = stored.record.credential_generation;
            let current_token_set =
                SecretBytes::new(stored.tokens.as_ref().unwrap().expose().to_vec());
            let expires_at = stored.expires_at;
            Ok(AccountBridgeRefreshStart {
                session: Box::new(FakeRefreshHandle {
                    state: Arc::clone(&self.state),
                    connection_id,
                    op_id: Uuid::now_v7(),
                    from_gen,
                    to_gen: from_gen + 1,
                    admitted: false,
                }),
                current_token_set,
                expires_at,
            })
        }

        async fn refresh_model_catalog(
            &self,
            _auth: &AuthContext,
            connection_id: Uuid,
            expected_revision: i64,
            expected_credential_generation: Option<i64>,
            items: &[AccountBridgeCatalogItemInput],
        ) -> Result<AccountBridgeCatalogRefreshRecord, AccountBridgeAuthorityPortError> {
            let now = OffsetDateTime::now_utc();
            let mut state = self.state.lock().unwrap();
            let stored = state
                .connections
                .get(&connection_id)
                .ok_or(AccountBridgeAuthorityPortError::NotVisible)?;
            if stored.record.revision != expected_revision
                || expected_credential_generation
                    .is_some_and(|expected_gen| stored.record.credential_generation != expected_gen)
            {
                return Err(AccountBridgeAuthorityPortError::Conflict);
            }
            let connector = stored.record.connector;
            state.catalog = items
                .iter()
                .map(|item| AccountBridgeCatalogRow {
                    model_id: format!("account_bridge:{connection_id}:{}", item.model),
                    connection_id,
                    connection_revision: expected_revision,
                    connector,
                    model: item.model.clone(),
                    name: item.name.clone(),
                    catalog_revision: 1,
                    retired: false,
                    enabled: true,
                    refreshed_at: now,
                })
                .collect();
            state
                .catalog
                .sort_by(|a, b| a.model_id.as_bytes().cmp(b.model_id.as_bytes()));
            Ok(AccountBridgeCatalogRefreshRecord {
                connection_revision: expected_revision,
                active_count: items.len(),
                retired_count: 0,
                refreshed_at: now,
            })
        }

        async fn list_model_catalog(
            &self,
            _auth: &AuthContext,
            connection_id: Option<Uuid>,
            include_retired: bool,
            after_model_id: Option<&str>,
            limit: u32,
        ) -> Result<Vec<AccountBridgeCatalogRow>, AccountBridgeAuthorityPortError> {
            let state = self.state.lock().unwrap();
            Ok(state
                .catalog
                .iter()
                .filter(|r| connection_id.is_none_or(|cid| r.connection_id == cid))
                .filter(|r| include_retired || !r.retired)
                .filter(|r| {
                    after_model_id.is_none_or(|after| r.model_id.as_bytes() > after.as_bytes())
                })
                .take(limit as usize)
                .cloned()
                .collect())
        }
    }

    #[tokio::test]
    async fn browser_login_never_leaks_oauth_url_and_completes_into_catalog_refresh_and_disconnect()
    {
        let authority = Arc::new(FakeAuthority::new());
        let plugin = Arc::new(FakePlugin::new());
        let browser = Arc::new(FakeBrowser {
            fail: false,
            opened: Mutex::new(Vec::new()),
        });
        plugin
            .polls
            .lock()
            .unwrap()
            .push_back(Ok(AccountBridgePluginPoll::Completed {
                account_id: "acct-1".to_owned(),
                token_set: SecretBytes::new(br#"{"access":"tok1"}"#.to_vec()),
                expires_at: 4_102_444_800,
            }));
        // 1st fetch_models is consumed by `get_login` initial catalog sync (non-fatal on error,
        // never triggers strict refresh); 2nd + 3rd exercise explicit `refresh_model_catalog`.
        plugin
            .models_results
            .lock()
            .unwrap()
            .push_back(Err(AccountBridgePluginError::VendorFailure));
        plugin
            .models_results
            .lock()
            .unwrap()
            .push_back(Err(AccountBridgePluginError::CredentialExpired));
        *plugin.refresh_result.lock().unwrap() = Some(Ok(AccountBridgePluginRefreshed {
            token_set: SecretBytes::new(br#"{"access":"tok2"}"#.to_vec()),
            expires_at: 4_102_448_400,
        }));
        plugin
            .models_results
            .lock()
            .unwrap()
            .push_back(Ok(vec![AccountBridgeFetchedModel {
                id: "gpt-5".to_owned(),
                display_name: "GPT-5".to_owned(),
            }]));

        let coord =
            AccountBridgeCoordinator::new(authority.clone(), plugin.clone(), browser.clone());
        let owner = auth("alice", &[Role::User], 7);

        let started = coord
            .begin_login(
                &owner,
                BeginAccountBridgeLogin {
                    connector: AccountBridgeConnector::Openai,
                    connection_id: None,
                    name: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(started.state, AccountBridgeLoginAttemptState::Pending);
        assert_eq!(
            started.challenge,
            Some(AccountBridgeLoginChallenge::Browser)
        );
        let started_json = serde_json::to_string(&started).unwrap();
        assert!(!started_json.contains("SECRET-NONCE"));
        assert_eq!(
            browser.opened.lock().unwrap().as_slice(),
            &["https://vendor.example/oauth?state=SECRET-NONCE"]
        );

        let completed = coord
            .get_login(&owner, started.attempt_id.clone())
            .await
            .unwrap();
        assert_eq!(completed.state, AccountBridgeLoginAttemptState::Completed);
        let conn = completed.connection.expect("completed connection");
        assert_eq!(conn.name, "openai:acct-1");
        assert!(!conn.needs_login);

        // Catalog refresh hits CredentialExpired -> performs single strict refresh -> fetches models.
        let refreshed = coord
            .refresh_model_catalog(
                &owner,
                RefreshAccountBridgeModelCatalog {
                    connection_id: conn.id.clone(),
                    expected_connection_revision: conn.revision,
                },
            )
            .await
            .unwrap();
        assert_eq!(refreshed.active_count, 1);

        let page = coord
            .list_model_catalog(&owner, AccountBridgeModelCatalogPageRequest::default())
            .await
            .unwrap();
        assert_eq!(page.models.len(), 1);
        assert_eq!(page.models[0].model, "gpt-5");
        assert_eq!(page.models[0].image_input, None);
        assert!(page.models[0].enabled);

        // Wrong revision on disconnect returns 409 request_conflict.
        assert_eq!(
            coord
                .disconnect_connection(
                    &owner,
                    DisconnectAccountBridgeConnection {
                        connection_id: conn.id.clone(),
                        expected_connection_revision: 99,
                    },
                )
                .await
                .unwrap_err(),
            AppError::RequestConflict {
                resource: "account_bridge_connection"
            }
        );

        // Valid disconnect commits locally even when remote revoke returns Failed.
        let disc = coord
            .disconnect_connection(
                &owner,
                DisconnectAccountBridgeConnection {
                    connection_id: conn.id,
                    expected_connection_revision: 1,
                },
            )
            .await
            .unwrap();
        assert!(disc.local_disconnected);
        assert_eq!(
            disc.remote_revocation,
            AccountBridgeRemoteRevocation::Failed
        );
        assert_eq!(*plugin.revoked_calls.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn failed_refresh_leaves_connection_in_rotation_pending_not_auth_required() {
        let authority = Arc::new(FakeAuthority::new());
        let plugin = Arc::new(FakePlugin::new());
        let browser = Arc::new(FakeBrowser {
            fail: false,
            opened: Mutex::new(Vec::new()),
        });
        plugin
            .polls
            .lock()
            .unwrap()
            .push_back(Ok(AccountBridgePluginPoll::Completed {
                account_id: "acct-2".to_owned(),
                token_set: SecretBytes::new(br#"{"access":"tok1"}"#.to_vec()),
                expires_at: 1, // already expired -> proactive strict refresh
            }));
        *plugin.refresh_result.lock().unwrap() = Some(Err(AccountBridgePluginError::AuthInvalid));

        let coord = AccountBridgeCoordinator::new(authority.clone(), plugin, browser);
        let owner = auth("alice", &[Role::User], 7);
        let started = coord
            .begin_login(
                &owner,
                BeginAccountBridgeLogin {
                    connector: AccountBridgeConnector::Anthropic,
                    connection_id: None,
                    name: Some("Anthropic".to_owned()),
                },
            )
            .await
            .unwrap();
        let conn = coord
            .get_login(&owner, started.attempt_id)
            .await
            .unwrap()
            .connection
            .unwrap();
        let err = coord
            .refresh_model_catalog(
                &owner,
                RefreshAccountBridgeModelCatalog {
                    connection_id: conn.id.clone(),
                    expected_connection_revision: 1,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(
            err,
            AppError::RequestConflict {
                resource: "account_bridge_connection"
            }
        );
        let listed = coord.list_connections(&owner).await.unwrap();
        assert_eq!(
            listed.connections[0].state,
            AccountBridgeConnectionState::RotationPending
        );
        assert!(listed.connections[0].needs_login);
    }

    #[tokio::test]
    async fn browser_open_failure_cancels_attempt_and_returns_503() {
        let authority = Arc::new(FakeAuthority::new());
        let plugin = Arc::new(FakePlugin::new());
        let browser = Arc::new(FakeBrowser {
            fail: true,
            opened: Mutex::new(Vec::new()),
        });
        let coord = AccountBridgeCoordinator::new(authority.clone(), plugin.clone(), browser);
        let owner = auth("alice", &[Role::User], 7);
        let err = coord
            .begin_login(
                &owner,
                BeginAccountBridgeLogin {
                    connector: AccountBridgeConnector::Xai,
                    connection_id: None,
                    name: None,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(
            err,
            AppError::DependencyUnavailable {
                dependency: "account_bridge_browser"
            }
        );
        assert_eq!(plugin.cancels.lock().unwrap().len(), 1);
        let attempt_id = plugin.cancels.lock().unwrap()[0];
        let snap = coord
            .get_login(&owner, attempt_id.to_string())
            .await
            .unwrap();
        assert_eq!(snap.state, AccountBridgeLoginAttemptState::Cancelled);
    }

    #[tokio::test]
    async fn r495_get_login_initial_sync_populates_catalog_once_without_refresh_and_guards_generation()
     {
        let authority = Arc::new(FakeAuthority::new());
        let plugin = Arc::new(FakePlugin::new());
        let browser = Arc::new(FakeBrowser {
            fail: false,
            opened: Mutex::new(Vec::new()),
        });
        plugin
            .polls
            .lock()
            .unwrap()
            .push_back(Ok(AccountBridgePluginPoll::Completed {
                account_id: "acct-sync-1".to_owned(),
                token_set: SecretBytes::new(br#"{"access":"tok-fresh"}"#.to_vec()),
                expires_at: 1, // Already past epoch; initial sync MUST NOT call plugin.refresh!
            }));
        plugin
            .models_results
            .lock()
            .unwrap()
            .push_back(Ok(vec![AccountBridgeFetchedModel {
                id: "gpt-5-sync".to_owned(),
                display_name: "GPT-5 Sync".to_owned(),
            }]));

        let coord =
            AccountBridgeCoordinator::new(authority.clone(), plugin.clone(), browser.clone());
        let owner = auth("alice", &[Role::User], 7);
        let started = coord
            .begin_login(
                &owner,
                BeginAccountBridgeLogin {
                    connector: AccountBridgeConnector::Openai,
                    connection_id: None,
                    name: Some("Auto Sync".to_owned()),
                },
            )
            .await
            .unwrap();

        let completed = coord
            .get_login(&owner, started.attempt_id.clone())
            .await
            .unwrap();
        assert_eq!(completed.state, AccountBridgeLoginAttemptState::Completed);
        let conn = completed.connection.expect("completed connection");
        assert_eq!(*plugin.fetch_models_calls.lock().unwrap(), 1);
        assert_eq!(*plugin.refresh_calls.lock().unwrap(), 0);

        // Catalog is immediately populated without any POST /model-catalog/refresh!
        let page = coord
            .list_model_catalog(&owner, AccountBridgeModelCatalogPageRequest::default())
            .await
            .unwrap();
        assert_eq!(page.models.len(), 1);
        assert_eq!(page.models[0].model, "gpt-5-sync");

        // Second `get_login` on already-completed attempt must NOT re-trigger initial sync.
        let repeat = coord.get_login(&owner, started.attempt_id).await.unwrap();
        assert_eq!(repeat.state, AccountBridgeLoginAttemptState::Completed);
        assert_eq!(*plugin.fetch_models_calls.lock().unwrap(), 1);
        assert_eq!(*plugin.refresh_calls.lock().unwrap(), 0);

        // Same-account re-login preserves `revision == 1` while advancing `credential_generation`
        // `1 -> 2`; initial catalog sync writes gen-2 models, and a stale `Some(1)` catalog write
        // at `revision == 1` MUST fail with `Conflict` without overwriting the gen-2 catalog.
        *plugin.start_challenge.lock().unwrap() = Some(Ok(AccountBridgePluginChallenge::Browser {
            authorization_url: "https://vendor.example/oauth?state=RELOGIN-NONCE".to_owned(),
        }));
        plugin
            .polls
            .lock()
            .unwrap()
            .push_back(Ok(AccountBridgePluginPoll::Completed {
                account_id: "acct-sync-1".to_owned(),
                token_set: SecretBytes::new(br#"{"access":"tok-relogin-gen2"}"#.to_vec()),
                expires_at: 4_102_444_800,
            }));
        plugin
            .models_results
            .lock()
            .unwrap()
            .push_back(Ok(vec![AccountBridgeFetchedModel {
                id: "gpt-5-sync-gen2".to_owned(),
                display_name: "GPT-5 Sync Gen2".to_owned(),
            }]));
        let relogin_started = coord
            .begin_login(
                &owner,
                BeginAccountBridgeLogin {
                    connector: AccountBridgeConnector::Openai,
                    connection_id: Some(conn.id.clone()),
                    name: Some("Auto Sync".to_owned()),
                },
            )
            .await
            .unwrap();
        let relogged = coord
            .get_login(&owner, relogin_started.attempt_id)
            .await
            .unwrap()
            .connection
            .expect("relogged connection");
        assert_eq!(relogged.id, conn.id);
        assert_eq!(relogged.revision, 1);
        assert_eq!(relogged.credential_generation, 2);
        assert_eq!(*plugin.fetch_models_calls.lock().unwrap(), 2);
        assert_eq!(*plugin.refresh_calls.lock().unwrap(), 0);

        // Stale gen-1 catalog write at same revision 1 must fail with Conflict without clobbering.
        let conn_uuid = Uuid::parse_str(&conn.id).unwrap();
        let err = authority
            .refresh_model_catalog(
                &owner,
                conn_uuid,
                relogged.revision,
                Some(1),
                &[AccountBridgeCatalogItemInput {
                    model: "stale-gen1-model".to_owned(),
                    name: "Stale".to_owned(),
                }],
            )
            .await
            .unwrap_err();
        assert_eq!(err, AccountBridgeAuthorityPortError::Conflict);
        let page_after = coord
            .list_model_catalog(&owner, AccountBridgeModelCatalogPageRequest::default())
            .await
            .unwrap();
        assert_eq!(page_after.models.len(), 1);
        assert_eq!(page_after.models[0].model, "gpt-5-sync-gen2");
    }

    #[tokio::test]
    async fn r495_get_login_initial_sync_credential_expired_never_refreshes_or_rolls_back() {
        let authority = Arc::new(FakeAuthority::new());
        let plugin = Arc::new(FakePlugin::new());
        let browser = Arc::new(FakeBrowser {
            fail: false,
            opened: Mutex::new(Vec::new()),
        });
        plugin
            .polls
            .lock()
            .unwrap()
            .push_back(Ok(AccountBridgePluginPoll::Completed {
                account_id: "acct-sync-exp".to_owned(),
                token_set: SecretBytes::new(br#"{"access":"tok-exp"}"#.to_vec()),
                expires_at: 4_102_444_800,
            }));
        plugin
            .models_results
            .lock()
            .unwrap()
            .push_back(Err(AccountBridgePluginError::CredentialExpired));

        let coord =
            AccountBridgeCoordinator::new(authority.clone(), plugin.clone(), browser.clone());
        let owner = auth("alice", &[Role::User], 7);
        let started = coord
            .begin_login(
                &owner,
                BeginAccountBridgeLogin {
                    connector: AccountBridgeConnector::Anthropic,
                    connection_id: None,
                    name: None,
                },
            )
            .await
            .unwrap();

        let completed = coord.get_login(&owner, started.attempt_id).await.unwrap();
        assert_eq!(completed.state, AccountBridgeLoginAttemptState::Completed);
        let conn = completed.connection.expect("connection stays Ready");
        assert_eq!(conn.state, AccountBridgeConnectionState::Ready);
        assert_eq!(conn.credential_generation, 1);
        assert_eq!(*plugin.fetch_models_calls.lock().unwrap(), 1);
        assert_eq!(*plugin.refresh_calls.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn r495_concurrent_get_login_runs_initial_catalog_sync_strictly_once() {
        // Phase A: Overlap while Poller 1 is paused mid-`complete_login_attempt` (row still
        // Pending in DB) AND mid-`fetch_models` (row Completed in DB, catalog still empty).
        let authority = Arc::new(FakeAuthority::new());
        let plugin = Arc::new(FakePlugin::new());
        let browser = Arc::new(FakeBrowser {
            fail: false,
            opened: Mutex::new(Vec::new()),
        });
        let complete_gate = Arc::new(AsyncGate {
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        let fetch_gate = Arc::new(AsyncGate {
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        authority.state.lock().unwrap().complete_gate = Some(complete_gate.clone());
        *plugin.fetch_models_gate.lock().unwrap() = Some(fetch_gate.clone());

        plugin
            .polls
            .lock()
            .unwrap()
            .push_back(Ok(AccountBridgePluginPoll::Completed {
                account_id: "acct-conc-1".to_owned(),
                token_set: SecretBytes::new(br#"{"access":"tok-conc"}"#.to_vec()),
                expires_at: 4_102_444_800,
            }));
        plugin
            .models_results
            .lock()
            .unwrap()
            .push_back(Ok(vec![AccountBridgeFetchedModel {
                id: "gpt-5-conc".to_owned(),
                display_name: "GPT-5 Concurrent".to_owned(),
            }]));

        let coord = Arc::new(AccountBridgeCoordinator::new(
            authority.clone(),
            plugin.clone(),
            browser,
        ));
        let owner = auth("alice", &[Role::User], 7);
        let started = coord
            .begin_login(
                &owner,
                BeginAccountBridgeLogin {
                    connector: AccountBridgeConnector::Openai,
                    connection_id: None,
                    name: None,
                },
            )
            .await
            .unwrap();

        let complete_entered = complete_gate.entered.notified();
        tokio::pin!(complete_entered);
        complete_entered.as_mut().enable();
        let fetch_entered = fetch_gate.entered.notified();
        tokio::pin!(fetch_entered);
        fetch_entered.as_mut().enable();

        let coord1 = coord.clone();
        let owner1 = owner.clone();
        let id1 = started.attempt_id.clone();
        let poller1 = tokio::spawn(async move { coord1.get_login(&owner1, id1).await });

        // Wait until Poller 1 is inside `complete_login_attempt` (DB attempt still Pending).
        complete_entered.await;

        // Spawn Poller 2 while Poller 1 is mid-`complete_login_attempt`. Poller 2 MUST wait on
        // `slot_arc.lock().await` rather than marking the attempt Failed!
        let coord2 = coord.clone();
        let owner2 = owner.clone();
        let id2 = started.attempt_id.clone();
        let poller2 = tokio::spawn(async move {
            let reply = coord2.get_login(&owner2, id2).await?;
            let catalog_now = coord2
                .list_model_catalog(&owner2, AccountBridgeModelCatalogPageRequest::default())
                .await?;
            Ok::<_, AppError>((reply, catalog_now.models.len()))
        });
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(
            !poller2.is_finished(),
            "Poller 2 must block behind Poller 1 during complete_login_attempt"
        );

        // Release `complete_login_attempt` -> DB attempt is now Completed, Poller 1 enters `fetch_models`.
        complete_gate.release.notify_waiters();
        fetch_entered.await;

        // Spawn Poller 3 after DB row is Completed but while initial catalog sync is still in flight.
        // Both Poller 2 and Poller 3 MUST keep waiting so neither observes premature 0-model Completed!
        let coord3 = coord.clone();
        let owner3 = owner.clone();
        let id3 = started.attempt_id.clone();
        let poller3 = tokio::spawn(async move {
            let reply = coord3.get_login(&owner3, id3).await?;
            let catalog_now = coord3
                .list_model_catalog(&owner3, AccountBridgeModelCatalogPageRequest::default())
                .await?;
            Ok::<_, AppError>((reply, catalog_now.models.len()))
        });
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(
            !poller2.is_finished(),
            "Poller 2 must block behind Poller 1 during sync_initial_catalog_best_effort"
        );
        assert!(
            !poller3.is_finished(),
            "Poller 3 must block behind Poller 1 during sync_initial_catalog_best_effort"
        );

        // Release `fetch_models` -> Poller 1 writes catalog, releases slot, all 3 pollers observe Completed + 1 model.
        fetch_gate.release.notify_waiters();
        let a1 = poller1.await.unwrap().unwrap();
        let (a2, cat2) = poller2.await.unwrap().unwrap();
        let (a3, cat3) = poller3.await.unwrap().unwrap();
        assert_eq!(a1.state, AccountBridgeLoginAttemptState::Completed);
        assert_eq!(a2.state, AccountBridgeLoginAttemptState::Completed);
        assert_eq!(a3.state, AccountBridgeLoginAttemptState::Completed);
        assert_eq!(cat2, 1, "Poller 2 must see populated catalog immediately");
        assert_eq!(cat3, 1, "Poller 3 must see populated catalog immediately");
        assert_eq!(*plugin.fetch_models_calls.lock().unwrap(), 1);
        assert_eq!(*plugin.refresh_calls.lock().unwrap(), 0);
        let page = coord
            .list_model_catalog(&owner, AccountBridgeModelCatalogPageRequest::default())
            .await
            .unwrap();
        assert_eq!(page.models.len(), 1);
        assert_eq!(page.models[0].model, "gpt-5-conc");
    }
}
