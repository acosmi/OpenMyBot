//! Built-in Account Bridge v2 streaming provider adapter (`spec revision R486`).
//!
//! Every `start` re-verifies the immutable v2 snapshot, connection, catalog entry, actor
//! `auth_generation`, and dataset binding in PostgreSQL before releasing all database locks,
//! opens current Vault credentials (running at most one strict refresh when expired or on a
//! pre-event `credential_expired`), dispatches `[credential_load, infer]` over the semantic-neutral
//! [`AccountBridgeRuntimeTransport`] implemented by Desktop over `AccountBridgeSupervisor`,
//! decodes Anthropic SSE events via [`AnthropicDecoder`], and settles final usage/completion
//! strictly on `infer_end`.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use openmybot_application::{
    AccountBridgeRunBinding, ProviderAdapter, ProviderEvent, ProviderFailure, ProviderPortError,
    ProviderRequest, ProviderRoute, ProviderSession, ProviderUsage, StopOutcome,
};
use openmybot_contracts::account_bridge::AccountBridgeConnector;
use openmybot_contracts::auth::{AuthContext, AuthContextBuilder};
use openmybot_contracts::ids::{DeploymentId, TenantId};
use openmybot_domain::vault::SecretBytes;
use serde_json::{Map, Value};
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::anthropic::{self, AnthropicDecoder};
use super::common::{ImmediateSession, validate_request};
use crate::account_bridge::{
    AccountBridgeAuthorityError, PostgresAccountBridgeStore, SensitiveAccountBridgeTokens,
};
use crate::db::{InfraError, pool::DatabasePool};
use crate::model_dataset::{ModelDatasetError, PostgresModelDatasetBinding};
use crate::model_runtime::{self, LoadedAccountBridgeSelection};
use crate::recovery_control::RecoveryReadGate;
use crate::thread_history_writer::history_closed_for_read;

const DB_RECHECK_MAX_BUDGET: Duration = Duration::from_secs(10);
const REFRESH_OP_MAX_BUDGET: Duration = Duration::from_secs(30);

/// Closed 11-variant error code set mirroring `wrokbot-account-bridge/1` (`spec revision R486`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountBridgeErrorCode {
    InvalidRequest,
    ConnectorUnavailable,
    CredentialMissing,
    CredentialExpired,
    CredentialInvalid,
    LoginExpired,
    Cancelled,
    RateLimited,
    UpstreamRejected,
    UpstreamUnavailable,
    Internal,
}

/// Authoritative final token usage reported by the plugin's `infer_end(completed)` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountBridgeInferUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_input_tokens: u64,
    pub cache_creation_input_tokens: u64,
}

/// Semantic-neutral reply produced by [`AccountBridgeRuntimeTransport::refresh`].
pub enum AccountBridgeRefreshReply {
    /// Plugin returned a new opaque JSON token set and its refresh deadline (`expires_at` Unix seconds).
    Refreshed {
        token_set: SecretBytes,
        expires_at: u64,
    },
    /// Plugin refused or failed the refresh with a closed protocol error code.
    Failed(AccountBridgeErrorCode),
    /// Plugin returned an unexpected or mismatched reply frame.
    ProtocolViolation,
}

impl core::fmt::Debug for AccountBridgeRefreshReply {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Refreshed { expires_at, .. } => f
                .debug_struct("AccountBridgeRefreshReply::Refreshed")
                .field("token_set", &"[redacted]")
                .field("expires_at", expires_at)
                .finish(),
            Self::Failed(code) => f
                .debug_tuple("AccountBridgeRefreshReply::Failed")
                .field(code)
                .finish(),
            Self::ProtocolViolation => f.write_str("AccountBridgeRefreshReply::ProtocolViolation"),
        }
    }
}

/// Semantic-neutral frame yielded by [`AccountBridgeInferFrameStream::next_frame`].
#[derive(Debug, Clone, PartialEq)]
pub enum AccountBridgeInferFrame {
    /// One Anthropic Messages SSE event JSON object carried by `infer_event`.
    Event(Map<String, Value>),
    /// Terminal `infer_end(completed)` with authoritative final usage.
    Completed(AccountBridgeInferUsage),
    /// Terminal `infer_end(failed)`, `error`, or `credential_rejected` with closed error code.
    Failed(AccountBridgeErrorCode),
    /// Mismatched `requestId` or non-infer plugin frame variant.
    ProtocolViolation,
}

/// Closed transport failure family between [`PostgresAccountBridgeProvider`] and the Desktop
/// subprocess supervisor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountBridgeTransportError {
    /// Release manifest verification, egress proxy startup, process spawn, `hello`, or host shutdown blocked the bridge.
    SourceBlocked,
    /// The plugin child process exited or closed stdio while handling or sending frames.
    ProcessExited {
        /// Monotonic supervisor instance generation that exited.
        generation: u64,
    },
    /// Local frame encoding or request validation failed before bytes reached the plugin.
    InvalidFrame,
}

/// Async stream of semantic infer frames attributed to one in-flight `infer` request.
#[async_trait]
pub trait AccountBridgeInferFrameStream: Send {
    /// Receive the next event or terminal frame; returns `Ok(None)` on clean EOF after termination.
    async fn next_frame(
        &mut self,
    ) -> Result<Option<AccountBridgeInferFrame>, AccountBridgeTransportError>;
}

/// Narrow semantic host transport implemented by Desktop over `Arc<AccountBridgeSupervisor>`.
#[async_trait]
pub trait AccountBridgeRuntimeTransport: Send + Sync {
    /// Atomically load `current_token_set` at `credential_generation` and execute one `refresh`
    /// exchange on the plugin subprocess, returning the serving instance generation and reply.
    async fn refresh(
        &self,
        connection_id: Uuid,
        connector: AccountBridgeConnector,
        credential_generation: u64,
        current_token_set: &SecretBytes,
    ) -> Result<(u64, AccountBridgeRefreshReply), AccountBridgeTransportError>;

    /// Atomically load `token_set` at `credential_generation` and start one streaming `infer`
    /// request, returning `(instance_generation, infer_request_id, stream)`.
    async fn infer_stream(
        &self,
        connection_id: Uuid,
        connector: AccountBridgeConnector,
        credential_generation: u64,
        token_set: &SecretBytes,
        body: Map<String, Value>,
    ) -> Result<(u64, String, Box<dyn AccountBridgeInferFrameStream>), AccountBridgeTransportError>;

    /// Deliver a best-effort one-way `infer_cancel` frame for `target_request_id` when live.
    async fn send_cancel(
        &self,
        target_request_id: &str,
    ) -> Result<bool, AccountBridgeTransportError>;
}

/// PostgreSQL/Vault-backed built-in Account Bridge v2 provider adapter.
pub struct PostgresAccountBridgeProvider {
    pool: DatabasePool,
    deployment: DeploymentId,
    tenant: TenantId,
    store: Arc<PostgresAccountBridgeStore>,
    transport: Arc<dyn AccountBridgeRuntimeTransport>,
    run_deadline: Option<Duration>,
    stall_timeout: Option<Duration>,
    model_dataset_binding: Option<Arc<PostgresModelDatasetBinding>>,
    recovery_gate: RecoveryReadGate,
}

impl PostgresAccountBridgeProvider {
    /// Construct the Desktop Local Account Bridge provider; rejects `Some(Duration::ZERO)` budgets.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        pool: DatabasePool,
        deployment: DeploymentId,
        tenant: TenantId,
        store: Arc<PostgresAccountBridgeStore>,
        transport: Arc<dyn AccountBridgeRuntimeTransport>,
        run_deadline: Option<Duration>,
        stall_timeout: Option<Duration>,
        recovery_gate: RecoveryReadGate,
    ) -> Result<Self, ProviderPortError> {
        if deployment.as_str().is_empty()
            || tenant.as_str().is_empty()
            || run_deadline.is_some_and(|d| d.is_zero())
            || stall_timeout.is_some_and(|d| d.is_zero())
            || !recovery_gate.matches_server_scope(&pool, deployment.as_str(), tenant.as_str())
        {
            return Err(invalid("account_bridge_configuration"));
        }
        Ok(Self {
            pool,
            deployment,
            tenant,
            store,
            transport,
            run_deadline,
            stall_timeout,
            model_dataset_binding: None,
            recovery_gate,
        })
    }

    /// Attach the dataset provenance binding once; missing binding keeps v2 closed.
    pub fn with_model_dataset_binding(
        mut self,
        binding: Arc<PostgresModelDatasetBinding>,
    ) -> Result<Self, ProviderPortError> {
        if self.model_dataset_binding.is_some()
            || !binding.matches_pool_scope(&self.pool, &self.deployment, &self.tenant)
        {
            return Err(invalid("model_dataset_binding"));
        }
        self.model_dataset_binding = Some(binding);
        Ok(self)
    }

    async fn recheck_start_in_db(
        &self,
        expected: &AccountBridgeRunBinding,
        db_deadline: Instant,
    ) -> Result<LoadedAccountBridgeSelection, ProviderPortError> {
        let dataset_binding = self
            .model_dataset_binding
            .as_ref()
            .ok_or_else(|| invalid("model_dataset_binding"))?;
        if !dataset_binding.matches_pool_scope(&self.pool, &self.deployment, &self.tenant) {
            return Err(invalid("model_dataset_binding"));
        }
        let admission = self
            .recovery_gate
            .borrow_worker_before(db_deadline)
            .await
            .map_err(|_| ProviderPortError::Unavailable)?;
        let mut checkout = dataset_binding
            .checkout(db_deadline)
            .await
            .map_err(map_start_dataset)?;
        let transaction = checkout
            .begin_read_committed()
            .await
            .map_err(map_start_transaction)?;

        let result = async {
            let remaining_ms = db_deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .max(1)
                .to_string();
            transaction
                .as_transaction()
                .query_one(
                    "SELECT set_config('statement_timeout', $1, true), set_config('lock_timeout', $1, true)",
                    &[&remaining_ms],
                )
                .await
                .map_err(|_| ProviderPortError::Unavailable)?;
            let lease = expected
                .identity_lease()
                .map_err(|_| invalid("account_bridge_binding"))?;
            let loaded = model_runtime::load_account_bridge_v2_for_start(
                &transaction,
                &self.deployment,
                &self.tenant,
                expected,
            )
            .await?;
            match history_closed_for_read(
                transaction.as_transaction(),
                &self.deployment,
                &self.tenant,
                lease.thread_id(),
            )
            .await
            {
                Ok(true) => return Err(invalid("account_bridge_binding")),
                Ok(false) => {}
                Err(InfraError::Connect { .. } | InfraError::Query { .. }) => {
                    return Err(ProviderPortError::Unavailable);
                }
                Err(_) => return Err(invalid("thread_history_writer")),
            }
            if Instant::now() >= db_deadline {
                return Err(ProviderPortError::Unavailable);
            }
            admission
                .verify_current_before(db_deadline)
                .map_err(|_| ProviderPortError::Unavailable)?;
            Ok(loaded)
        }
        .await;

        let rolled_back = transaction.rollback().await;
        drop(checkout);
        drop(admission);

        let loaded = result?;
        if rolled_back.is_err() || Instant::now() >= db_deadline {
            return Err(ProviderPortError::Unavailable);
        }
        Ok(loaded)
    }

    async fn perform_strict_refresh(
        &self,
        auth: &AuthContext,
        connection_id: Uuid,
        connection_revision: i64,
        connector: AccountBridgeConnector,
        cancel: &CancellationToken,
        op_deadline: Option<tokio::time::Instant>,
    ) -> Result<(u64, SecretBytes), RefreshAttemptFailure> {
        let refresh_deadline = compute_std_deadline(REFRESH_OP_MAX_BUDGET, op_deadline);
        let (mut session, current_tokens) = self
            .store
            .begin_refresh(
                auth,
                connection_id,
                connection_revision,
                cancel,
                refresh_deadline.into(),
            )
            .await
            .map_err(|err| RefreshAttemptFailure::Port(map_authority_start_error(err)))?;
        let from_gen = u64::try_from(session.from_generation())
            .map_err(|_| RefreshAttemptFailure::Port(invalid("account_bridge_credential")))?;
        let current_secret = SecretBytes::new(current_tokens.tokens.as_json_bytes().to_vec());
        session
            .admit_refresh_send()
            .await
            .map_err(|err| RefreshAttemptFailure::Port(map_authority_start_error(err)))?;

        let wait_limit = compute_frame_wait_deadline(self.stall_timeout, op_deadline);
        let reply = match wait_limit {
            Some(limit) => match tokio::time::timeout_at(
                limit,
                self.transport
                    .refresh(connection_id, connector, from_gen, &current_secret),
            )
            .await
            {
                Ok(res) => res,
                Err(_) => {
                    // Drop session without committing so connection stays durably `rotation_pending`.
                    drop(session);
                    return Err(RefreshAttemptFailure::SessionFailed(
                        ProviderFailure::StreamStalled,
                    ));
                }
            },
            None => {
                self.transport
                    .refresh(connection_id, connector, from_gen, &current_secret)
                    .await
            }
        };
        let (_generation, outcome) = match reply {
            Ok(pair) => pair,
            Err(AccountBridgeTransportError::SourceBlocked) => {
                drop(session);
                return Err(RefreshAttemptFailure::Port(invalid(
                    "account_bridge_source_blocked",
                )));
            }
            Err(AccountBridgeTransportError::InvalidFrame) => {
                drop(session);
                return Err(RefreshAttemptFailure::Port(invalid("provider_request")));
            }
            Err(AccountBridgeTransportError::ProcessExited { .. }) => {
                // Unknown refresh outcome: leave connection durably `rotation_pending`, never resend.
                drop(session);
                return Err(RefreshAttemptFailure::Port(
                    ProviderPortError::CommitUnknown,
                ));
            }
        };
        match outcome {
            AccountBridgeRefreshReply::Refreshed {
                token_set,
                expires_at,
            } => {
                let sensitive = SensitiveAccountBridgeTokens::from_json_bytes(token_set.expose())
                    .map_err(|_| {
                    RefreshAttemptFailure::SessionFailed(ProviderFailure::InvalidResponse)
                })?;
                let updated = session
                    .commit_refresh(&sensitive, expires_at)
                    .await
                    .map_err(|err| {
                        RefreshAttemptFailure::Port(map_authority_refresh_commit_error(err))
                    })?;
                let new_gen = u64::try_from(updated.credential_generation).map_err(|_| {
                    RefreshAttemptFailure::Port(invalid("account_bridge_credential"))
                })?;
                Ok((new_gen, token_set))
            }
            AccountBridgeRefreshReply::Failed(code) => {
                drop(session);
                Err(RefreshAttemptFailure::SessionFailed(
                    map_refresh_error_code(code),
                ))
            }
            AccountBridgeRefreshReply::ProtocolViolation => {
                drop(session);
                Err(RefreshAttemptFailure::SessionFailed(
                    ProviderFailure::InvalidResponse,
                ))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_infer_once(
        &self,
        connection_id: Uuid,
        connector: AccountBridgeConnector,
        credential_generation: u64,
        token_set: &SecretBytes,
        body: Map<String, Value>,
        op_deadline: Option<tokio::time::Instant>,
    ) -> Result<StartedInfer, ProviderPortError> {
        let (generation, infer_request_id, mut stream) = self
            .transport
            .infer_stream(
                connection_id,
                connector,
                credential_generation,
                token_set,
                body,
            )
            .await
            .map_err(|err| match err {
                AccountBridgeTransportError::SourceBlocked => {
                    invalid("account_bridge_source_blocked")
                }
                AccountBridgeTransportError::InvalidFrame => invalid("provider_request"),
                AccountBridgeTransportError::ProcessExited { .. } => {
                    ProviderPortError::CommitUnknown
                }
            })?;
        let first_wait = compute_frame_wait_deadline(self.stall_timeout, op_deadline);
        let first_frame = match first_wait {
            Some(limit) => match tokio::time::timeout_at(limit, stream.next_frame()).await {
                Ok(res) => res,
                Err(_) => {
                    best_effort_cancel(&self.transport, &infer_request_id).await;
                    return Ok(StartedInfer::Immediate(ProviderFailure::StreamStalled));
                }
            },
            None => stream.next_frame().await,
        };
        match first_frame {
            Ok(Some(frame)) => Ok(StartedInfer::FirstFrame {
                generation,
                request_id: infer_request_id,
                stream,
                first_frame: frame,
            }),
            Ok(None) | Err(AccountBridgeTransportError::ProcessExited { .. }) => {
                Err(ProviderPortError::CommitUnknown)
            }
            Err(AccountBridgeTransportError::SourceBlocked)
            | Err(AccountBridgeTransportError::InvalidFrame) => {
                best_effort_cancel(&self.transport, &infer_request_id).await;
                Ok(StartedInfer::Immediate(ProviderFailure::InvalidResponse))
            }
        }
    }
}

enum RefreshAttemptFailure {
    Port(ProviderPortError),
    SessionFailed(ProviderFailure),
}

enum StartedInfer {
    FirstFrame {
        generation: u64,
        request_id: String,
        stream: Box<dyn AccountBridgeInferFrameStream>,
        first_frame: AccountBridgeInferFrame,
    },
    Immediate(ProviderFailure),
}

impl core::fmt::Debug for PostgresAccountBridgeProvider {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PostgresAccountBridgeProvider([redacted])")
    }
}

#[async_trait]
impl ProviderAdapter for PostgresAccountBridgeProvider {
    async fn start(
        &self,
        request: ProviderRequest,
    ) -> Result<Box<dyn ProviderSession>, ProviderPortError> {
        let ProviderRoute::AccountBridgeModel(expected) = &request.route else {
            return Err(invalid("account_bridge_route"));
        };
        if expected.deployment() != &self.deployment || expected.tenant() != &self.tenant {
            return Err(invalid("account_bridge_scope"));
        }
        if request.rate_card.is_some() || request.cost_cap.is_some() {
            return Err(invalid("account_bridge_unpriced"));
        }
        if request.thinking_effort.is_some() {
            return Err(invalid("account_bridge_thinking_effort"));
        }
        validate_request(&request)?;
        if openmybot_domain::content_governance::contains_known_secret(expected.model()) {
            return Err(invalid("content_secret"));
        }
        let body = anthropic::build_request_body_object(expected.model(), &request)?;

        let started_std = Instant::now();
        let started_tokio = tokio::time::Instant::now();
        let op_deadline = match self.run_deadline {
            Some(budget) => Some(
                started_tokio
                    .checked_add(budget)
                    .ok_or_else(|| invalid("account_bridge_configuration"))?,
            ),
            None => None,
        };
        let db_budget = self
            .run_deadline
            .map_or(DB_RECHECK_MAX_BUDGET, |d| DB_RECHECK_MAX_BUDGET.min(d));
        let db_deadline = started_std + db_budget;

        let loaded = self.recheck_start_in_db(expected, db_deadline).await?;

        let auth = AuthContextBuilder::from_verified_session(
            self.deployment.clone(),
            self.tenant.clone(),
            loaded.binding.actor().clone(),
            loaded.current_user_auth_generation,
            false,
        )
        .with_roles(loaded.actor_roles.clone())
        .build();

        let cancel = CancellationToken::new();
        let cred_deadline = compute_std_deadline(DB_RECHECK_MAX_BUDGET, op_deadline);
        let (summary, opened) = self
            .store
            .load_ready_credentials(
                &auth,
                loaded.connection_id,
                Some(loaded.connection_revision),
                &cancel,
                cred_deadline.into(),
            )
            .await
            .map_err(map_authority_start_error)?;
        if summary.connector != loaded.binding.connector()
            || summary.account_id != loaded.binding.account_subject()
        {
            return Err(invalid("account_bridge_binding"));
        }
        let now_unix = u64::try_from(OffsetDateTime::now_utc().unix_timestamp()).unwrap_or(0);
        let (mut active_gen, mut active_tokens, mut refreshed_once) =
            if now_unix >= opened.expires_at {
                match self
                    .perform_strict_refresh(
                        &auth,
                        loaded.connection_id,
                        loaded.connection_revision,
                        loaded.binding.connector(),
                        &cancel,
                        op_deadline,
                    )
                    .await
                {
                    Ok((new_gen, new_tokens)) => (new_gen, new_tokens, true),
                    Err(RefreshAttemptFailure::Port(err)) => return Err(err),
                    Err(RefreshAttemptFailure::SessionFailed(failure)) => {
                        return Ok(Box::new(ImmediateSession::new(ProviderEvent::Failed(
                            failure,
                        ))));
                    }
                }
            } else {
                let gen_u64 = u64::try_from(summary.credential_generation)
                    .map_err(|_| invalid("account_bridge_credential"))?;
                let token_bytes = SecretBytes::new(opened.tokens.as_json_bytes().to_vec());
                (gen_u64, token_bytes, false)
            };

        loop {
            match self
                .start_infer_once(
                    loaded.connection_id,
                    loaded.binding.connector(),
                    active_gen,
                    &active_tokens,
                    body.clone(),
                    op_deadline,
                )
                .await?
            {
                StartedInfer::Immediate(failure) => {
                    return Ok(Box::new(ImmediateSession::new(ProviderEvent::Failed(
                        failure,
                    ))));
                }
                StartedInfer::FirstFrame {
                    generation,
                    request_id,
                    stream,
                    first_frame,
                } => {
                    if !refreshed_once
                        && matches!(
                            first_frame,
                            AccountBridgeInferFrame::Failed(
                                AccountBridgeErrorCode::CredentialExpired
                            )
                        )
                    {
                        drop(stream);
                        refreshed_once = true;
                        match self
                            .perform_strict_refresh(
                                &auth,
                                loaded.connection_id,
                                loaded.connection_revision,
                                loaded.binding.connector(),
                                &cancel,
                                op_deadline,
                            )
                            .await
                        {
                            Ok((new_gen, new_tokens)) => {
                                active_gen = new_gen;
                                active_tokens = new_tokens;
                                continue;
                            }
                            Err(RefreshAttemptFailure::Port(err)) => return Err(err),
                            Err(RefreshAttemptFailure::SessionFailed(failure)) => {
                                return Ok(Box::new(ImmediateSession::new(ProviderEvent::Failed(
                                    failure,
                                ))));
                            }
                        }
                    }
                    return Ok(Box::new(AccountBridgeSession {
                        _instance_generation: generation,
                        request_id,
                        transport: Arc::clone(&self.transport),
                        stream: Some(stream),
                        prefetched: Some(first_frame),
                        decoder: AnthropicDecoder::default(),
                        pending: VecDeque::new(),
                        sse_usage: None,
                        saw_message_stop: false,
                        stall_timeout: self.stall_timeout,
                        op_deadline,
                        cancel_sent: false,
                        ended: false,
                    }));
                }
            }
        }
    }
}

struct AccountBridgeSession {
    _instance_generation: u64,
    request_id: String,
    transport: Arc<dyn AccountBridgeRuntimeTransport>,
    stream: Option<Box<dyn AccountBridgeInferFrameStream>>,
    prefetched: Option<AccountBridgeInferFrame>,
    decoder: AnthropicDecoder,
    pending: VecDeque<ProviderEvent>,
    sse_usage: Option<ProviderUsage>,
    saw_message_stop: bool,
    stall_timeout: Option<Duration>,
    op_deadline: Option<tokio::time::Instant>,
    cancel_sent: bool,
    ended: bool,
}

impl AccountBridgeSession {
    async fn send_cancel_once(&mut self) {
        if !self.cancel_sent {
            self.cancel_sent = true;
            best_effort_cancel(&self.transport, &self.request_id).await;
        }
    }

    fn finish_with_failure(&mut self, failure: ProviderFailure) -> Option<ProviderEvent> {
        self.ended = true;
        self.stream = None;
        self.prefetched = None;
        self.sse_usage = None;
        self.saw_message_stop = false;
        self.pending.clear();
        Some(ProviderEvent::Failed(failure))
    }
}

#[async_trait]
impl ProviderSession for AccountBridgeSession {
    async fn next_event(&mut self) -> Result<Option<ProviderEvent>, ProviderPortError> {
        loop {
            if let Some(event) = self.pending.pop_front() {
                return Ok(Some(event));
            }
            if self.ended {
                return Ok(None);
            }
            let frame = if let Some(prefetched) = self.prefetched.take() {
                prefetched
            } else {
                let Some(stream) = self.stream.as_mut() else {
                    self.ended = true;
                    return Err(ProviderPortError::CommitUnknown);
                };
                let wait_limit = compute_frame_wait_deadline(self.stall_timeout, self.op_deadline);
                let next = match wait_limit {
                    Some(limit) => {
                        match tokio::time::timeout_at(limit, stream.next_frame()).await {
                            Ok(res) => res,
                            Err(_) => {
                                self.send_cancel_once().await;
                                return Ok(self.finish_with_failure(ProviderFailure::StreamStalled));
                            }
                        }
                    }
                    None => stream.next_frame().await,
                };
                match next {
                    Ok(Some(frame)) => frame,
                    Ok(None) | Err(AccountBridgeTransportError::ProcessExited { .. }) => {
                        self.ended = true;
                        self.stream = None;
                        self.sse_usage = None;
                        self.saw_message_stop = false;
                        return Err(ProviderPortError::CommitUnknown);
                    }
                    Err(AccountBridgeTransportError::SourceBlocked)
                    | Err(AccountBridgeTransportError::InvalidFrame) => {
                        self.send_cancel_once().await;
                        return Ok(self.finish_with_failure(ProviderFailure::InvalidResponse));
                    }
                }
            };

            match frame {
                AccountBridgeInferFrame::Event(event) => {
                    match self.decoder.ingest_value(&Value::Object(event)) {
                        Ok(events) => {
                            for ev in events {
                                match ev {
                                    ProviderEvent::Usage(usage) => {
                                        self.sse_usage = Some(usage);
                                    }
                                    ProviderEvent::Completed => {
                                        self.saw_message_stop = true;
                                    }
                                    ProviderEvent::Failed(failure) => {
                                        self.send_cancel_once().await;
                                        return Ok(self.finish_with_failure(failure));
                                    }
                                    other => self.pending.push_back(other),
                                }
                            }
                        }
                        Err(failure) => {
                            self.send_cancel_once().await;
                            return Ok(self.finish_with_failure(failure));
                        }
                    }
                }
                AccountBridgeInferFrame::Completed(end_usage) => {
                    self.ended = true;
                    self.stream = None;
                    let Some(sse_usage) = self.sse_usage.take() else {
                        return Ok(self.finish_with_failure(ProviderFailure::InvalidResponse));
                    };
                    if !self.saw_message_stop {
                        return Ok(self.finish_with_failure(ProviderFailure::InvalidResponse));
                    }
                    let Some(total_tokens) =
                        end_usage.input_tokens.checked_add(end_usage.output_tokens)
                    else {
                        return Ok(self.finish_with_failure(ProviderFailure::InvalidResponse));
                    };
                    let sse_cache_read = sse_usage.cached_input_tokens.unwrap_or(0);
                    let sse_cache_create = sse_usage.cache_creation_input_tokens.unwrap_or(0);
                    if end_usage.input_tokens < sse_usage.input_tokens
                        || end_usage.output_tokens < sse_usage.output_tokens
                        || end_usage.cache_read_input_tokens < sse_cache_read
                        || end_usage.cache_creation_input_tokens < sse_cache_create
                    {
                        return Ok(self.finish_with_failure(ProviderFailure::InvalidResponse));
                    }
                    self.pending.push_back(ProviderEvent::Usage(ProviderUsage {
                        input_tokens: end_usage.input_tokens,
                        output_tokens: end_usage.output_tokens,
                        total_tokens,
                        cached_input_tokens: Some(end_usage.cache_read_input_tokens),
                        cache_creation_input_tokens: Some(end_usage.cache_creation_input_tokens),
                    }));
                    self.pending.push_back(ProviderEvent::Completed);
                }
                AccountBridgeInferFrame::Failed(code) => {
                    return Ok(self.finish_with_failure(map_infer_error_code(code)));
                }
                AccountBridgeInferFrame::ProtocolViolation => {
                    self.send_cancel_once().await;
                    return Ok(self.finish_with_failure(ProviderFailure::InvalidResponse));
                }
            }
        }
    }

    async fn request_stop(&mut self) -> Result<StopOutcome, ProviderPortError> {
        self.ended = true;
        self.stream = None;
        self.prefetched = None;
        self.sse_usage = None;
        self.saw_message_stop = false;
        self.pending.clear();
        self.send_cancel_once().await;
        Ok(StopOutcome::Unsupported)
    }
}

fn map_infer_error_code(code: AccountBridgeErrorCode) -> ProviderFailure {
    match code {
        AccountBridgeErrorCode::CredentialExpired
        | AccountBridgeErrorCode::CredentialInvalid
        | AccountBridgeErrorCode::CredentialMissing => ProviderFailure::Authentication,
        AccountBridgeErrorCode::RateLimited => ProviderFailure::RateLimited { retry_after: None },
        AccountBridgeErrorCode::UpstreamUnavailable => {
            ProviderFailure::ServerUnavailable { retry_after: None }
        }
        AccountBridgeErrorCode::UpstreamRejected | AccountBridgeErrorCode::Cancelled => {
            ProviderFailure::GenerationFailed
        }
        AccountBridgeErrorCode::ConnectorUnavailable
        | AccountBridgeErrorCode::InvalidRequest
        | AccountBridgeErrorCode::LoginExpired => ProviderFailure::InvalidResponse,
        AccountBridgeErrorCode::Internal => ProviderFailure::Transport,
    }
}

fn map_refresh_error_code(code: AccountBridgeErrorCode) -> ProviderFailure {
    // Once `begin_refresh` + `admit_refresh_send` committed, the connection stays durably
    // `rotation_pending` until re-login; never map a failed refresh to retryable RateLimited/ServerUnavailable.
    match code {
        AccountBridgeErrorCode::CredentialExpired
        | AccountBridgeErrorCode::CredentialInvalid
        | AccountBridgeErrorCode::CredentialMissing => ProviderFailure::Authentication,
        AccountBridgeErrorCode::RateLimited
        | AccountBridgeErrorCode::UpstreamUnavailable
        | AccountBridgeErrorCode::Internal => ProviderFailure::Transport,
        AccountBridgeErrorCode::UpstreamRejected | AccountBridgeErrorCode::Cancelled => {
            ProviderFailure::GenerationFailed
        }
        AccountBridgeErrorCode::ConnectorUnavailable
        | AccountBridgeErrorCode::InvalidRequest
        | AccountBridgeErrorCode::LoginExpired => ProviderFailure::InvalidResponse,
    }
}

async fn best_effort_cancel(transport: &Arc<dyn AccountBridgeRuntimeTransport>, target_id: &str) {
    let _ = tokio::time::timeout(Duration::from_secs(1), transport.send_cancel(target_id)).await;
}

fn compute_std_deadline(
    max_budget: Duration,
    op_deadline: Option<tokio::time::Instant>,
) -> Instant {
    let remaining = op_deadline
        .map(|deadline| deadline.saturating_duration_since(tokio::time::Instant::now()))
        .map_or(max_budget, |rem| rem.min(max_budget));
    Instant::now() + remaining.max(Duration::from_millis(1))
}

fn compute_frame_wait_deadline(
    stall_timeout: Option<Duration>,
    op_deadline: Option<tokio::time::Instant>,
) -> Option<tokio::time::Instant> {
    let stall_deadline = stall_timeout.and_then(|s| tokio::time::Instant::now().checked_add(s));
    match (stall_deadline, op_deadline) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn map_authority_start_error(error: AccountBridgeAuthorityError) -> ProviderPortError {
    match error {
        AccountBridgeAuthorityError::NotVisible | AccountBridgeAuthorityError::Conflict => {
            invalid("account_bridge_binding")
        }
        AccountBridgeAuthorityError::AuthRequired => invalid("account_bridge_credential"),
        AccountBridgeAuthorityError::RotationPending
        | AccountBridgeAuthorityError::Unavailable
        | AccountBridgeAuthorityError::Timeout
        | AccountBridgeAuthorityError::Cancelled => ProviderPortError::Unavailable,
        AccountBridgeAuthorityError::CommitUnknown
        | AccountBridgeAuthorityError::ReconciliationRequired => ProviderPortError::CommitUnknown,
        AccountBridgeAuthorityError::InvalidInput
        | AccountBridgeAuthorityError::AttemptClosed
        | AccountBridgeAuthorityError::Corrupt => invalid("account_bridge_binding"),
    }
}

fn map_authority_refresh_commit_error(error: AccountBridgeAuthorityError) -> ProviderPortError {
    match error {
        AccountBridgeAuthorityError::CommitUnknown
        | AccountBridgeAuthorityError::ReconciliationRequired => ProviderPortError::CommitUnknown,
        other => map_authority_start_error(other),
    }
}

fn map_start_dataset(error: ModelDatasetError) -> ProviderPortError {
    match error {
        ModelDatasetError::InvalidBinding => invalid("account_bridge_binding"),
        ModelDatasetError::Unavailable => ProviderPortError::Unavailable,
    }
}

fn map_start_transaction(error: crate::db::pool::TransactionOwnerError) -> ProviderPortError {
    use crate::db::pool::TransactionOwnerError as E;
    match error {
        E::AlreadyStarted => invalid("model_dataset_transaction"),
        E::DeadlineExceeded
        | E::BeginUnavailable
        | E::CommitUnknown
        | E::RollbackUnproven
        | E::CommitAcknowledgedAfterDeadline
        | E::RollbackAcknowledgedAfterDeadline => ProviderPortError::Unavailable,
    }
}

fn invalid(field: &'static str) -> ProviderPortError {
    ProviderPortError::InvalidRequest { field }
}
