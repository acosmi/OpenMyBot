//! Host-memory Desktop Local SDK gateway login orchestration, connection listing, and single-tx
//! local disconnect (`spec revision R490`).
//!
//! This adapter reuses the reviewed gateway transport, authorization journal, account authority,
//! and model catalog without introducing any direct SDK crate dependency edge or secret leakage.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use openmybot_application::sdk_gateway_login::SdkGatewayLoginAdministration;
use openmybot_application::sdk_gateway_model_catalog::SdkGatewayModelCatalog;
use openmybot_contracts::auth::{AuthContext, Role};
use openmybot_contracts::error::AppError;
use openmybot_contracts::ids::{DeploymentId, TenantId};
use openmybot_contracts::sdk_gateway_login::{
    BeginSdkGatewayLogin, DisconnectSdkGatewayConnection, SdkGatewayConnectionList,
    SdkGatewayDisconnected, SdkGatewayLogin, SdkGatewayLoginState,
};
use openmybot_contracts::sdk_gateway_model_catalog::RefreshSdkGatewayModelCatalog;
use time::OffsetDateTime;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::gateway_account::GatewayAccountError;
use crate::gateway_authority::{GatewayAuthorityError, PostgresGatewayAccounts};
use crate::gateway_authorization::journal::{
    CallbackErrorKind, GatewayAuthorizationEnrollmentKind, GatewayAuthorizationJournal,
    GatewayAuthorizationJournalErrorKind, GatewayAuthorizationTokenKind, RegistrationDispatchKind,
};
use crate::gateway_transport::{
    GatewayAttempt, GatewayFenceError, GatewayHttpAuthority, GatewayHttpOutcomes,
    GatewayHttpPermit, GatewayRequestDescriptor, GatewayRequestKind,
};

/// Fixed host-side caller deadline for one SDK gateway login flow (`spec revision R490`).
pub const SDK_GATEWAY_LOGIN_DEADLINE: Duration = Duration::from_secs(180);
/// Independent ceiling for the post-enrollment model catalog refresh (`spec revision R489`/`R490`).
const POST_ENROLL_CATALOG_REFRESH_BUDGET: Duration = Duration::from_secs(30);
/// Bounded wait for `CancelSdkGatewayLogin` to observe task terminal convergence.
const CANCEL_CONVERGENCE_TIMEOUT: Duration = Duration::from_secs(5);
/// Debounce window for stateless connection prewarm (`spec revision R495`).
const PREWARM_DEBOUNCE: Duration = Duration::from_secs(15);
/// Bounded deadline for one stateless prewarm metadata discovery call (`spec revision R495`).
const PREWARM_BUDGET: Duration = Duration::from_secs(10);

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ActorKey {
    deployment: String,
    tenant: String,
    actor: String,
}

impl ActorKey {
    fn of(auth: &AuthContext) -> Self {
        Self {
            deployment: auth.deployment().as_str().to_owned(),
            tenant: auth.tenant().as_str().to_owned(),
            actor: auth.actor().as_str().to_owned(),
        }
    }
}

struct LoginEntry {
    owner: ActorKey,
    login_id: Uuid,
    state: SdkGatewayLoginState,
    expires_at: OffsetDateTime,
    connection_id: Option<String>,
    cancel: CancellationToken,
    done: Arc<Notify>,
}

impl LoginEntry {
    fn snapshot(&self) -> SdkGatewayLogin {
        SdkGatewayLogin {
            login_id: self.login_id.to_string(),
            state: self.state,
            expires_at: self.expires_at,
            connection_id: self.connection_id.clone(),
        }
    }
}

#[derive(Default)]
struct CoordinatorState {
    by_actor: HashMap<ActorKey, Uuid>,
    entries: HashMap<Uuid, LoginEntry>,
}

#[derive(Default)]
struct PrewarmState {
    in_flight: Option<Arc<Notify>>,
    last_succeeded_at: Option<Instant>,
}

struct PrewarmInFlightGuard {
    state: Arc<Mutex<PrewarmState>>,
    notify: Arc<Notify>,
}

impl Drop for PrewarmInFlightGuard {
    fn drop(&mut self) {
        {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard
                .in_flight
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &self.notify))
            {
                guard.in_flight = None;
            }
        }
        self.notify.notify_waiters();
    }
}

/// Host-memory coordinator for Desktop Local SDK gateway login and account administration.
pub struct PostgresSdkGatewayLoginService {
    deployment: DeploymentId,
    tenant: TenantId,
    accounts: Arc<PostgresGatewayAccounts>,
    journal: Arc<GatewayAuthorizationJournal>,
    catalog: Arc<dyn SdkGatewayModelCatalog>,
    state: Arc<Mutex<CoordinatorState>>,
    prewarm: Arc<Mutex<PrewarmState>>,
    root_cancel: CancellationToken,
    active_tasks: Mutex<Vec<JoinHandle<()>>>,
    login_deadline: Duration,
}

impl fmt::Debug for PostgresSdkGatewayLoginService {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PostgresSdkGatewayLoginService")
            .field("deployment", &self.deployment)
            .field("tenant", &self.tenant)
            .finish_non_exhaustive()
    }
}

impl PostgresSdkGatewayLoginService {
    /// Assemble the Desktop Local SDK gateway login service from already-verified dependencies.
    pub fn new(
        deployment: DeploymentId,
        tenant: TenantId,
        accounts: Arc<PostgresGatewayAccounts>,
        journal: Arc<GatewayAuthorizationJournal>,
        catalog: Arc<dyn SdkGatewayModelCatalog>,
    ) -> Self {
        Self {
            deployment,
            tenant,
            accounts,
            journal,
            catalog,
            state: Arc::new(Mutex::new(CoordinatorState::default())),
            prewarm: Arc::new(Mutex::new(PrewarmState::default())),
            root_cancel: CancellationToken::new(),
            active_tasks: Mutex::new(Vec::new()),
            login_deadline: SDK_GATEWAY_LOGIN_DEADLINE,
        }
    }

    /// Override the login deadline in unit/integration tests without waiting 180 real seconds.
    #[cfg(test)]
    #[must_use]
    pub fn with_login_deadline_for_test(mut self, deadline: Duration) -> Self {
        self.login_deadline = deadline;
        self
    }

    /// Cancel all in-flight login tasks and post-enrollment refreshes and await complete drain.
    pub async fn shutdown(&self) {
        self.root_cancel.cancel();
        let handles = {
            let mut guard = self
                .active_tasks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *guard)
        };
        for handle in handles {
            let _ = handle.await;
        }
    }

    fn check_scope(&self, auth: &AuthContext) -> Result<(), AppError> {
        if auth.deployment() != &self.deployment
            || auth.tenant() != &self.tenant
            || !(auth.has_role(Role::User) || auth.has_role(Role::Admin))
        {
            return Err(AppError::NotVisible);
        }
        Ok(())
    }
}

#[async_trait]
impl SdkGatewayLoginAdministration for PostgresSdkGatewayLoginService {
    async fn begin_login(
        &self,
        auth: &AuthContext,
        input: BeginSdkGatewayLogin,
    ) -> Result<SdkGatewayLogin, AppError> {
        self.check_scope(auth)?;
        let trimmed = input
            .trimmed_name()
            .ok_or(AppError::MalformedPayload { field: "name" })?
            .to_owned();
        if self.root_cancel.is_cancelled() {
            return Err(AppError::DependencyUnavailable {
                dependency: "sdk_gateway_login",
            });
        }
        let owner = ActorKey::of(auth);
        let login_id = Uuid::now_v7();
        let ttl = self.login_deadline;
        let ttl_signed =
            time::Duration::try_from(ttl).map_err(|_| AppError::DependencyUnavailable {
                dependency: "sdk_gateway_login",
            })?;
        let expires_at = OffsetDateTime::now_utc().checked_add(ttl_signed).ok_or(
            AppError::DependencyUnavailable {
                dependency: "sdk_gateway_login",
            },
        )?;
        let caller_deadline = Instant::now() + ttl;
        let task_cancel = self.root_cancel.child_token();
        let done = Arc::new(Notify::new());

        let snapshot = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(&existing_id) = guard.by_actor.get(&owner)
                && let Some(existing) = guard.entries.get(&existing_id)
                && !existing.state.is_terminal()
            {
                return Err(AppError::RequestConflict {
                    resource: "sdk_gateway_login",
                });
            }
            if let Some(old_id) = guard.by_actor.insert(owner.clone(), login_id) {
                guard.entries.remove(&old_id);
            }
            let entry = LoginEntry {
                owner,
                login_id,
                state: SdkGatewayLoginState::Starting,
                expires_at,
                connection_id: None,
                cancel: task_cancel.clone(),
                done: Arc::clone(&done),
            };
            let snapshot = entry.snapshot();
            guard.entries.insert(login_id, entry);
            snapshot
        };

        let context = LoginTaskContext {
            login_id,
            auth: auth.clone(),
            trimmed_name: trimmed,
            caller_deadline,
            task_cancel,
            root_cancel: self.root_cancel.clone(),
            done,
            state: Arc::clone(&self.state),
            accounts: Arc::clone(&self.accounts),
            journal: Arc::clone(&self.journal),
            catalog: Arc::clone(&self.catalog),
        };
        let handle = tokio::spawn(run_login_task(context));
        {
            let mut tasks = self
                .active_tasks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            tasks.retain(|h| !h.is_finished());
            tasks.push(handle);
        }

        tracing::info!(login_id = %login_id, state = "starting", "SDK gateway login accepted");
        Ok(snapshot)
    }

    async fn prewarm_login(&self, auth: &AuthContext) -> Result<(), AppError> {
        self.check_scope(auth)?;
        if self.root_cancel.is_cancelled() {
            return Err(AppError::DependencyUnavailable {
                dependency: "sdk_gateway_login",
            });
        }
        let deadline = Instant::now() + PREWARM_BUDGET;
        let binding = auth.request_binding().ok_or(AppError::Unauthenticated)?;
        if binding.kind()
            != openmybot_contracts::request_binding::HostRequestBindingKind::DesktopWindow
        {
            return Err(AppError::Unauthenticated);
        }
        binding
            .verify_current_before(auth, deadline.into_std())
            .await
            .map_err(|error| match error {
                openmybot_contracts::HostRequestBindingError::Unavailable => {
                    AppError::DependencyUnavailable {
                        dependency: "sdk_gateway_login",
                    }
                }
                openmybot_contracts::HostRequestBindingError::Missing
                | openmybot_contracts::HostRequestBindingError::NotCurrent => {
                    AppError::Unauthenticated
                }
            })?;

        enum PrewarmTicket {
            Debounced,
            Follow(Arc<Notify>),
            Lead(Arc<Notify>),
        }

        let ticket = {
            let mut guard = self
                .prewarm
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard
                .last_succeeded_at
                .is_some_and(|at| Instant::now().saturating_duration_since(at) < PREWARM_DEBOUNCE)
            {
                PrewarmTicket::Debounced
            } else if let Some(existing) = guard.in_flight.clone() {
                PrewarmTicket::Follow(existing)
            } else {
                let notify = Arc::new(Notify::new());
                guard.in_flight = Some(Arc::clone(&notify));
                PrewarmTicket::Lead(notify)
            }
        };

        let leader_notify = match ticket {
            PrewarmTicket::Debounced => return Ok(()),
            PrewarmTicket::Follow(existing) => {
                let notified = existing.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                // Re-check under lock after enabling notification to avoid lost wakeups.
                let still_in_flight = {
                    let check = self
                        .prewarm
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    check
                        .in_flight
                        .as_ref()
                        .is_some_and(|current| Arc::ptr_eq(current, &existing))
                };
                if still_in_flight {
                    tokio::select! {
                        biased;
                        () = self.root_cancel.cancelled() => {
                            return Err(AppError::DependencyUnavailable {
                                dependency: "sdk_gateway_login",
                            });
                        }
                        () = tokio::time::sleep_until(deadline) => {}
                        () = notified => {}
                    }
                }
                return Ok(());
            }
            PrewarmTicket::Lead(notify) => notify,
        };

        let _flight_guard = PrewarmInFlightGuard {
            state: Arc::clone(&self.prewarm),
            notify: leader_notify,
        };

        let discovery_authority: Arc<dyn GatewayHttpAuthority> = Arc::new(DiscoveryOnlyAuthority {
            auth: auth.clone(),
            deadline,
        });
        let discovery_outcomes: Arc<dyn GatewayHttpOutcomes> = Arc::new(NoopGatewayOutcomes);
        let Ok(account_client) =
            self.accounts
                .discovery_client(discovery_authority, discovery_outcomes, deadline)
        else {
            return Ok(());
        };
        let cancel = self.root_cancel.child_token();
        let fetched = tokio::select! {
            biased;
            () = self.root_cancel.cancelled() => {
                return Err(AppError::DependencyUnavailable {
                    dependency: "sdk_gateway_login",
                });
            }
            () = tokio::time::sleep_until(deadline) => None,
            result = account_client.fetch_metadata(cancel) => result.ok(),
        };
        if let Some(metadata) = fetched {
            // Deliberately drop `!Clone` GatewayDesktopMetadata immediately (zero caching).
            drop(metadata);
            let mut guard = self
                .prewarm
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.last_succeeded_at = Some(Instant::now());
        }
        Ok(())
    }

    async fn get_login(
        &self,
        auth: &AuthContext,
        login_id: String,
    ) -> Result<SdkGatewayLogin, AppError> {
        self.check_scope(auth)?;
        let uuid = Uuid::parse_str(&login_id).map_err(|_| AppError::NotVisible)?;
        let owner = ActorKey::of(auth);
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard.entries.get(&uuid).ok_or(AppError::NotVisible)?;
        if entry.owner != owner {
            return Err(AppError::NotVisible);
        }
        Ok(entry.snapshot())
    }

    async fn cancel_login(
        &self,
        auth: &AuthContext,
        login_id: String,
    ) -> Result<SdkGatewayLogin, AppError> {
        self.check_scope(auth)?;
        let uuid = Uuid::parse_str(&login_id).map_err(|_| AppError::NotVisible)?;
        let owner = ActorKey::of(auth);
        let (cancel, done) = {
            let guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = guard.entries.get(&uuid).ok_or(AppError::NotVisible)?;
            if entry.owner != owner {
                return Err(AppError::NotVisible);
            }
            if entry.state.is_terminal() {
                return Ok(entry.snapshot());
            }
            (entry.cancel.clone(), Arc::clone(&entry.done))
        };

        cancel.cancel();

        // Register waiter BEFORE checking terminal state under the lock to prevent lost wakeups.
        let deadline = Instant::now() + CANCEL_CONVERGENCE_TIMEOUT;
        loop {
            let notified = done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let guard = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let entry = guard.entries.get(&uuid).ok_or(AppError::NotVisible)?;
                if entry.owner != owner {
                    return Err(AppError::NotVisible);
                }
                if entry.state.is_terminal() {
                    return Ok(entry.snapshot());
                }
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                let guard = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let entry = guard.entries.get(&uuid).ok_or(AppError::NotVisible)?;
                if entry.owner != owner {
                    return Err(AppError::NotVisible);
                }
                return Ok(entry.snapshot());
            }
        }
    }

    async fn list_connections(
        &self,
        auth: &AuthContext,
    ) -> Result<SdkGatewayConnectionList, AppError> {
        self.check_scope(auth)?;
        self.accounts
            .list_connections(auth)
            .await
            .map_err(map_admin_authority_error)
    }

    async fn disconnect_connection(
        &self,
        auth: &AuthContext,
        input: DisconnectSdkGatewayConnection,
    ) -> Result<SdkGatewayDisconnected, AppError> {
        self.check_scope(auth)?;
        let connection_id =
            Uuid::parse_str(&input.connection_id).map_err(|_| AppError::MalformedPayload {
                field: "connection_id",
            })?;
        if input.expected_revision <= 0 {
            return Err(AppError::MalformedPayload {
                field: "expected_revision",
            });
        }
        self.accounts
            .disconnect_connection(auth, connection_id, input.expected_revision)
            .await
            .map_err(map_admin_authority_error)
    }
}

fn map_admin_authority_error(error: GatewayAuthorityError) -> AppError {
    match error {
        GatewayAuthorityError::InvalidInput => AppError::MalformedPayload {
            field: "expected_revision",
        },
        GatewayAuthorityError::NotVisible => AppError::NotVisible,
        GatewayAuthorityError::Conflict => AppError::RequestConflict {
            resource: "sdk_gateway_connection",
        },
        GatewayAuthorityError::CommitUnknown | GatewayAuthorityError::ReconciliationRequired => {
            AppError::ReconciliationRequired { accepted: true }
        }
        GatewayAuthorityError::Unavailable
        | GatewayAuthorityError::Cancelled
        | GatewayAuthorityError::Timeout
        | GatewayAuthorityError::Corrupt
        | GatewayAuthorityError::AccountProtocol => AppError::DependencyUnavailable {
            dependency: "sdk_gateway_login",
        },
    }
}

struct LoginTaskContext {
    login_id: Uuid,
    auth: AuthContext,
    trimmed_name: String,
    caller_deadline: Instant,
    task_cancel: CancellationToken,
    root_cancel: CancellationToken,
    done: Arc<Notify>,
    state: Arc<Mutex<CoordinatorState>>,
    accounts: Arc<PostgresGatewayAccounts>,
    journal: Arc<GatewayAuthorizationJournal>,
    catalog: Arc<dyn SdkGatewayModelCatalog>,
}

/// Ensures `done` is always notified and non-terminal entries settle to `Failed` even on panic.
struct TerminalNotifyGuard {
    login_id: Uuid,
    state: Arc<Mutex<CoordinatorState>>,
    done: Arc<Notify>,
    settled: bool,
}

impl TerminalNotifyGuard {
    fn settle(&mut self, terminal: SdkGatewayLoginState, connection_id: Option<String>) {
        if self.settled {
            return;
        }
        self.settled = true;
        {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(entry) = guard.entries.get_mut(&self.login_id)
                && !entry.state.is_terminal()
            {
                entry.state = terminal;
                entry.connection_id = connection_id;
            }
        }
        self.done.notify_waiters();
    }
}

impl Drop for TerminalNotifyGuard {
    fn drop(&mut self) {
        if !self.settled {
            self.settle(SdkGatewayLoginState::Failed, None);
        }
    }
}

fn set_in_progress_state(
    state: &Arc<Mutex<CoordinatorState>>,
    login_id: Uuid,
    next: SdkGatewayLoginState,
) {
    let mut guard = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(entry) = guard.entries.get_mut(&login_id)
        && !entry.state.is_terminal()
    {
        entry.state = next;
    }
}

async fn run_login_task(ctx: LoginTaskContext) {
    let mut guard = TerminalNotifyGuard {
        login_id: ctx.login_id,
        state: Arc::clone(&ctx.state),
        done: Arc::clone(&ctx.done),
        settled: false,
    };

    match execute_login_steps(&ctx).await {
        Ok((connection_id, revision)) => {
            // Publish `enrolled` BEFORE triggering the independent 30-second catalog refresh.
            let conn_str = connection_id.to_string();
            guard.settle(SdkGatewayLoginState::Enrolled, Some(conn_str.clone()));
            tracing::info!(
                login_id = %ctx.login_id,
                connection_id = %conn_str,
                state = "enrolled",
                "SDK gateway login enrolled"
            );

            let refresh = RefreshSdkGatewayModelCatalog {
                connection_id: conn_str,
                expected_connection_revision: revision,
            };
            tokio::select! {
                biased;
                () = ctx.root_cancel.cancelled() => {},
                _ = tokio::time::timeout(
                    POST_ENROLL_CATALOG_REFRESH_BUDGET,
                    ctx.catalog.refresh(&ctx.auth, &refresh),
                ) => {},
            }
        }
        Err(terminal) => {
            guard.settle(terminal, None);
            tracing::info!(
                login_id = %ctx.login_id,
                state = ?terminal,
                "SDK gateway login ended"
            );
        }
    }
}

async fn execute_login_steps(ctx: &LoginTaskContext) -> Result<(Uuid, i64), SdkGatewayLoginState> {
    if ctx.task_cancel.is_cancelled() {
        return Err(SdkGatewayLoginState::Cancelled);
    }
    if Instant::now() >= ctx.caller_deadline {
        return Err(SdkGatewayLoginState::Expired);
    }

    let transport_factory = ctx
        .accounts
        .transport_factory()
        .map_err(|_| SdkGatewayLoginState::Failed)?;

    // Step 1: fetch and strictly validate desktop OAuth discovery metadata.
    let discovery_authority: Arc<dyn GatewayHttpAuthority> = Arc::new(DiscoveryOnlyAuthority {
        auth: ctx.auth.clone(),
        deadline: ctx.caller_deadline,
    });
    let discovery_outcomes: Arc<dyn GatewayHttpOutcomes> = Arc::new(NoopGatewayOutcomes);
    let account_client = ctx
        .accounts
        .discovery_client(discovery_authority, discovery_outcomes, ctx.caller_deadline)
        .map_err(|error| match error {
            GatewayAuthorityError::Cancelled => SdkGatewayLoginState::Cancelled,
            GatewayAuthorityError::Timeout if Instant::now() >= ctx.caller_deadline => {
                SdkGatewayLoginState::Expired
            }
            _ => SdkGatewayLoginState::Failed,
        })?;
    let metadata = tokio::select! {
        biased;
        () = ctx.task_cancel.cancelled() => return Err(SdkGatewayLoginState::Cancelled),
        () = tokio::time::sleep_until(ctx.caller_deadline) => return Err(SdkGatewayLoginState::Expired),
        result = account_client.fetch_metadata(ctx.task_cancel.clone()) => {
            result.map_err(|error| map_account_error(error, ctx.caller_deadline))?
        }
    };

    // Step 2: create journal attempt, dynamically register public client, build URL, hand off to browser.
    let wait_owner = ctx
        .journal
        .start_callback(
            &ctx.auth,
            metadata,
            ctx.task_cancel.clone(),
            ctx.caller_deadline.into_std(),
            &transport_factory,
        )
        .await
        .map_err(|error| map_callback_error(error.kind()))?;
    set_in_progress_state(&ctx.state, ctx.login_id, SdkGatewayLoginState::Waiting);

    // Step 3: await single-use loopback callback and verify state + code.
    let verified_code = ctx
        .journal
        .wait_callback(&ctx.auth, wait_owner)
        .await
        .map_err(|error| map_callback_error(error.kind()))?;
    set_in_progress_state(&ctx.state, ctx.login_id, SdkGatewayLoginState::Completing);

    // Step 4: exchange authorization code for a token set.
    let token_owner = ctx
        .journal
        .dispatch_token(&ctx.auth, verified_code, &transport_factory)
        .await
        .map_err(|error| map_token_error(error.kind()))?;

    // Step 5: fetch account profile, write/reauthorize/replace connection, and prove readback.
    let enroll_outcomes: Arc<dyn GatewayHttpOutcomes> = Arc::new(NoopGatewayOutcomes);
    let receipt = ctx
        .journal
        .enroll_token_owner(
            &ctx.auth,
            token_owner,
            &ctx.accounts,
            &ctx.trimmed_name,
            enroll_outcomes,
        )
        .await
        .map_err(|error| map_enrollment_error(error.kind()))?;

    Ok((receipt.id(), receipt.revision()))
}

struct DiscoveryOnlyAuthority {
    auth: AuthContext,
    deadline: Instant,
}

struct DiscoveryOnlyPermit {
    deadline: Instant,
}

#[async_trait]
impl GatewayHttpPermit for DiscoveryOnlyPermit {
    fn effective_deadline(&self) -> Option<Instant> {
        Some(self.deadline)
    }

    async fn release_after_headers(self: Box<Self>) -> Result<(), GatewayFenceError> {
        Ok(())
    }
}

#[async_trait]
impl GatewayHttpAuthority for DiscoveryOnlyAuthority {
    async fn before_request(
        &self,
        request: GatewayRequestDescriptor,
        cancel: CancellationToken,
    ) -> Result<Box<dyn GatewayHttpPermit>, GatewayFenceError> {
        if request.kind() != GatewayRequestKind::OAuthDiscovery
            || request.streaming()
            || cancel.is_cancelled()
            || Instant::now() >= self.deadline
        {
            return Err(GatewayFenceError::Refused);
        }
        let binding = self
            .auth
            .request_binding()
            .ok_or(GatewayFenceError::Refused)?;
        tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(GatewayFenceError::Refused),
            () = tokio::time::sleep_until(self.deadline) => return Err(GatewayFenceError::Refused),
            verified = binding.verify_current_before(&self.auth, self.deadline.into_std()) => {
                verified.map_err(|error| match error {
                    openmybot_contracts::HostRequestBindingError::Unavailable => GatewayFenceError::Unavailable,
                    openmybot_contracts::HostRequestBindingError::Missing
                    | openmybot_contracts::HostRequestBindingError::NotCurrent => GatewayFenceError::Refused,
                })?;
            }
        }
        Ok(Box::new(DiscoveryOnlyPermit {
            deadline: self.deadline,
        }))
    }
}

struct NoopGatewayOutcomes;

impl GatewayHttpOutcomes for NoopGatewayOutcomes {
    fn started(&self, _attempt: GatewayAttempt) {}
}

fn map_account_error(error: GatewayAccountError, caller_deadline: Instant) -> SdkGatewayLoginState {
    match error {
        GatewayAccountError::Cancelled => SdkGatewayLoginState::Cancelled,
        GatewayAccountError::Timeout if Instant::now() >= caller_deadline => {
            SdkGatewayLoginState::Expired
        }
        GatewayAccountError::Configuration
        | GatewayAccountError::Timeout
        | GatewayAccountError::Transport
        | GatewayAccountError::HttpStatus(_)
        | GatewayAccountError::ContentType
        | GatewayAccountError::BodyTooLarge
        | GatewayAccountError::Body
        | GatewayAccountError::MetadataInvalid
        | GatewayAccountError::ProfileInvalid => SdkGatewayLoginState::Failed,
    }
}

fn map_journal_error(kind: GatewayAuthorizationJournalErrorKind) -> SdkGatewayLoginState {
    match kind {
        GatewayAuthorizationJournalErrorKind::Cancelled => SdkGatewayLoginState::Cancelled,
        GatewayAuthorizationJournalErrorKind::Deadline => SdkGatewayLoginState::Expired,
        GatewayAuthorizationJournalErrorKind::ObservationUnknown
        | GatewayAuthorizationJournalErrorKind::CommitUnknown
        | GatewayAuthorizationJournalErrorKind::CommitAcknowledgedAfterDeadline
        | GatewayAuthorizationJournalErrorKind::RollbackUnproven
        | GatewayAuthorizationJournalErrorKind::RollbackAcknowledgedAfterDeadline
        | GatewayAuthorizationJournalErrorKind::ReadbackUnproven => SdkGatewayLoginState::Unknown,
        GatewayAuthorizationJournalErrorKind::Refused
        | GatewayAuthorizationJournalErrorKind::Unavailable
        | GatewayAuthorizationJournalErrorKind::LedgerInvalid
        | GatewayAuthorizationJournalErrorKind::SchemaInvalid => SdkGatewayLoginState::Failed,
    }
}

fn map_registration_error(kind: RegistrationDispatchKind) -> SdkGatewayLoginState {
    match kind {
        RegistrationDispatchKind::Cancelled => SdkGatewayLoginState::Cancelled,
        RegistrationDispatchKind::Deadline => SdkGatewayLoginState::Expired,
        RegistrationDispatchKind::RegistrationUnknown
        | RegistrationDispatchKind::CleanupUnknown
        | RegistrationDispatchKind::CommitUnknown
        | RegistrationDispatchKind::CommitAcknowledgedAfterDeadline
        | RegistrationDispatchKind::ReadbackUnproven
        | RegistrationDispatchKind::RollbackAcknowledgedAfterDeadline => {
            SdkGatewayLoginState::Unknown
        }
        RegistrationDispatchKind::BeforeDispatchRefused
        | RegistrationDispatchKind::Unavailable
        | RegistrationDispatchKind::FramingInvalid
        | RegistrationDispatchKind::HttpStatus(_) => SdkGatewayLoginState::Failed,
    }
}

fn map_callback_error(kind: CallbackErrorKind) -> SdkGatewayLoginState {
    match kind {
        CallbackErrorKind::Journal(inner) => map_journal_error(inner),
        CallbackErrorKind::Registration(inner) => map_registration_error(inner),
        CallbackErrorKind::Cancelled => SdkGatewayLoginState::Cancelled,
        CallbackErrorKind::Deadline => SdkGatewayLoginState::Expired,
        CallbackErrorKind::AuthorizationDenied => SdkGatewayLoginState::Denied,
        CallbackErrorKind::ReadbackUnproven
        | CallbackErrorKind::RollbackAcknowledgedAfterDeadline => SdkGatewayLoginState::Unknown,
        CallbackErrorKind::Refused
        | CallbackErrorKind::Unavailable
        | CallbackErrorKind::CallbackIo
        | CallbackErrorKind::AuthorizationRejected => SdkGatewayLoginState::Failed,
    }
}

fn map_token_error(kind: GatewayAuthorizationTokenKind) -> SdkGatewayLoginState {
    match kind {
        GatewayAuthorizationTokenKind::Cancelled => SdkGatewayLoginState::Cancelled,
        GatewayAuthorizationTokenKind::Deadline => SdkGatewayLoginState::Expired,
        GatewayAuthorizationTokenKind::TokenUnknown
        | GatewayAuthorizationTokenKind::CleanupUnknown
        | GatewayAuthorizationTokenKind::CommitUnknown
        | GatewayAuthorizationTokenKind::CommitAcknowledgedAfterDeadline
        | GatewayAuthorizationTokenKind::ReadbackUnproven
        | GatewayAuthorizationTokenKind::RollbackAcknowledgedAfterDeadline => {
            SdkGatewayLoginState::Unknown
        }
        GatewayAuthorizationTokenKind::BeforeDispatchRefused
        | GatewayAuthorizationTokenKind::Unavailable
        | GatewayAuthorizationTokenKind::FramingInvalid
        | GatewayAuthorizationTokenKind::HttpStatus(_)
        | GatewayAuthorizationTokenKind::RequestMismatch
        | GatewayAuthorizationTokenKind::ProducerEnded
        | GatewayAuthorizationTokenKind::BodyTransport
        | GatewayAuthorizationTokenKind::ProtocolInvalid(_) => SdkGatewayLoginState::Failed,
    }
}

fn map_enrollment_error(kind: GatewayAuthorizationEnrollmentKind) -> SdkGatewayLoginState {
    match kind {
        GatewayAuthorizationEnrollmentKind::Cancelled => SdkGatewayLoginState::Cancelled,
        GatewayAuthorizationEnrollmentKind::Deadline => SdkGatewayLoginState::Expired,
        GatewayAuthorizationEnrollmentKind::CleanupUnknown
        | GatewayAuthorizationEnrollmentKind::ClosureUnknown
        | GatewayAuthorizationEnrollmentKind::CommitUnknown
        | GatewayAuthorizationEnrollmentKind::CommitAcknowledgedAfterDeadline
        | GatewayAuthorizationEnrollmentKind::ReadbackUnproven
        | GatewayAuthorizationEnrollmentKind::RollbackAcknowledgedAfterDeadline => {
            SdkGatewayLoginState::Unknown
        }
        GatewayAuthorizationEnrollmentKind::BeforeAdoptionRefused
        | GatewayAuthorizationEnrollmentKind::InvalidInput
        | GatewayAuthorizationEnrollmentKind::Unavailable
        | GatewayAuthorizationEnrollmentKind::HttpStatus(_)
        | GatewayAuthorizationEnrollmentKind::AccountProtocol(_)
        | GatewayAuthorizationEnrollmentKind::Conflict
        | GatewayAuthorizationEnrollmentKind::Corrupt => SdkGatewayLoginState::Failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_callback_error_kinds_classify_exhaustively() {
        assert_eq!(
            map_callback_error(CallbackErrorKind::Journal(
                GatewayAuthorizationJournalErrorKind::CommitUnknown
            )),
            SdkGatewayLoginState::Unknown
        );
        assert_eq!(
            map_callback_error(CallbackErrorKind::Journal(
                GatewayAuthorizationJournalErrorKind::RollbackUnproven
            )),
            SdkGatewayLoginState::Unknown
        );
        assert_eq!(
            map_callback_error(CallbackErrorKind::Journal(
                GatewayAuthorizationJournalErrorKind::Deadline
            )),
            SdkGatewayLoginState::Expired
        );
        assert_eq!(
            map_callback_error(CallbackErrorKind::Registration(
                RegistrationDispatchKind::RegistrationUnknown
            )),
            SdkGatewayLoginState::Unknown
        );
        assert_eq!(
            map_callback_error(CallbackErrorKind::Registration(
                RegistrationDispatchKind::CommitAcknowledgedAfterDeadline
            )),
            SdkGatewayLoginState::Unknown
        );
        assert_eq!(
            map_callback_error(CallbackErrorKind::Registration(
                RegistrationDispatchKind::Cancelled
            )),
            SdkGatewayLoginState::Cancelled
        );
        assert_eq!(
            map_callback_error(CallbackErrorKind::AuthorizationDenied),
            SdkGatewayLoginState::Denied
        );
        assert_eq!(
            map_callback_error(CallbackErrorKind::AuthorizationRejected),
            SdkGatewayLoginState::Failed
        );
        assert_eq!(
            map_token_error(GatewayAuthorizationTokenKind::TokenUnknown),
            SdkGatewayLoginState::Unknown
        );
        assert_eq!(
            map_enrollment_error(GatewayAuthorizationEnrollmentKind::ClosureUnknown),
            SdkGatewayLoginState::Unknown
        );
        assert_eq!(
            map_enrollment_error(
                GatewayAuthorizationEnrollmentKind::CommitAcknowledgedAfterDeadline
            ),
            SdkGatewayLoginState::Unknown
        );
    }

    #[cfg(all(feature = "desktop-local", target_os = "macos"))]
    mod pg_r490_tests {
        use std::io::{BufRead as _, Read as _, Write as _};
        use std::net::SocketAddr;
        use std::path::PathBuf;
        use std::process::{Child, Command, Stdio};
        use std::sync::{Arc, Mutex, OnceLock, Weak};
        use std::time::{Duration, Instant as StdInstant};

        use async_trait::async_trait;
        use openmybot_application::sdk_gateway_login::SdkGatewayLoginAdministration;
        use openmybot_application::sdk_gateway_model_catalog::SdkGatewayModelCatalog;
        use openmybot_contracts::auth::{AuthContext, AuthContextBuilder, AuthGeneration, Role};
        use openmybot_contracts::ids::{ActorId, DeploymentId, TenantId};
        use openmybot_contracts::request_binding::{
            GatewayAuthorizationCallbackUrlInvocation, GatewayAuthorizationCallbackUrlPort,
            GatewayAuthorizationCallbackUrlReceiver, GatewayAuthorizationHostObservation,
            GatewayAuthorizationHostTailFactory, GatewayAuthorizationHostTailWitness,
            GatewayAuthorizationHostTarget, GatewayAuthorizationSessionFacts,
            HostRequestBindingError, HostRequestBindingGuard, HostRequestBindingIdentity,
            HostRequestBindingKind, RequestBindingIssuer, RequestBindingOwnerLease,
            RequestBindingOwnerObservation,
        };
        use openmybot_contracts::sdk_gateway_login::{
            BeginSdkGatewayLogin, DisconnectSdkGatewayConnection, SdkGatewayConnectionState,
            SdkGatewayLoginState, SdkGatewayVendorRevocation,
        };
        use openmybot_contracts::sdk_gateway_model_catalog::SdkGatewayModelCatalogPageRequest;
        use openmybot_domain::vault::{
            KeyVersion, SecretBytes, SecretKind, SecretPrincipal, ServiceId, WrappingKey,
        };
        use serde_json::Value;
        use uuid::Uuid;

        use super::*;
        use crate::auth::single_user::desktop_local::{
            DESKTOP_LOCAL_ACTOR_ID, DESKTOP_LOCAL_EMAIL,
        };
        use crate::db::pool::DatabasePool;
        use crate::gateway_authorization::journal::{
            GatewayAuthorizationJournal, GatewayAuthorizationJournalRuntimeOwner,
        };
        use crate::net::safe_http::{
            CidrAllowlist, DnsResolver, DnsUnavailable, EgressPolicy, SafeDialer,
        };
        use crate::recovery_control::tests::restore_current::RestoreCurrentFixture;
        use crate::sdk_gateway_model_catalog::PostgresSdkGatewayModelCatalog;
        use crate::vault::CredentialRecordVault;

        const TEST_CA: &str = "MIIBYTCCAROgAwIBAgIUV2Gyaxvee9eFEK3h9B3MJM3RdHMwBQYDK2VwMB0xGzAZBgNVBAMMEk9wZW5Cb3QgVzcgVGVzdCBDQTAgFw0yNjA4MjMxNzIxNTNaGA8yMTI2MDczMDE3MjE1M1owHTEbMBkGA1UEAwwST3BlbkJvdCBXNyBUZXN0IENBMCowBQYDK2VwAyEApgBzSV/LoqKcnUaH8XyHAyeVHmSdWzs/pG1QLsZtLXujYzBhMB0GA1UdDgQWBBRGuULlFEmfV4B1pDoFKLlyG87ckjAfBgNVHSMEGDAWgBRGuULlFEmfV4B1pDoFKLlyG87ckjAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAFBgMrZXADQQAhZqm1u2PwIPUkIhbQpjQhEbNUYoF2Abyx+fdXyy5b0QRLqnEK/8DY350B6fiQHd7a6BEa+qN+qhUQNauulgwB";
        const TEST_LEAF: &str = "MIIBgDCCATKgAwIBAgIUWFITT9Bap6fPTrUyiQds6m7YbW4wBQYDK2VwMB0xGzAZBgNVBAMMEk9wZW5Cb3QgVzcgVGVzdCBDQTAgFw0yNjA4MjMxNzIxNTNaGA8yMTI2MDczMDE3MjE1M1owEzERMA8GA1UEAwwIaWRwLnRlc3QwKjAFBgMrZXADIQDUfQYU3Rio5WectHhNXvjIzi67mD9xT6HD7WzyBqMdIKOBizCBiDAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATATBgNVHREEDDAKgghpZHAudGVzdDAdBgNVHQ4EFgQU7WAFDj1TPql991Rys+6HvGt+f2kwHwYDVR0jBBgwFoAURrlC5RRJn1eAdaQ6BSi5chvO3JIwBQYDK2VwA0EAhqOV0ZqpgZsjy3YMiwb4D94mGVQmVikza22FtbWfcC2F4b1GV0YKYCOwdIN9ruFVxguKPy//7tlCnuSzoUzkBQ==";
        const TEST_KEY: &str = "MC4CAQAwBQYDK2VwBCIEIIhvzdQUg5xdTDZfBbx3RK3yTMHjMv2r8AJ5/hgshUDa";

        const PYTHON_TLS: &str = r#"
import base64,http.server,json,os,pathlib,ssl,sys,threading
root=pathlib.Path(sys.argv[1]); os.umask(0o077)
ca,leaf,key=[base64.b64decode(x,validate=True) for x in sys.argv[2:5]]
def pem(kind,data): return ('-----BEGIN '+kind+'-----\n'+base64.encodebytes(data).decode()+'-----END '+kind+'-----\n')
(root/'leaf.pem').write_text(pem('CERTIFICATE',leaf)); (root/'key.pem').write_text(pem('PRIVATE KEY',key))
stop=threading.Event()
def stopping(): sys.stdin.buffer.read(1); stop.set()
thread=threading.Thread(target=stopping); thread.start()
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def send_json(self,code,obj):
        data=json.dumps(obj,separators=(',',':')).encode()
        self.send_response(code); self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(data))); self.send_header('Connection','close'); self.end_headers(); self.wfile.write(data); self.wfile.flush(); self.close_connection=True
    def do_GET(self):
        self.connection.settimeout(5)
        origin=f'https://idp.test:{self.server.server_port}'
        if self.path=='/.well-known/oauth-authorization-server/desktop':
            self.send_json(200,{'issuer':origin,'authorization_endpoint':origin+'/oauth/desktop/authorize','token_endpoint':origin+'/oauth/desktop/token','registration_endpoint':origin+'/oauth/desktop/register','revocation_endpoint':origin+'/oauth/desktop/revoke','scopes_supported':['ai','account'],'response_types_supported':['code'],'code_challenge_methods_supported':['S256'],'token_endpoint_auth_methods_supported':['none'],'grant_types_supported':['authorization_code','refresh_token'],'crabcode_auth_contract_version':2,'gateway_error_contract_version':1})
        elif self.path=='/api/oauth/profile':
            self.send_json(200,{'id':'acct-restore-r490','uuid':'acct-restore-r490','account':{'uuid':'acct-restore-r490','email':'hidden@example.test'},'organization':{'uuid':'org-restore-1'},'name':'Restored Account'})
        elif self.path.split('?')[0]=='/api/v4/managed-models':
            caps={'supports_thinking':False,'supports_adaptive_thinking':False,'supports_isp':False,'supports_web_search':False,'supports_tool_search':False,'supports_structured_output':False,'supports_effort':False,'supports_max_effort':False,'supports_fast_mode':False,'supports_auto_mode':False,'supports_1m_context':False,'supports_prompt_cache':True,'supports_cache_editing':False,'supports_token_efficient':False,'supports_redact_thinking':False,'max_input_tokens':2048,'max_output_tokens':256}
            self.send_json(200,{'code':0,'data':[{'id':'claude-sonnet-4','name':'Restored Claude Sonnet 4','provider':'anthropic','modelId':'upstream-claude-sonnet-4','maxTokens':4096,'isEnabled':True,'chatRuntimeSupported':True,'inputModalities':['text','image'],'capabilities':caps}]})
        else:
            self.send_json(404,{'error':'not_found'})
    def do_POST(self):
        self.connection.settimeout(5)
        n=int(self.headers.get('Content-Length','0'))
        if n>0: self.rfile.read(n)
        if self.path=='/oauth/desktop/register':
            self.send_json(201,{'client_id':'client-r490-new'})
        elif self.path=='/oauth/desktop/token':
            self.send_json(200,{'access_token':'ACCESS_R490_RESTORE','refresh_token':'REFRESH_R490_RESTORE','token_type':'Bearer','expires_in':3600,'scope':'ai account'})
        elif self.path=='/api/v4/managed-models/claude-sonnet-4/anthropic':
            frames=[
                ('message_start',{'type':'message_start','message':{'id':'msg-restore-094','type':'message','role':'assistant','content':[],'usage':{'input_tokens':5,'output_tokens':1}}}),
                ('content_block_start',{'type':'content_block_start','index':0,'content_block':{'type':'text','text':''}}),
                ('content_block_delta',{'type':'content_block_delta','index':0,'delta':{'type':'text_delta','text':'Restored post-replace stream OK.'}}),
                ('content_block_stop',{'type':'content_block_stop','index':0}),
                ('message_delta',{'type':'message_delta','delta':{'stop_reason':'end_turn'},'usage':{'output_tokens':4}}),
                ('message_stop',{'type':'message_stop'}),
            ]
            data=''.join(f'event: {ev}\ndata: '+json.dumps(obj,separators=(',',':'))+'\n\n' for ev,obj in frames).encode()
            self.send_response(200); self.send_header('Content-Type','text/event-stream'); self.send_header('Content-Length',str(len(data))); self.send_header('Connection','close'); self.end_headers(); self.wfile.write(data); self.wfile.flush(); self.close_connection=True
        else:
            self.send_json(404,{'error':'not_found'})
context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); context.load_cert_chain(root/'leaf.pem',root/'key.pem')
class Server(http.server.HTTPServer):
    def get_request(self):
        raw,address=self.socket.accept(); raw.settimeout(3)
        try: return context.wrap_socket(raw,server_side=True),address
        except BaseException: raw.close(); raise
server=Server(('127.0.0.1',0),Handler); server.timeout=.2
print(json.dumps({'port':server.server_port,'ca':list(ca)}),flush=True)
try:
    while not stop.is_set(): server.handle_request()
finally: server.server_close(); stop.set(); thread.join(timeout=2)
print(json.dumps({'stopped':True}),flush=True)
"#;

        struct MiniTls {
            root: PathBuf,
            child: Option<Child>,
            address: SocketAddr,
            ca: Vec<u8>,
            stdout_reader: Option<std::thread::JoinHandle<Result<Vec<u8>, String>>>,
        }

        impl MiniTls {
            fn new(label: &str) -> Self {
                let interpreter = PathBuf::from(
                    std::env::var_os("OPENBOT_TEST_TLS_PYTHON")
                        .expect("OPENBOT_TEST_TLS_PYTHON required"),
                );
                let root = std::env::temp_dir().join(format!(
                    "openmybot-r490-infra-tls-{label}-{}",
                    Uuid::now_v7()
                ));
                std::fs::create_dir(&root).unwrap();
                let mut child = Command::new(interpreter)
                    .args(["-I", "-u", "-c", PYTHON_TLS])
                    .arg(&root)
                    .args([TEST_CA, TEST_LEAF, TEST_KEY])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::inherit())
                    .spawn()
                    .unwrap();
                let stdout = child.stdout.take().unwrap();
                let (tx, rx) = std::sync::mpsc::sync_channel(1);
                let reader = std::thread::spawn(move || {
                    let mut buf = std::io::BufReader::new(stdout);
                    let mut line = String::new();
                    buf.by_ref()
                        .take(8193)
                        .read_line(&mut line)
                        .map_err(|e| e.to_string())?;
                    tx.send(line).map_err(|e| e.to_string())?;
                    let mut tail = Vec::new();
                    buf.take(4096)
                        .read_to_end(&mut tail)
                        .map_err(|e| e.to_string())?;
                    Ok(tail)
                });
                let ready: Value =
                    serde_json::from_str(&rx.recv_timeout(Duration::from_secs(5)).unwrap())
                        .unwrap();
                let port = u16::try_from(ready["port"].as_u64().unwrap()).unwrap();
                let ca: Vec<u8> = serde_json::from_value(ready["ca"].clone()).unwrap();
                Self {
                    root,
                    child: Some(child),
                    address: SocketAddr::from(([127, 0, 0, 1], port)),
                    ca,
                    stdout_reader: Some(reader),
                }
            }

            fn origin(&self) -> String {
                format!("https://idp.test:{}", self.address.port())
            }

            fn dialer(&self) -> SafeDialer {
                SafeDialer::with_extra_roots(
                    EgressPolicy::new(CidrAllowlist::parse_exact(["127.0.0.1/32"]).unwrap()),
                    Arc::new(FixedDns(self.address)),
                    [self.ca.clone().into()],
                )
                .unwrap()
            }
        }

        impl Drop for MiniTls {
            fn drop(&mut self) {
                if let Some(mut child) = self.child.take() {
                    if let Some(mut stdin) = child.stdin.take() {
                        let _ = stdin.write_all(b"x");
                    }
                    let _ = child.wait();
                }
                if let Some(reader) = self.stdout_reader.take() {
                    let _ = reader.join();
                }
                let _ = std::fs::remove_dir_all(&self.root);
            }
        }

        struct FixedDns(SocketAddr);
        #[async_trait]
        impl DnsResolver for FixedDns {
            async fn resolve(
                &self,
                host: &str,
                port: u16,
            ) -> Result<Vec<SocketAddr>, DnsUnavailable> {
                if host == "idp.test" && port == self.0.port() {
                    Ok(vec![self.0])
                } else {
                    Err(DnsUnavailable)
                }
            }
        }

        struct TestDesktopWindowState {
            pool: DatabasePool,
            deployment: DeploymentId,
            tenant: TenantId,
            journal: OnceLock<Weak<GatewayAuthorizationJournal>>,
            receiver: Arc<dyn GatewayAuthorizationCallbackUrlReceiver>,
            expected_auth: OnceLock<AuthContext>,
        }

        struct TestDesktopWindowGuard {
            state: Weak<TestDesktopWindowState>,
            owner: RequestBindingOwnerObservation,
            issuer: RequestBindingIssuer,
        }

        #[derive(Clone)]
        struct TestDesktopWindowTail {
            state: Weak<TestDesktopWindowState>,
            owner: RequestBindingOwnerObservation,
            issuer: RequestBindingIssuer,
            original: AuthContext,
        }

        impl GatewayAuthorizationHostTailFactory for TestDesktopWindowTail {
            fn witness(
                &self,
                auth: &AuthContext,
                session: Option<GatewayAuthorizationSessionFacts>,
                deadline: StdInstant,
            ) -> Result<Box<dyn GatewayAuthorizationHostTailWitness>, HostRequestBindingError>
            {
                if session.is_some() {
                    return Err(HostRequestBindingError::NotCurrent);
                }
                self.verify_current(auth, deadline)?;
                Ok(Box::new(self.clone()))
            }
        }

        impl GatewayAuthorizationHostTailWitness for TestDesktopWindowTail {
            fn verify_current(
                &self,
                auth: &AuthContext,
                deadline: StdInstant,
            ) -> Result<(), HostRequestBindingError> {
                if !self.owner.is_current()
                    || StdInstant::now() >= deadline
                    || auth != &self.original
                {
                    return Err(HostRequestBindingError::NotCurrent);
                }
                let state = self
                    .state
                    .upgrade()
                    .ok_or(HostRequestBindingError::NotCurrent)?;
                let journal = state
                    .journal
                    .get()
                    .and_then(Weak::upgrade)
                    .ok_or(HostRequestBindingError::Unavailable)?;
                if !journal.matches_pool_scope(&state.pool, &state.deployment, &state.tenant) {
                    return Err(HostRequestBindingError::Unavailable);
                }
                let binding = auth
                    .request_binding()
                    .ok_or(HostRequestBindingError::Missing)?;
                if binding.kind() != HostRequestBindingKind::DesktopWindow
                    || !self.issuer.owns_identity(binding.identity())
                {
                    return Err(HostRequestBindingError::NotCurrent);
                }
                Ok(())
            }
        }

        struct TestDesktopWindowPort {
            state: Weak<TestDesktopWindowState>,
            owner: RequestBindingOwnerObservation,
            issuer: RequestBindingIssuer,
            identity: HostRequestBindingIdentity,
            original: AuthContext,
        }

        impl GatewayAuthorizationCallbackUrlPort for TestDesktopWindowPort {
            fn handoff(
                &self,
                auth: &AuthContext,
                target: &dyn GatewayAuthorizationHostTarget,
                invocation: GatewayAuthorizationCallbackUrlInvocation<'_>,
                deadline: StdInstant,
            ) -> Result<(), HostRequestBindingError> {
                if !self.owner.is_current()
                    || StdInstant::now() >= deadline
                    || auth != &self.original
                    || !target.matches_auth(auth)
                {
                    return Err(HostRequestBindingError::NotCurrent);
                }
                let state = self
                    .state
                    .upgrade()
                    .ok_or(HostRequestBindingError::NotCurrent)?;
                invocation.deliver_to(&self.issuer, &self.identity, state.receiver.as_ref())
            }
        }

        impl HostRequestBindingGuard for TestDesktopWindowGuard {
            fn borrow_gateway_authorization_host_before<'a>(
                &'a self,
                auth: &'a AuthContext,
                target: &'a dyn GatewayAuthorizationHostTarget,
                deadline: StdInstant,
            ) -> Result<GatewayAuthorizationHostObservation<'a>, HostRequestBindingError>
            {
                if !self.owner.is_current()
                    || StdInstant::now() >= deadline
                    || !target.matches_auth(auth)
                {
                    return Err(HostRequestBindingError::NotCurrent);
                }
                let state = self
                    .state
                    .upgrade()
                    .ok_or(HostRequestBindingError::NotCurrent)?;
                if state.expected_auth.get() != Some(auth) {
                    return Err(HostRequestBindingError::NotCurrent);
                }
                let journal = state
                    .journal
                    .get()
                    .and_then(Weak::upgrade)
                    .ok_or(HostRequestBindingError::Unavailable)?;
                if !journal.matches_pool_scope(&state.pool, &state.deployment, &state.tenant)
                    || !journal.matches_host_target(target)
                {
                    return Err(HostRequestBindingError::Unavailable);
                }
                let binding = auth
                    .request_binding()
                    .ok_or(HostRequestBindingError::Missing)?;
                if binding.kind() != HostRequestBindingKind::DesktopWindow
                    || !self.issuer.owns_identity(binding.identity())
                {
                    return Err(HostRequestBindingError::NotCurrent);
                }
                let tail = TestDesktopWindowTail {
                    state: self.state.clone(),
                    owner: self.owner.clone(),
                    issuer: self.issuer.clone(),
                    original: auth.clone(),
                };
                GatewayAuthorizationHostObservation::with_callback_port(
                    HostRequestBindingKind::DesktopWindow,
                    binding.identity().clone(),
                    None,
                    Box::new(tail),
                    Box::new(TestDesktopWindowPort {
                        state: self.state.clone(),
                        owner: self.owner.clone(),
                        issuer: self.issuer.clone(),
                        identity: binding.identity().clone(),
                        original: auth.clone(),
                    }),
                )
            }

            fn verify_current<'a>(
                &'a self,
                auth: &'a AuthContext,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = Result<(), HostRequestBindingError>>
                        + Send
                        + 'a,
                >,
            > {
                self.verify_current_before(auth, StdInstant::now() + Duration::from_secs(5))
            }

            fn verify_current_before<'a>(
                &'a self,
                auth: &'a AuthContext,
                deadline: StdInstant,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = Result<(), HostRequestBindingError>>
                        + Send
                        + 'a,
                >,
            > {
                Box::pin(async move {
                    if !self.owner.is_current() || StdInstant::now() >= deadline {
                        return Err(HostRequestBindingError::NotCurrent);
                    }
                    let state = self
                        .state
                        .upgrade()
                        .ok_or(HostRequestBindingError::NotCurrent)?;
                    if state.expected_auth.get() != Some(auth) {
                        return Err(HostRequestBindingError::NotCurrent);
                    }
                    Ok(())
                })
            }
        }

        fn build_desktop_window_auth(
            pool: DatabasePool,
            deployment: DeploymentId,
            tenant: TenantId,
            generation: u64,
            journal: &Arc<GatewayAuthorizationJournal>,
            receiver: Arc<dyn GatewayAuthorizationCallbackUrlReceiver>,
        ) -> (
            AuthContext,
            RequestBindingOwnerLease,
            Arc<TestDesktopWindowState>,
        ) {
            let (lease, issuer) =
                RequestBindingOwnerLease::for_trusted_host(HostRequestBindingKind::DesktopWindow);
            journal.enroll_host_issuer(&issuer).unwrap();
            let state = Arc::new(TestDesktopWindowState {
                pool,
                deployment: deployment.clone(),
                tenant: tenant.clone(),
                journal: OnceLock::new(),
                receiver,
                expected_auth: OnceLock::new(),
            });
            state.journal.set(Arc::downgrade(journal)).unwrap();
            let guard = Arc::new(TestDesktopWindowGuard {
                state: Arc::downgrade(&state),
                owner: issuer.observation(),
                issuer: issuer.clone(),
            });
            let base = AuthContextBuilder::from_verified_session(
                deployment,
                tenant,
                ActorId::new(DESKTOP_LOCAL_ACTOR_ID),
                AuthGeneration::new(generation),
                true,
            )
            .with_roles([Role::Admin, Role::User])
            .build();
            let binding = issuer
                .bind_desktop_window(&base, "main".to_owned(), 1, guard)
                .unwrap();
            let auth = base.with_verified_request_binding(binding).unwrap();
            state.expected_auth.set(auth.clone()).unwrap();
            (auth, lease, state)
        }

        struct HoldOnlyReceiver(Mutex<Option<String>>);
        impl GatewayAuthorizationCallbackUrlReceiver for HoldOnlyReceiver {
            fn accept_url(&self, url: &str) -> Result<(), HostRequestBindingError> {
                *self.0.lock().unwrap() = Some(url.to_owned());
                Ok(())
            }
        }

        struct AutoApproveReceiver;
        impl GatewayAuthorizationCallbackUrlReceiver for AutoApproveReceiver {
            fn accept_url(&self, url: &str) -> Result<(), HostRequestBindingError> {
                let parsed =
                    url::Url::parse(url).map_err(|_| HostRequestBindingError::NotCurrent)?;
                let mut redirect_uri = None;
                let mut state = None;
                for (k, v) in parsed.query_pairs() {
                    if k == "redirect_uri" {
                        redirect_uri = Some(v.into_owned());
                    } else if k == "state" {
                        state = Some(v.into_owned());
                    }
                }
                let redirect_uri = redirect_uri.ok_or(HostRequestBindingError::NotCurrent)?;
                let state = state.ok_or(HostRequestBindingError::NotCurrent)?;
                let target = url::Url::parse(&redirect_uri)
                    .map_err(|_| HostRequestBindingError::NotCurrent)?;
                let port = target.port().ok_or(HostRequestBindingError::NotCurrent)?;
                std::thread::spawn(move || {
                    if let Some(python) = std::env::var_os("OPENBOT_TEST_TLS_PYTHON") {
                        let callback_url = format!(
                            "http://127.0.0.1:{port}/callback?code=CODE_R490_OK&state={state}"
                        );
                        let _ = Command::new(python)
                            .args([
                                "-I",
                                "-c",
                                "import sys,urllib.request\ntry:\n urllib.request.urlopen(sys.argv[1],timeout=2).read()\nexcept Exception:\n pass",
                                &callback_url,
                            ])
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status();
                    }
                });
                Ok(())
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[ignore = "requires isolated PostgreSQL 17.11 and OPENBOT_TEST_TLS_PYTHON; explicit opt-in"]
        async fn r490_expired_deadline_transitions_to_expired_without_committing() {
            let restored = RestoreCurrentFixture::publish(
                "ALTER DATABASE openmybot SET TimeZone = 'UTC';",
                async |_| {},
            )
            .await;
            let tls = MiniTls::new("expired");
            let (pool, dep, ten) = (
                restored.pool.clone(),
                DeploymentId::new("dep"),
                TenantId::new("ten"),
            );
            {
                let mut db = pool.get().await.unwrap();
                let tx = db.transaction().await.unwrap();
                tx.execute(
                    "INSERT INTO public.users(id,email,auth_generation) VALUES($1,$2,1)",
                    &[&DESKTOP_LOCAL_ACTOR_ID, &DESKTOP_LOCAL_EMAIL],
                )
                .await
                .unwrap();
                tx.execute(
                    "INSERT INTO public.user_roles(user_id,role) VALUES($1,'admin')",
                    &[&DESKTOP_LOCAL_ACTOR_ID],
                )
                .await
                .unwrap();
                tx.execute(
                    "INSERT INTO public.agents(id,name,type,configuration) \
                     VALUES('bot','Restored bot','built_in','{\"systemPrompt\":\"Restored prompt\",\"providerSource\":\"managed\"}')",
                    &[],
                )
                .await
                .unwrap();
                tx.execute(
                    "INSERT INTO public.agent_profiles(agent_id,owner_user_id,title,role_description,avatar_seed,visibility) \
                     VALUES('bot',$1,'Restored bot','','restored','public')",
                    &[&DESKTOP_LOCAL_ACTOR_ID],
                )
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }
            let vault = CredentialRecordVault::single_key(
                ten.clone(),
                KeyVersion::new(1),
                WrappingKey::from_bytes(vec![0x42; 32]).unwrap(),
            );
            let audit_key = SecretBytes::new(vec![0x43; 32]);
            let accounts = Arc::new(
                PostgresGatewayAccounts::new(
                    pool.clone(),
                    vault,
                    dep.clone(),
                    ten.clone(),
                    SecretBytes::new(audit_key.expose().to_vec()),
                    tls.dialer(),
                    &tls.origin(),
                    restored.read_gate(),
                )
                .unwrap(),
            );
            let runtime_owner = Arc::new(
                GatewayAuthorizationJournalRuntimeOwner::new(
                    pool.clone(),
                    dep.clone(),
                    ten.clone(),
                    &"a".repeat(64),
                )
                .unwrap(),
            );
            let journal = Arc::new(
                GatewayAuthorizationJournal::new(
                    pool.clone(),
                    dep.clone(),
                    ten.clone(),
                    audit_key,
                    &runtime_owner,
                )
                .unwrap(),
            );
            let catalog = Arc::new(
                PostgresSdkGatewayModelCatalog::new(
                    pool.clone(),
                    dep.clone(),
                    ten.clone(),
                    Arc::clone(&accounts),
                    &tls.origin(),
                    restored.read_gate(),
                )
                .unwrap(),
            );
            let service = PostgresSdkGatewayLoginService::new(
                dep.clone(),
                ten.clone(),
                Arc::clone(&accounts),
                Arc::clone(&journal),
                catalog,
            )
            .with_login_deadline_for_test(Duration::from_millis(600));

            let receiver = Arc::new(HoldOnlyReceiver(Mutex::new(None)));
            let (auth, _lease, _state) =
                build_desktop_window_auth(pool.clone(), dep, ten, 1, &journal, receiver.clone());

            let started = service
                .begin_login(
                    &auth,
                    BeginSdkGatewayLogin {
                        name: "Expiring".to_owned(),
                    },
                )
                .await
                .expect("begin succeeds");
            assert_eq!(started.state, SdkGatewayLoginState::Starting);
            assert!(started.connection_id.is_none());

            let deadline = StdInstant::now() + Duration::from_secs(5);
            let mut final_login = started.clone();
            while StdInstant::now() < deadline {
                final_login = service
                    .get_login(&auth, started.login_id.clone())
                    .await
                    .expect("get login");
                if final_login.state.is_terminal() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert_eq!(final_login.state, SdkGatewayLoginState::Expired);
            assert!(final_login.connection_id.is_none());
            let list = service.list_connections(&auth).await.expect("list");
            assert!(list.connections.is_empty());

            runtime_owner.close();
            service.shutdown().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[ignore = "requires isolated PostgreSQL 17.11 and OPENBOT_TEST_TLS_PYTHON; explicit opt-in"]
        async fn r490_restore_unconfirmed_sdk_secret_replaces_connection_in_same_tx_and_disconnects_zero_vault_opens()
         {
            let restored = RestoreCurrentFixture::publish(
                "ALTER DATABASE openmybot SET TimeZone = 'UTC';",
                async |_| {},
            )
            .await;
            let tls = MiniTls::new("restore-replace");
            let (pool, dep, ten) = (
                restored.pool.clone(),
                DeploymentId::new("dep"),
                TenantId::new("ten"),
            );
            let origin = tls.origin();
            let sealing_vault = CredentialRecordVault::single_key(
                ten.clone(),
                KeyVersion::new(1),
                WrappingKey::from_bytes(vec![0x79; 32]).unwrap(),
            );
            // Foreign KEK cannot decrypt ANY ciphertext sealed by `sealing_vault`:
            // if disconnect touched Vault even once, both `open_calls()` and decryption would fail!
            let foreign_kek_vault = CredentialRecordVault::single_key(
                ten.clone(),
                KeyVersion::new(1),
                WrappingKey::from_bytes(vec![0xEE; 32]).unwrap(),
            );
            let foreign_vault_probe = foreign_kek_vault.clone();

            let old_unconfirmed_id = Uuid::now_v7();
            let old_secret_id = Uuid::now_v7();
            let disc_ready_id = Uuid::now_v7();
            let disc_missing_id = Uuid::now_v7();
            let disc_rot_id = Uuid::now_v7();
            let disc_rot_op_id = Uuid::now_v7();
            let disc_auth_req_id = Uuid::now_v7();
            let disc_stale_gen_id = Uuid::now_v7();
            let disc_unconfirmed_id = Uuid::now_v7();

            let seal_dummy = |conn_id: Uuid, sec_id: Uuid| {
                sealing_vault
                    .seal(
                        &sec_id,
                        SecretKind::Model,
                        SecretPrincipal::Actor(ActorId::new(DESKTOP_LOCAL_ACTOR_ID)),
                        SecretPrincipal::Service(ServiceId::new(conn_id.to_string())),
                        &SecretBytes::new(b"{}".to_vec()),
                    )
                    .unwrap()
            };
            {
                let mut db = pool.get().await.unwrap();
                let tx = db.transaction().await.unwrap();
                tx.execute(
                    "INSERT INTO public.users(id,email,auth_generation) VALUES($1,$2,7)",
                    &[&DESKTOP_LOCAL_ACTOR_ID, &DESKTOP_LOCAL_EMAIL],
                )
                .await
                .unwrap();
                tx.execute(
                    "INSERT INTO public.user_roles(user_id,role) VALUES($1,'admin')",
                    &[&DESKTOP_LOCAL_ACTOR_ID],
                )
                .await
                .unwrap();
                tx.execute(
                    "INSERT INTO public.agents(id,name,type,configuration) \
                     VALUES('bot','Restored bot','built_in','{\"systemPrompt\":\"Restored prompt\",\"providerSource\":\"managed\"}')",
                    &[],
                )
                .await
                .unwrap();
                tx.execute(
                    "INSERT INTO public.agent_profiles(agent_id,owner_user_id,title,role_description,avatar_seed,visibility) \
                     VALUES('bot',$1,'Restored bot','','restored','public')",
                    &[&DESKTOP_LOCAL_ACTOR_ID],
                )
                .await
                .unwrap();

                // 1. Restore-unconfirmed connection matching `acct-restore-r490` (to be replaced on login)
                let old_ct = seal_dummy(old_unconfirmed_id, old_secret_id);
                tx.execute(
                    "INSERT INTO public.sdk_gateway_connections(
                        id,deployment_id,tenant_id,owner_user_id,name,issuer,client_id,account_id,
                        organization_id,auth_contract_version,error_contract_version,enabled,revision,
                        credential_generation,auth_generation,state,current_secret_id,pending_operation_id,
                        created_at,updated_at,deleted_at
                     ) VALUES ($1,'dep','ten',$2,'Restored Old',$3,'old-client','acct-restore-r490','org-restore-1',
                               2,1,true,1,1,7,'ready',$4,NULL,clock_timestamp(),clock_timestamp(),NULL)",
                    &[&old_unconfirmed_id, &DESKTOP_LOCAL_ACTOR_ID, &origin, &old_secret_id],
                )
                .await
                .unwrap();
                tx.execute(
                    "INSERT INTO public.sdk_gateway_secrets(
                        id,connection_id,deployment_id,tenant_id,owner_user_id,credential_generation,
                        encrypted_value,created_at,retired_at
                     ) VALUES ($1,$2,'dep','ten',$3,1,$4,clock_timestamp(),NULL)",
                    &[&old_secret_id, &old_unconfirmed_id, &DESKTOP_LOCAL_ACTOR_ID, &old_ct],
                )
                .await
                .unwrap();
                let old_model_id = format!("sdk_gateway:{old_unconfirmed_id}:old-model");
                tx.execute(
                    "INSERT INTO public.sdk_gateway_model_catalogs(
                        model_id,connection_id,deployment_id,tenant_id,owner_user_id,model,protocol,
                        name,image_input,request_betas,catalog_revision,retired,refreshed_at,
                        created_at,updated_at
                     ) VALUES ($1,$2,'dep','ten',$3,'old-model','anthropic_messages',
                               'Old Model',NULL,'',1,false,clock_timestamp(),clock_timestamp(),clock_timestamp())",
                    &[&old_model_id, &old_unconfirmed_id, &DESKTOP_LOCAL_ACTOR_ID],
                )
                .await
                .unwrap();

                // 2. Six connections to verify zero-Vault-open disconnect across all 4 states + stale auth_gen + unconfirmed restore
                for (cid, acct, state, ag, with_secret, with_op) in [
                    (disc_ready_id, "acct-d1", "ready", 7_i64, true, false),
                    (disc_missing_id, "acct-d2", "missing", 7, false, false),
                    (disc_rot_id, "acct-d3", "rotation_pending", 7, true, true),
                    (
                        disc_auth_req_id,
                        "acct-d4",
                        "auth_required",
                        7,
                        false,
                        false,
                    ),
                    (disc_stale_gen_id, "acct-d5", "ready", 3, true, false),
                    (disc_unconfirmed_id, "acct-d6", "ready", 7, true, false),
                ] {
                    let sec_id = with_secret.then(Uuid::now_v7);
                    let op_id = with_op.then_some(disc_rot_op_id);
                    tx.execute(
                        "INSERT INTO public.sdk_gateway_connections(
                            id,deployment_id,tenant_id,owner_user_id,name,issuer,client_id,account_id,
                            organization_id,auth_contract_version,error_contract_version,enabled,revision,
                            credential_generation,auth_generation,state,current_secret_id,pending_operation_id,
                            created_at,updated_at,deleted_at
                         ) VALUES ($1,'dep','ten',$2,'Disc',$3,'cli',$4,NULL,
                                   2,1,true,1,1,$5,$6,$7,$8,clock_timestamp(),clock_timestamp(),NULL)",
                        &[&cid, &DESKTOP_LOCAL_ACTOR_ID, &origin, &acct, &ag, &state, &sec_id, &op_id],
                    )
                    .await
                    .unwrap();
                    if let Some(sid) = sec_id {
                        let ct = seal_dummy(cid, sid);
                        tx.execute(
                            "INSERT INTO public.sdk_gateway_secrets(
                                id,connection_id,deployment_id,tenant_id,owner_user_id,credential_generation,
                                encrypted_value,created_at,retired_at
                             ) VALUES ($1,$2,'dep','ten',$3,1,$4,clock_timestamp(),NULL)",
                            &[&sid, &cid, &DESKTOP_LOCAL_ACTOR_ID, &ct],
                        )
                        .await
                        .unwrap();
                    }
                    if let Some(oid) = op_id {
                        tx.execute(
                            "INSERT INTO public.sdk_gateway_operations(
                                id,connection_id,deployment_id,tenant_id,owner_user_id,expected_revision,
                                auth_generation,from_generation,to_generation,state,candidate_secret_id,
                                token_admitted_at,created_at,updated_at,completed_at
                             ) VALUES ($1,$2,'dep','ten',$3,1,7,1,2,'pending',NULL,NULL,
                                       clock_timestamp(),clock_timestamp(),NULL)",
                            &[&oid, &cid, &DESKTOP_LOCAL_ACTOR_ID],
                        )
                        .await
                        .unwrap();
                    }
                }
                tx.commit().await.unwrap();
            }

            // Bind unconfirmed `sdk_secret` requirements for both restored connections!
            let _req_replace = crate::restore_reconfirmation::tests::bound_requirement(
                &restored,
                "sdk_secret",
                &old_unconfirmed_id.to_string(),
            )
            .await;
            let _req_disc = crate::restore_reconfirmation::tests::bound_requirement(
                &restored,
                "sdk_secret",
                &disc_unconfirmed_id.to_string(),
            )
            .await;

            // Disconnect all 6 using FOREIGN KEK Vault (proving ZERO Vault opens!).
            let audit_key = SecretBytes::new(vec![0x7a; 32]);
            let foreign_accounts = Arc::new(
                PostgresGatewayAccounts::new(
                    pool.clone(),
                    foreign_kek_vault,
                    dep.clone(),
                    ten.clone(),
                    SecretBytes::new(audit_key.expose().to_vec()),
                    tls.dialer(),
                    &origin,
                    restored.read_gate(),
                )
                .unwrap(),
            );
            let runtime_owner = Arc::new(
                GatewayAuthorizationJournalRuntimeOwner::new(
                    pool.clone(),
                    dep.clone(),
                    ten.clone(),
                    &"b".repeat(64),
                )
                .unwrap(),
            );
            let journal = Arc::new(
                GatewayAuthorizationJournal::new(
                    pool.clone(),
                    dep.clone(),
                    ten.clone(),
                    SecretBytes::new(audit_key.expose().to_vec()),
                    &runtime_owner,
                )
                .unwrap(),
            );
            let accounts = Arc::new(
                PostgresGatewayAccounts::new(
                    pool.clone(),
                    sealing_vault,
                    dep.clone(),
                    ten.clone(),
                    audit_key,
                    tls.dialer(),
                    &origin,
                    restored.read_gate(),
                )
                .unwrap(),
            );
            let catalog = Arc::new(
                PostgresSdkGatewayModelCatalog::new(
                    pool.clone(),
                    dep.clone(),
                    ten.clone(),
                    Arc::clone(&accounts),
                    &origin,
                    restored.read_gate(),
                )
                .unwrap(),
            );
            let service = PostgresSdkGatewayLoginService::new(
                dep.clone(),
                ten.clone(),
                Arc::clone(&accounts),
                Arc::clone(&journal),
                Arc::clone(&catalog) as Arc<dyn SdkGatewayModelCatalog>,
            );
            let (auth, _lease, _state) = build_desktop_window_auth(
                pool.clone(),
                dep.clone(),
                ten.clone(),
                7,
                &journal,
                Arc::new(AutoApproveReceiver),
            );

            // Verify `needsLogin == true` for restore-unconfirmed ready connection!
            let listed_before = service.list_connections(&auth).await.unwrap();
            let old_summary = listed_before
                .connections
                .iter()
                .find(|c| c.connection_id == old_unconfirmed_id.to_string())
                .expect("old unconfirmed listed");
            assert_eq!(old_summary.state, SdkGatewayConnectionState::Ready);
            assert!(old_summary.needs_login);

            // Disconnect all 6 using `foreign_accounts` (foreign KEK) -> ZERO Vault opens!
            for cid in [
                disc_ready_id,
                disc_missing_id,
                disc_rot_id,
                disc_auth_req_id,
                disc_stale_gen_id,
                disc_unconfirmed_id,
            ] {
                let res = foreign_accounts
                    .disconnect_connection(&auth, cid, 1)
                    .await
                    .expect("disconnect with foreign KEK must succeed without touching Vault");
                assert_eq!(res.connection_id, cid.to_string());
                assert_eq!(
                    res.vendor_revocation,
                    SdkGatewayVendorRevocation::NotAttempted
                );
            }
            assert_eq!(
                foreign_vault_probe.open_calls(),
                0,
                "local disconnect across all 6 cases must open zero Vault secrets"
            );
            {
                let db = pool.get().await.unwrap();
                let open_sec: i64 = db
                    .query_one(
                        "SELECT count(*) FROM public.sdk_gateway_secrets \
                         WHERE connection_id = ANY($1) AND retired_at IS NULL",
                        &[&vec![
                            disc_ready_id,
                            disc_missing_id,
                            disc_rot_id,
                            disc_auth_req_id,
                            disc_stale_gen_id,
                            disc_unconfirmed_id,
                        ]],
                    )
                    .await
                    .unwrap()
                    .get(0);
                assert_eq!(open_sec, 0);
                let op_state: String = db
                    .query_one(
                        "SELECT state FROM public.sdk_gateway_operations WHERE id = $1",
                        &[&disc_rot_op_id],
                    )
                    .await
                    .unwrap()
                    .get(0);
                assert_eq!(op_state, "cleared");
            }

            // Now login with the SAME account (`acct-restore-r490`): must replace in same tx!
            let started = service
                .begin_login(
                    &auth,
                    BeginSdkGatewayLogin {
                        name: "Fresh Post-Restore".to_owned(),
                    },
                )
                .await
                .unwrap();
            let deadline = StdInstant::now() + Duration::from_secs(10);
            let mut final_login = started.clone();
            while StdInstant::now() < deadline {
                final_login = service
                    .get_login(&auth, started.login_id.clone())
                    .await
                    .unwrap();
                if final_login.state.is_terminal() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert_eq!(final_login.state, SdkGatewayLoginState::Enrolled);
            let new_conn_id = final_login.connection_id.expect("new connectionId");
            assert_ne!(new_conn_id, old_unconfirmed_id.to_string());

            // Verify old connection was soft-deleted & disabled, secrets retired, and both audits exist!
            {
                let db = pool.get().await.unwrap();
                let old_row = db
                    .query_one(
                        "SELECT deleted_at IS NOT NULL AS deleted, enabled, revision \
                         FROM public.sdk_gateway_connections WHERE id = $1",
                        &[&old_unconfirmed_id],
                    )
                    .await
                    .unwrap();
                assert!(old_row.get::<_, bool>("deleted"));
                assert!(!old_row.get::<_, bool>("enabled"));
                assert_eq!(old_row.get::<_, i64>("revision"), 2);

                let old_unretired: i64 = db
                    .query_one(
                        "SELECT count(*) FROM public.sdk_gateway_secrets \
                         WHERE connection_id = $1 AND retired_at IS NULL",
                        &[&old_unconfirmed_id],
                    )
                    .await
                    .unwrap()
                    .get(0);
                assert_eq!(old_unretired, 0);

                let del_audit: i64 = db
                    .query_one(
                        "SELECT count(*) FROM public.audit_events \
                         WHERE target_id = $1 AND payload::text LIKE '%gateway_connection_deleted%'",
                        &[&old_unconfirmed_id.to_string()],
                    )
                    .await
                    .unwrap()
                    .get(0);
                assert_eq!(del_audit, 1);

                let enr_audit: i64 = db
                    .query_one(
                        "SELECT count(*) FROM public.audit_events \
                         WHERE target_id = $1 AND payload::text LIKE '%gateway_connection_enrolled%'",
                        &[&new_conn_id],
                    )
                    .await
                    .unwrap()
                    .get(0);
                assert_eq!(enr_audit, 1);
            }

            // Wait for automatic post-enroll catalog refresh to populate the new connection's catalog!
            let cat_deadline = StdInstant::now() + Duration::from_secs(10);
            let mut models_ready = false;
            while StdInstant::now() < cat_deadline {
                let page = catalog
                    .list(&auth, &SdkGatewayModelCatalogPageRequest { cursor: None })
                    .await
                    .unwrap();
                if page
                    .models
                    .iter()
                    .any(|m| m.connection_id == new_conn_id && m.enabled)
                {
                    assert!(
                        page.models
                            .iter()
                            .all(|m| m.connection_id != old_unconfirmed_id.to_string())
                    );
                    models_ready = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(
                models_ready,
                "new connection catalog must refresh and be enabled"
            );

            // Confirm `begin_thread_run_v2` (accept) and `PostgresSdkGatewayProvider::start`
            // succeed on the NEW post-restore connection while accept on the replaced old one fails!
            {
                use openmybot_application::provider::{ProviderAdapter as _, ProviderEvent};
                use openmybot_application::run_runtime::RunExecutionLease;
                use openmybot_application::{
                    AgentContextSource as _, BeginThreadRunV2Request, ThreadDirectory as _,
                };
                use openmybot_contracts::command::{BeginThreadRunV2, ThreadRunAnchor};
                use openmybot_contracts::ids::thread::ThreadIdentity;
                use openmybot_contracts::ids::{BotId, RunId};
                use openmybot_contracts::versioned_model_selection::{
                    ModelSelectionIntentSource, RunModelSelectionV2,
                };
                use openmybot_domain::thread::FencingToken;

                {
                    let db = pool.get().await.unwrap();
                    db.execute(
                        "DELETE FROM openbot_internal.desktop_vault_canaries \
                         WHERE deployment_id='dep' AND tenant_id='ten'",
                        &[],
                    )
                    .await
                    .unwrap();
                }
                let registry = Arc::new(
                    crate::artifact_registry::ArtifactDatasetRegistry::from_server(
                        pool.clone(),
                        &dep,
                        &ten,
                    )
                    .await
                    .unwrap(),
                );
                let dataset_binding = Arc::new(
                    crate::model_dataset::PostgresModelDatasetBinding::unbound(
                        pool.clone(),
                        dep.clone(),
                        ten.clone(),
                    )
                    .unwrap(),
                );
                dataset_binding.enroll_original_registry(&registry).unwrap();
                let listener = crate::thread_listener::ThreadListenerDatabase::desktop_local(
                    5432,
                    &[b'a'; 64],
                )
                .unwrap();
                let directory = crate::thread_directory::PostgresThreadDirectory::with_runtime(
                    pool.clone(),
                    listener,
                    "r490-post-restore-owner".into(),
                    time::Duration::seconds(30),
                    restored.read_gate(),
                )
                .unwrap()
                .with_model_dataset_binding(Arc::clone(&dataset_binding))
                .unwrap()
                .with_sdk_gateway_accounts(Arc::clone(&accounts), &origin)
                .unwrap();

                let old_req = BeginThreadRunV2Request {
                    deployment: dep.clone(),
                    tenant: ten.clone(),
                    actor: ActorId::new(DESKTOP_LOCAL_ACTOR_ID),
                    auth_generation: AuthGeneration::new(7),
                    command: BeginThreadRunV2 {
                        artifact_refs: Vec::new(),
                        thread_id: ThreadIdentity::new(&dep).mint_from_entropy([0x41; 16]),
                        run_id: RunId::new("r490-post-restore-old-run"),
                        bot_id: BotId::new("bot"),
                        anchor: ThreadRunAnchor::DirectBot,
                        message: "Old replaced connection must be rejected".into(),
                        selected_skill_slugs: Vec::new(),
                        model_selection: RunModelSelectionV2::new(
                            ModelSelectionIntentSource::SdkGateway,
                            old_unconfirmed_id.to_string(),
                            1,
                            format!("sdk_gateway:{old_unconfirmed_id}:old-model"),
                            1,
                        )
                        .unwrap(),
                        thinking_effort: None,
                    },
                };
                assert!(directory.begin_thread_run_v2(old_req).await.is_err());

                let new_thread_id = ThreadIdentity::new(&dep).mint_from_entropy([0x42; 16]);
                let new_run_id = RunId::new("r490-post-restore-new-run");
                let new_req = BeginThreadRunV2Request {
                    deployment: dep.clone(),
                    tenant: ten.clone(),
                    actor: ActorId::new(DESKTOP_LOCAL_ACTOR_ID),
                    auth_generation: AuthGeneration::new(7),
                    command: BeginThreadRunV2 {
                        artifact_refs: Vec::new(),
                        thread_id: new_thread_id.clone(),
                        run_id: new_run_id.clone(),
                        bot_id: BotId::new("bot"),
                        anchor: ThreadRunAnchor::DirectBot,
                        message: "New post-restore connection must accept and stream".into(),
                        selected_skill_slugs: Vec::new(),
                        model_selection: RunModelSelectionV2::new(
                            ModelSelectionIntentSource::SdkGateway,
                            new_conn_id.clone(),
                            1,
                            format!("sdk_gateway:{new_conn_id}:claude-sonnet-4"),
                            1,
                        )
                        .unwrap(),
                        thinking_effort: None,
                    },
                };
                let accepted = directory.begin_thread_run_v2(new_req).await.unwrap();
                assert!(!accepted.replayed);

                {
                    let db = pool.get().await.unwrap();
                    db.execute(
                        "UPDATE public.runs SET status='running',fencing_token=1 WHERE run_id=$1",
                        &[&new_run_id.as_str()],
                    )
                    .await
                    .unwrap();
                }
                let lease = RunExecutionLease::new(
                    new_run_id,
                    new_thread_id,
                    BotId::new("bot"),
                    ActorId::new(DESKTOP_LOCAL_ACTOR_ID),
                    FencingToken::new(1).unwrap(),
                    0,
                )
                .unwrap();
                let context = crate::provider::context::PostgresAgentContextSource::new(
                    pool.clone(),
                    dep.clone(),
                    ten.clone(),
                    Some(64),
                )
                .unwrap()
                .with_model_dataset_binding(Arc::clone(&dataset_binding))
                .unwrap();
                let provider_req = context.load(&lease).await.unwrap();
                let sdk_provider = crate::provider::sdk_gateway::PostgresSdkGatewayProvider::new(
                    pool.clone(),
                    dep.clone(),
                    ten.clone(),
                    Arc::clone(&accounts),
                    &origin,
                    Duration::from_secs(30),
                    Duration::from_secs(5),
                    restored.read_gate(),
                )
                .unwrap()
                .with_model_dataset_binding(dataset_binding)
                .unwrap();
                let mut session = sdk_provider.start(provider_req).await.unwrap();
                let mut text = String::new();
                let mut completed = false;
                while let Some(ev) = session.next_event().await.unwrap() {
                    match ev {
                        ProviderEvent::TextDelta { delta, .. } => text.push_str(&delta),
                        ProviderEvent::Completed => {
                            completed = true;
                            break;
                        }
                        _ => {}
                    }
                }
                assert!(completed);
                assert!(text.contains("Restored post-replace stream OK."));
            }

            // Confirm `list_connections` shows ONLY the new connection with `needsLogin == false`!
            let listed_after = service.list_connections(&auth).await.unwrap();
            assert_eq!(listed_after.connections.len(), 1);
            assert_eq!(listed_after.connections[0].connection_id, new_conn_id);
            assert_eq!(listed_after.connections[0].name, "Fresh Post-Restore");
            assert!(!listed_after.connections[0].needs_login);

            // Confirm `DisconnectSdkGatewayConnection` via service rejects wrong revision with 409.
            assert_eq!(
                service
                    .disconnect_connection(
                        &auth,
                        DisconnectSdkGatewayConnection {
                            connection_id: new_conn_id.clone(),
                            expected_revision: 99,
                        },
                    )
                    .await,
                Err(AppError::RequestConflict {
                    resource: "sdk_gateway_connection"
                })
            );

            runtime_owner.close();
            service.shutdown().await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[ignore = "requires isolated PostgreSQL 17.11 and OPENBOT_TEST_TLS_PYTHON; explicit opt-in"]
        async fn r494_default_name_backfills_profile_summary_and_reauth_preserves_revision_and_custom_alias()
         {
            let restored = RestoreCurrentFixture::publish(
                "ALTER DATABASE openmybot SET TimeZone = 'UTC';",
                async |_| {},
            )
            .await;
            let tls = MiniTls::new("r494-profile-backfill");
            let (pool, dep, ten) = (
                restored.pool.clone(),
                DeploymentId::new("dep"),
                TenantId::new("ten"),
            );
            let origin = tls.origin();
            {
                let db = pool.get().await.unwrap();
                db.execute(
                    "INSERT INTO public.users(id,email,auth_generation) VALUES($1,$2,1)",
                    &[&DESKTOP_LOCAL_ACTOR_ID, &DESKTOP_LOCAL_EMAIL],
                )
                .await
                .unwrap();
                db.execute(
                    "INSERT INTO public.user_roles(user_id,role) VALUES($1,'admin')",
                    &[&DESKTOP_LOCAL_ACTOR_ID],
                )
                .await
                .unwrap();
            }

            let vault = CredentialRecordVault::single_key(
                ten.clone(),
                KeyVersion::new(1),
                WrappingKey::from_bytes(vec![0x7A; 32]).unwrap(),
            );
            let audit_key = SecretBytes::new(vec![0x3C; 32]);
            let runtime_owner = Arc::new(
                GatewayAuthorizationJournalRuntimeOwner::new(
                    pool.clone(),
                    dep.clone(),
                    ten.clone(),
                    &"c".repeat(64),
                )
                .unwrap(),
            );
            let journal = Arc::new(
                GatewayAuthorizationJournal::new(
                    pool.clone(),
                    dep.clone(),
                    ten.clone(),
                    SecretBytes::new(audit_key.expose().to_vec()),
                    &runtime_owner,
                )
                .unwrap(),
            );
            let accounts = Arc::new(
                PostgresGatewayAccounts::new(
                    pool.clone(),
                    vault,
                    dep.clone(),
                    ten.clone(),
                    audit_key,
                    tls.dialer(),
                    &origin,
                    restored.read_gate(),
                )
                .unwrap(),
            );
            let catalog = Arc::new(
                PostgresSdkGatewayModelCatalog::new(
                    pool.clone(),
                    dep.clone(),
                    ten.clone(),
                    Arc::clone(&accounts),
                    &origin,
                    restored.read_gate(),
                )
                .unwrap(),
            );
            let service = PostgresSdkGatewayLoginService::new(
                dep.clone(),
                ten.clone(),
                Arc::clone(&accounts),
                Arc::clone(&journal),
                Arc::clone(&catalog) as Arc<dyn SdkGatewayModelCatalog>,
            );
            let (auth, _lease, _state) = build_desktop_window_auth(
                pool.clone(),
                dep,
                ten,
                1,
                &journal,
                Arc::new(AutoApproveReceiver),
            );

            async fn complete_login(
                service: &PostgresSdkGatewayLoginService,
                auth: &AuthContext,
                raw_name: &str,
            ) -> String {
                let started = service
                    .begin_login(
                        auth,
                        BeginSdkGatewayLogin {
                            name: raw_name.to_owned(),
                        },
                    )
                    .await
                    .unwrap();
                let deadline = StdInstant::now() + Duration::from_secs(10);
                let mut current = started.clone();
                while StdInstant::now() < deadline {
                    current = service
                        .get_login(auth, started.login_id.clone())
                        .await
                        .unwrap();
                    if current.state.is_terminal() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                assert_eq!(current.state, SdkGatewayLoginState::Enrolled);
                current.connection_id.expect("enrolled connection_id")
            }

            // 1. Blank name normalizes to "Acosmi" and immediately backfills sanitized profile
            // summary (`Restored Account · hidden@example.test`) without exposing account/org IDs.
            let conn_id = complete_login(&service, &auth, "   ").await;
            let list1 = service.list_connections(&auth).await.unwrap();
            assert_eq!(list1.connections.len(), 1);
            assert_eq!(list1.connections[0].connection_id, conn_id);
            assert_eq!(
                list1.connections[0].name,
                "Restored Account · hidden@example.test"
            );
            assert_eq!(list1.connections[0].revision, 1);
            let list1_json = serde_json::to_string(&list1).unwrap();
            assert!(!list1_json.contains("acct-restore-r490"));
            assert!(!list1_json.contains("org-restore-1"));

            // 2. Simulate an existing connection still holding the default `"Acosmi"` placeholder:
            // in-place re-authorization backfills the profile summary WITHOUT bumping `revision`.
            let conn_uuid = Uuid::parse_str(&conn_id).unwrap();
            {
                let db = pool.get().await.unwrap();
                db.execute(
                    "UPDATE public.sdk_gateway_connections SET name = 'Acosmi' WHERE id = $1",
                    &[&conn_uuid],
                )
                .await
                .unwrap();
            }
            let reauth_id = complete_login(&service, &auth, "").await;
            assert_eq!(reauth_id, conn_id);
            let list2 = service.list_connections(&auth).await.unwrap();
            assert_eq!(list2.connections.len(), 1);
            assert_eq!(
                list2.connections[0].name,
                "Restored Account · hidden@example.test"
            );
            assert_eq!(
                list2.connections[0].revision, 1,
                "backfilling default Acosmi name on re-auth must NOT bump revision"
            );

            // 3. User-customized alias is NEVER overwritten on re-authorization.
            {
                let db = pool.get().await.unwrap();
                db.execute(
                    "UPDATE public.sdk_gateway_connections SET name = 'My Work Acosmi' WHERE id = $1",
                    &[&conn_uuid],
                )
                .await
                .unwrap();
            }
            let reauth_custom_id = complete_login(&service, &auth, "").await;
            assert_eq!(reauth_custom_id, conn_id);
            let list3 = service.list_connections(&auth).await.unwrap();
            assert_eq!(list3.connections.len(), 1);
            assert_eq!(list3.connections[0].name, "My Work Acosmi");
            assert_eq!(list3.connections[0].revision, 1);

            runtime_owner.close();
            service.shutdown().await;
        }
    }
}

#[cfg(test)]
mod prewarm_unit_tests {
    use super::*;

    #[tokio::test]
    async fn r495_prewarm_debounce_and_notify_piggyback_wake_cleanly_on_drop() {
        let state = Arc::new(Mutex::new(PrewarmState::default()));

        // 1. Concurrent follower sees in-flight leader and wakes immediately when leader drops.
        let notify = Arc::new(Notify::new());
        state.lock().unwrap().in_flight = Some(Arc::clone(&notify));
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        {
            let _guard = PrewarmInFlightGuard {
                state: Arc::clone(&state),
                notify: Arc::clone(&notify),
            };
            assert!(state.lock().unwrap().in_flight.is_some());
        }
        tokio::time::timeout(Duration::from_millis(200), notified)
            .await
            .expect("piggybacked prewarm follower must wake on leader drop");
        assert!(state.lock().unwrap().in_flight.is_none());

        // 2. Successful prewarm sets debounce timestamp for 15s; expired timestamp clears debounce.
        let now = Instant::now();
        state.lock().unwrap().last_succeeded_at = Some(now);
        assert!(
            state
                .lock()
                .unwrap()
                .last_succeeded_at
                .is_some_and(|at| Instant::now().saturating_duration_since(at) < PREWARM_DEBOUNCE)
        );
        if let Some(past) = now.checked_sub(PREWARM_DEBOUNCE + Duration::from_secs(1)) {
            state.lock().unwrap().last_succeeded_at = Some(past);
            assert!(
                !state
                    .lock()
                    .unwrap()
                    .last_succeeded_at
                    .is_some_and(
                        |at| Instant::now().saturating_duration_since(at) < PREWARM_DEBOUNCE
                    )
            );
        }
    }
}
