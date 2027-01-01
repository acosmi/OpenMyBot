//! Persisted SDK gateway model catalog refresh and read-only listing (`spec revision R489`).
//!
//! Refresh executes in three non-overlapping stages so that outbound `/managed-models` network I/O
//! never holds a PostgreSQL transaction or row lock:
//! 1. Short read-only pre-flight verifying actor currency, connection operability (`404`), and
//!    `expected_connection_revision` (`409`);
//! 2. Lockless SDK `list_models` GET through [`PostgresGatewayAccounts::operation`];
//! 3. Bounded write transaction re-verifying connection operability and revision (`409`) before
//!    applying revision-tracked catalog inserts, updates, and retirements.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use openmybot_application::sdk_gateway_model_catalog::{
    SdkGatewayModelCatalog, SdkGatewayModelCatalogError as Error,
};
use openmybot_contracts::auth::{AuthContext, Role};
use openmybot_contracts::ids::{DeploymentId, TenantId};
use openmybot_contracts::model_connections::ModelConnectionSource;
use openmybot_contracts::sdk_gateway_model_catalog::{
    GetSdkGatewayQuotaSummary, MAX_SDK_GATEWAY_MODEL_BYTES, MAX_SDK_GATEWAY_MODEL_NAME_BYTES,
    RefreshSdkGatewayModelCatalog, SDK_GATEWAY_MODEL_CATALOG_PAGE_SIZE,
    SDK_GATEWAY_QUOTA_SUMMARY_SCHEMA_VERSION, SdkGatewayFreePool, SdkGatewayModelCatalogEntry,
    SdkGatewayModelCatalogPage, SdkGatewayModelCatalogPageRequest, SdkGatewayModelCatalogRefresh,
    SdkGatewayModelProtocol, SdkGatewayQuotaSummaryResponse, SdkGatewaySubscriptionPool,
    SdkGatewayWindowContinuePreferenceResponse, SdkGatewayWindowLimit,
    SetSdkGatewayWindowContinuePreferenceRequest, decode_sdk_gateway_catalog_cursor,
    encode_sdk_gateway_catalog_cursor, valid_sdk_gateway_model_id_shape,
};
use openmybot_contracts::thinking_effort::ThinkingEffort;
use openmybot_contracts::vendor_brand::ModelVendorBrand;
use time::OffsetDateTime;
use tokio::sync::Notify;
use tokio_postgres::Transaction;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::db::pool::DatabasePool;
use crate::gateway_authority::{PostgresGatewayAccounts, normalize_gateway_origin};
use crate::gateway_transport::{
    GatewayAttempt, GatewayAttemptSnapshot, GatewayFailure, GatewayHttpOutcomes,
    GatewayRequestDescriptor, GatewayRequestKind,
};
use crate::recovery_control::{RecoveryReadGate, RecoveryWorkerLease};
use crate::restore_reconfirmation::{
    RequirementKind, RequirementSource, RestoreReconfirmationError, require_confirmed_before,
};

const MAX_GATEWAY_RAW_CATALOG_ITEMS: usize = 1000;
const MAX_REQUEST_BETAS_BYTES: usize = 1024;
const MAX_THINKING_LEVELS_COUNT: usize = 8;
const MAX_THINKING_LEVEL_BYTES: usize = 32;
const MAX_VENDOR_PROVIDER_BYTES: usize = 64;
const MAX_WINDOW_CONTINUE_PREF_RESPONSE_BYTES: usize = 64 * 1024;
const WINDOW_CONTINUE_PREF_SOURCE: &str = "wrokbot-gui";
const REFRESH_OPERATION_BUDGET: Duration = Duration::from_secs(60);
const DB_PHASE_BUDGET: Duration = Duration::from_secs(10);

#[derive(Default)]
struct RefreshOutcomes(Mutex<Vec<GatewayAttempt>>);

impl GatewayHttpOutcomes for RefreshOutcomes {
    fn started(&self, attempt: GatewayAttempt) {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() < 16 {
            guard.push(attempt);
        }
    }
}

impl RefreshOutcomes {
    fn snapshots(&self) -> Vec<(Option<GatewayRequestDescriptor>, GatewayAttemptSnapshot)> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|attempt| (attempt.request(), attempt.snapshot()))
            .collect()
    }
}

#[derive(Clone, Copy)]
enum FetchFailure {
    AuthoritySetup,
    SdkCall,
    InventoryViolation,
}

struct NormalizedCatalogItem {
    model_id: String,
    model: String,
    protocol: SdkGatewayModelProtocol,
    name: String,
    image_input: Option<bool>,
    request_betas: String,
    free_pool_eligible: Option<bool>,
    thinking_levels: Option<Vec<String>>,
    vendor_provider: Option<String>,
}

struct ExistingCatalogRow {
    protocol: String,
    name: String,
    image_input: Option<bool>,
    request_betas: String,
    free_pool_eligible: Option<bool>,
    thinking_levels: Option<Vec<String>>,
    vendor_provider: Option<String>,
    catalog_revision: i64,
    retired: bool,
}

/// Project raw gateway `thinking_levels` into deduplicated closed [`ThinkingEffort`] levels.
/// Preserves `None` (unknown) distinct from `Some(vec![])` (no selectable levels).
pub(crate) fn parse_sdk_thinking_efforts(raw: Option<&[String]>) -> Option<Vec<ThinkingEffort>> {
    let levels = raw?;
    let mut parsed = Vec::with_capacity(levels.len());
    for item in levels {
        if let Some(effort) = ThinkingEffort::parse(item)
            && !parsed.contains(&effort)
        {
            parsed.push(effort);
        }
    }
    Some(parsed)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ConnectionCheck {
    OperableAtExpectedRevision { credential_generation: i64 },
    Inoperable,
    RevisionMismatch,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct RefreshFlightKey {
    deployment: String,
    tenant: String,
    actor: String,
    connection_id: Uuid,
    expected_revision: i64,
    credential_generation: i64,
}

struct RefreshFlight {
    result: Mutex<Option<Result<SdkGatewayModelCatalogRefresh, Error>>>,
    finished: AtomicBool,
    done: Notify,
}

struct RefreshFlightGuard<'a> {
    map: &'a Mutex<HashMap<RefreshFlightKey, Arc<RefreshFlight>>>,
    key: RefreshFlightKey,
    flight: Arc<RefreshFlight>,
}

impl Drop for RefreshFlightGuard<'_> {
    fn drop(&mut self) {
        {
            let mut guard = self
                .map
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard
                .get(&self.key)
                .is_some_and(|current| Arc::ptr_eq(current, &self.flight))
            {
                guard.remove(&self.key);
            }
        }
        // Release-store `finished` BEFORE `notify_waiters()` so followers that call
        // `notified.enable()` and then acquire-load `finished` can NEVER lose a wakeup even when
        // the leader was cancelled or panicked without storing `result`.
        self.flight.finished.store(true, Ordering::Release);
        self.flight.done.notify_waiters();
    }
}

async fn wait_for_refresh_flight(
    flight: &RefreshFlight,
    wait_deadline: Instant,
) -> Result<SdkGatewayModelCatalogRefresh, Error> {
    let notified = flight.done.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    if !flight.finished.load(Ordering::Acquire) {
        let remaining = wait_deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or(Error::Unavailable)?;
        tokio::time::timeout(remaining, notified)
            .await
            .map_err(|_| Error::Unavailable)?;
    }
    flight
        .result
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
        .unwrap_or(Err(Error::Unavailable))
}

#[derive(Clone, Copy)]
struct RefreshTarget<'a> {
    auth: &'a AuthContext,
    expected_actor_gen: i64,
    connection_id: Uuid,
    expected_revision: i64,
}

/// PostgreSQL-backed implementation of [`SdkGatewayModelCatalog`].
pub struct PostgresSdkGatewayModelCatalog {
    pool: DatabasePool,
    deployment: DeploymentId,
    tenant: TenantId,
    accounts: Arc<PostgresGatewayAccounts>,
    origin: String,
    recovery_gate: RecoveryReadGate,
    in_flight_refreshes: Mutex<HashMap<RefreshFlightKey, Arc<RefreshFlight>>>,
}

impl PostgresSdkGatewayModelCatalog {
    /// Validate namespace, recovery gate scope, and canonical gateway origin without I/O.
    pub fn new(
        pool: DatabasePool,
        deployment: DeploymentId,
        tenant: TenantId,
        accounts: Arc<PostgresGatewayAccounts>,
        origin: &str,
        recovery_gate: RecoveryReadGate,
    ) -> Result<Self, Error> {
        if !identifier(deployment.as_str())
            || !identifier(tenant.as_str())
            || !recovery_gate.matches_server_scope(&pool, deployment.as_str(), tenant.as_str())
        {
            return Err(Error::Unavailable);
        }
        let origin = normalize_gateway_origin(origin).map_err(|_| Error::Unavailable)?;
        Ok(Self {
            pool,
            deployment,
            tenant,
            accounts,
            origin,
            recovery_gate,
            in_flight_refreshes: Mutex::new(HashMap::new()),
        })
    }

    fn check_auth_scope(&self, auth: &AuthContext) -> Result<i64, Error> {
        if auth.deployment() != &self.deployment
            || auth.tenant() != &self.tenant
            || !identifier(auth.actor().as_str())
            || !(auth.has_role(Role::User) || auth.has_role(Role::Admin))
        {
            return Err(Error::NotVisible);
        }
        i64::try_from(auth.auth_generation().get()).map_err(|_| Error::NotVisible)
    }

    async fn verify_current_actor(
        &self,
        tx: &Transaction<'_>,
        auth: &AuthContext,
        expected_actor_gen: i64,
        lock_for_share: bool,
        deadline: Instant,
    ) -> Result<Option<i64>, Error> {
        let sql = if lock_for_share {
            "SELECT u.auth_generation,
                    EXISTS(SELECT 1 FROM public.revoked_access ra WHERE ra.email = lower(u.email)) AS denied,
                    EXISTS(SELECT 1 FROM public.user_roles ur WHERE ur.user_id = u.id AND ur.role::text IN ('user', 'admin')) AS has_role
             FROM public.users u
             WHERE u.id = $1
             FOR SHARE OF u"
        } else {
            "SELECT u.auth_generation,
                    EXISTS(SELECT 1 FROM public.revoked_access ra WHERE ra.email = lower(u.email)) AS denied,
                    EXISTS(SELECT 1 FROM public.user_roles ur WHERE ur.user_id = u.id AND ur.role::text IN ('user', 'admin')) AS has_role
             FROM public.users u
             WHERE u.id = $1"
        };
        let Some(row) = bounded(deadline, tx.query_opt(sql, &[&auth.actor().as_str()])).await?
        else {
            return Ok(None);
        };
        let current_gen: i64 = row
            .try_get("auth_generation")
            .map_err(|_| Error::Unavailable)?;
        let denied: bool = row.try_get("denied").map_err(|_| Error::Unavailable)?;
        let has_role: bool = row.try_get("has_role").map_err(|_| Error::Unavailable)?;
        if denied || !has_role || current_gen != expected_actor_gen {
            return Ok(None);
        }
        Ok(Some(current_gen))
    }

    async fn inspect_connection_in_tx(
        &self,
        tx: &Transaction<'_>,
        admission: &RecoveryWorkerLease<'_>,
        target: RefreshTarget<'_>,
        lock_for_share: bool,
        deadline: Instant,
    ) -> Result<ConnectionCheck, Error> {
        let Some(current_actor_gen) = self
            .verify_current_actor(
                tx,
                target.auth,
                target.expected_actor_gen,
                lock_for_share,
                deadline,
            )
            .await?
        else {
            return Ok(ConnectionCheck::Inoperable);
        };
        let sql = if lock_for_share {
            "SELECT owner_user_id, deleted_at, enabled, state, auth_generation, issuer, revision, credential_generation
             FROM public.sdk_gateway_connections
             WHERE id = $1 AND deployment_id = $2 AND tenant_id = $3
             FOR SHARE"
        } else {
            "SELECT owner_user_id, deleted_at, enabled, state, auth_generation, issuer, revision, credential_generation
             FROM public.sdk_gateway_connections
             WHERE id = $1 AND deployment_id = $2 AND tenant_id = $3"
        };
        let Some(row) = bounded(
            deadline,
            tx.query_opt(
                sql,
                &[
                    &target.connection_id,
                    &self.deployment.as_str(),
                    &self.tenant.as_str(),
                ],
            ),
        )
        .await?
        else {
            return Ok(ConnectionCheck::Inoperable);
        };
        let owner_user_id: String = row
            .try_get("owner_user_id")
            .map_err(|_| Error::Unavailable)?;
        let deleted_at: Option<OffsetDateTime> =
            row.try_get("deleted_at").map_err(|_| Error::Unavailable)?;
        let enabled: bool = row.try_get("enabled").map_err(|_| Error::Unavailable)?;
        let state: String = row.try_get("state").map_err(|_| Error::Unavailable)?;
        let conn_auth_generation: i64 = row
            .try_get("auth_generation")
            .map_err(|_| Error::Unavailable)?;
        let issuer: String = row.try_get("issuer").map_err(|_| Error::Unavailable)?;
        let revision: i64 = row.try_get("revision").map_err(|_| Error::Unavailable)?;
        let credential_generation: i64 = row
            .try_get("credential_generation")
            .map_err(|_| Error::Unavailable)?;

        if owner_user_id != target.auth.actor().as_str()
            || deleted_at.is_some()
            || !enabled
            || state != "ready"
            || conn_auth_generation != current_actor_gen
            || issuer != self.origin
        {
            return Ok(ConnectionCheck::Inoperable);
        }

        let conn_ref = target.connection_id.to_string();
        match require_confirmed_before(
            tx,
            RequirementSource {
                cohort: admission.restore_cohort(),
                kind: RequirementKind::SdkSecret,
                source_ref: &conn_ref,
            },
            deadline.min(admission.deadline()),
        )
        .await
        {
            Ok(()) => {}
            Err(RestoreReconfirmationError::NotConfirmed) => {
                return Ok(ConnectionCheck::Inoperable);
            }
            Err(_) => return Err(Error::Unavailable),
        }

        if revision != target.expected_revision {
            return Ok(ConnectionCheck::RevisionMismatch);
        }
        Ok(ConnectionCheck::OperableAtExpectedRevision {
            credential_generation,
        })
    }

    async fn observe_connection_read_only(
        &self,
        target: RefreshTarget<'_>,
        deadline: Instant,
    ) -> Result<ConnectionCheck, Error> {
        let admission = self
            .recovery_gate
            .borrow_worker_before(deadline)
            .await
            .map_err(|_| Error::Unavailable)?;
        let mut client = bounded_pool(&self.pool, deadline).await?;
        let tx = bounded(deadline, client.build_transaction().read_only(true).start()).await?;
        set_local_timeouts(&tx, deadline).await?;
        let outcome = self
            .inspect_connection_in_tx(&tx, &admission, target, false, deadline)
            .await;
        let current = admission
            .verify_current_before(deadline)
            .map_err(|_| Error::Unavailable);
        let rollback = bounded(deadline, tx.rollback()).await;
        drop(client);
        drop(admission);
        let check = outcome?;
        current?;
        rollback?;
        Ok(check)
    }

    async fn observe_operable_connection_revision(
        &self,
        auth: &AuthContext,
        expected_actor_gen: i64,
        connection_id: Uuid,
        deadline: Instant,
    ) -> Result<Option<i64>, Error> {
        let admission = self
            .recovery_gate
            .borrow_worker_before(deadline)
            .await
            .map_err(|_| Error::Unavailable)?;
        let mut client = bounded_pool(&self.pool, deadline).await?;
        let tx = bounded(deadline, client.build_transaction().read_only(true).start()).await?;
        set_local_timeouts(&tx, deadline).await?;
        let outcome = async {
            let Some(current_actor_gen) = self
                .verify_current_actor(&tx, auth, expected_actor_gen, false, deadline)
                .await?
            else {
                return Ok(None);
            };
            let Some(row) = bounded(
                deadline,
                tx.query_opt(
                    "SELECT owner_user_id, deleted_at, enabled, state, auth_generation, issuer, revision
                     FROM public.sdk_gateway_connections
                     WHERE id = $1 AND deployment_id = $2 AND tenant_id = $3",
                    &[
                        &connection_id,
                        &self.deployment.as_str(),
                        &self.tenant.as_str(),
                    ],
                ),
            )
            .await?
            else {
                return Ok(None);
            };
            let owner_user_id: String = row
                .try_get("owner_user_id")
                .map_err(|_| Error::Unavailable)?;
            let deleted_at: Option<OffsetDateTime> =
                row.try_get("deleted_at").map_err(|_| Error::Unavailable)?;
            let enabled: bool = row.try_get("enabled").map_err(|_| Error::Unavailable)?;
            let state: String = row.try_get("state").map_err(|_| Error::Unavailable)?;
            let conn_auth_generation: i64 = row
                .try_get("auth_generation")
                .map_err(|_| Error::Unavailable)?;
            let issuer: String = row.try_get("issuer").map_err(|_| Error::Unavailable)?;
            let revision: i64 = row.try_get("revision").map_err(|_| Error::Unavailable)?;

            if owner_user_id != auth.actor().as_str()
                || deleted_at.is_some()
                || !enabled
                || state != "ready"
                || conn_auth_generation != current_actor_gen
                || issuer != self.origin
            {
                return Ok(None);
            }
            let conn_ref = connection_id.to_string();
            match require_confirmed_before(
                &*tx,
                RequirementSource {
                    cohort: admission.restore_cohort(),
                    kind: RequirementKind::SdkSecret,
                    source_ref: &conn_ref,
                },
                deadline.min(admission.deadline()),
            )
            .await
            {
                Ok(()) => Ok(Some(revision)),
                Err(RestoreReconfirmationError::NotConfirmed) => Ok(None),
                Err(_) => Err(Error::Unavailable),
            }
        }
        .await;
        let current = admission
            .verify_current_before(deadline)
            .map_err(|_| Error::Unavailable);
        let rollback = bounded(deadline, tx.rollback()).await;
        drop(client);
        drop(admission);
        let revision = outcome?;
        current?;
        rollback?;
        Ok(revision)
    }

    async fn fetch_gateway_quota_summary(
        &self,
        auth: &AuthContext,
        connection_id: Uuid,
        observed_revision: i64,
        deadline: Instant,
    ) -> Result<acosmi::QuotaSummary, (FetchFailure, Arc<RefreshOutcomes>)> {
        let outcomes = Arc::new(RefreshOutcomes::default());
        let cancel = CancellationToken::new();
        let tokio_deadline = tokio::time::Instant::from_std(deadline);
        let operation = self
            .accounts
            .operation(
                auth.clone(),
                connection_id,
                observed_revision,
                cancel.clone(),
                tokio_deadline,
                outcomes.clone(),
            )
            .await
            .map_err(|_| (FetchFailure::AuthoritySetup, outcomes.clone()))?;
        let client = acosmi::Client::create_with_authority(
            acosmi::Config {
                server_url: Some(self.origin.clone()),
                retry_policy: None,
                ..Default::default()
            },
            operation.transport(),
            operation.authority(),
            Some(cancel.clone()),
        )
        .await
        .map_err(|_| (FetchFailure::AuthoritySetup, outcomes.clone()))?;
        client
            .get_quota_summary(Some(cancel))
            .await
            .map_err(|_| (FetchFailure::SdkCall, outcomes))
    }

    async fn post_window_continue_preference(
        &self,
        auth: &AuthContext,
        connection_id: Uuid,
        observed_revision: i64,
        enabled: bool,
        deadline: Instant,
    ) -> Result<bool, (FetchFailure, Arc<RefreshOutcomes>)> {
        let outcomes = Arc::new(RefreshOutcomes::default());
        let cancel = CancellationToken::new();
        let tokio_deadline = tokio::time::Instant::from_std(deadline);
        let operation = self
            .accounts
            .operation(
                auth.clone(),
                connection_id,
                observed_revision,
                cancel.clone(),
                tokio_deadline,
                outcomes.clone(),
            )
            .await
            .map_err(|_| (FetchFailure::AuthoritySetup, outcomes.clone()))?;
        let transport = operation.transport();
        let client = acosmi::Client::create_with_authority(
            acosmi::Config {
                server_url: Some(self.origin.clone()),
                retry_policy: None,
                ..Default::default()
            },
            transport.clone(),
            operation.authority(),
            Some(cancel.clone()),
        )
        .await
        .map_err(|_| (FetchFailure::AuthoritySetup, outcomes.clone()))?;

        let normalized = self.origin.trim_end_matches('/');
        let api = if normalized.ends_with("/api/v4") {
            normalized.to_owned()
        } else {
            format!("{normalized}/api/v4")
        };
        let url = url::Url::parse(&format!("{api}/entitlements/window-continue-pref"))
            .map_err(|_| (FetchFailure::AuthoritySetup, outcomes.clone()))?;
        let body = build_window_continue_pref_body(enabled)
            .map_err(|_| (FetchFailure::AuthoritySetup, outcomes.clone()))?;

        let mut token = zeroize::Zeroizing::new(
            client
                .ensure_token(Some(cancel.clone()))
                .await
                .map_err(|_| (FetchFailure::AuthoritySetup, outcomes.clone()))?,
        );
        let mut refreshed = false;
        loop {
            let mut headers = http::HeaderMap::new();
            let mut bearer =
                zeroize::Zeroizing::new(Vec::with_capacity("Bearer ".len() + token.len()));
            bearer.extend_from_slice(b"Bearer ");
            bearer.extend_from_slice(token.as_bytes());
            let mut auth_value = http::HeaderValue::from_bytes(bearer.as_slice())
                .map_err(|_| (FetchFailure::AuthoritySetup, outcomes.clone()))?;
            auth_value.set_sensitive(true);
            headers.insert(http::header::AUTHORIZATION, auth_value);
            headers.insert(
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static("application/json"),
            );
            headers.insert(
                http::header::ACCEPT,
                http::HeaderValue::from_static("application/json"),
            );
            let remaining_ms = deadline
                .checked_duration_since(Instant::now())
                .map(|left| left.as_millis().min(10_000) as u64)
                .filter(|ms| *ms > 0)
                .ok_or_else(|| (FetchFailure::AuthoritySetup, outcomes.clone()))?;
            let request = acosmi::core::HttpRequest {
                method: http::Method::POST,
                url: url.clone(),
                headers,
                body: body.clone(),
                context: acosmi::core::HttpContext::buffered(
                    acosmi::core::HttpPurpose::Api,
                    remaining_ms,
                ),
            };
            let mut response = transport
                .execute(request, cancel.clone())
                .await
                .map_err(|_| (FetchFailure::SdkCall, outcomes.clone()))?;
            if response.status == http::StatusCode::UNAUTHORIZED && !refreshed {
                drop(response.body);
                refreshed = true;
                client
                    .force_refresh(Some(cancel.clone()))
                    .await
                    .map_err(|_| (FetchFailure::AuthoritySetup, outcomes.clone()))?;
                token = zeroize::Zeroizing::new(
                    client
                        .ensure_token(Some(cancel.clone()))
                        .await
                        .map_err(|_| (FetchFailure::AuthoritySetup, outcomes.clone()))?,
                );
                continue;
            }
            use futures_util::StreamExt as _;
            let mut raw = Vec::new();
            while let Some(chunk) = response.body.next().await {
                let bytes = chunk.map_err(|_| (FetchFailure::SdkCall, outcomes.clone()))?;
                if raw
                    .len()
                    .checked_add(bytes.len())
                    .is_none_or(|n| n > MAX_WINDOW_CONTINUE_PREF_RESPONSE_BYTES)
                {
                    return Err((FetchFailure::SdkCall, outcomes));
                }
                raw.extend_from_slice(&bytes);
            }
            if response.status != http::StatusCode::OK {
                return Err((FetchFailure::SdkCall, outcomes));
            }
            return parse_window_continue_pref_response(&raw)
                .map_err(|_| (FetchFailure::SdkCall, outcomes));
        }
    }

    async fn fetch_gateway_models(
        &self,
        auth: &AuthContext,
        connection_id: Uuid,
        expected_revision: i64,
        deadline: Instant,
    ) -> Result<Vec<acosmi::ManagedModel>, (FetchFailure, Arc<RefreshOutcomes>)> {
        let outcomes = Arc::new(RefreshOutcomes::default());
        let cancel = CancellationToken::new();
        let tokio_deadline = tokio::time::Instant::from_std(deadline);
        let operation = self
            .accounts
            .operation(
                auth.clone(),
                connection_id,
                expected_revision,
                cancel.clone(),
                tokio_deadline,
                outcomes.clone(),
            )
            .await
            .map_err(|_| (FetchFailure::AuthoritySetup, outcomes.clone()))?;
        let client = acosmi::Client::create_with_authority(
            acosmi::Config {
                server_url: Some(self.origin.clone()),
                retry_policy: None,
                ..Default::default()
            },
            operation.transport(),
            operation.authority(),
            Some(cancel.clone()),
        )
        .await
        .map_err(|_| (FetchFailure::AuthoritySetup, outcomes.clone()))?;
        let raw_models = client
            .list_models(Some(cancel), false)
            .await
            .map_err(|_| (FetchFailure::SdkCall, outcomes.clone()))?;

        if raw_models.len() > MAX_GATEWAY_RAW_CATALOG_ITEMS {
            return Err((FetchFailure::InventoryViolation, outcomes));
        }
        let mut seen_raw_ids = HashSet::with_capacity(raw_models.len());
        for item in &raw_models {
            if !seen_raw_ids.insert(item.id.as_str()) {
                return Err((FetchFailure::InventoryViolation, outcomes));
            }
        }
        Ok(raw_models)
    }
}

fn classify_post_recheck_failure(failure: FetchFailure, outcomes: &RefreshOutcomes) -> Error {
    match failure {
        FetchFailure::AuthoritySetup => Error::Unavailable,
        FetchFailure::InventoryViolation => Error::VendorFailure,
        FetchFailure::SdkCall => {
            let snapshots = outcomes.snapshots();
            if snapshots.is_empty() {
                return Error::Unavailable;
            }
            if snapshots.iter().any(|(_, snap)| !snap.may_have_sent()) {
                return Error::Unavailable;
            }
            if snapshots.iter().any(|(_, snap)| {
                !snap.permit_released() && snap.failure() == Some(GatewayFailure::CleanupUnknown)
            }) {
                return Error::Unavailable;
            }
            if snapshots.len() == 1
                && snapshots[0].0.is_some_and(|desc| {
                    matches!(
                        desc.kind(),
                        GatewayRequestKind::Catalogue | GatewayRequestKind::QuotaSummary
                    )
                })
                && snapshots[0].1.response_status() == Some(401)
            {
                return Error::Unavailable;
            }
            Error::VendorFailure
        }
    }
}

fn normalize_gateway_items(
    connection_id: Uuid,
    raw_models: Vec<acosmi::ManagedModel>,
) -> Result<(Vec<NormalizedCatalogItem>, u32), Error> {
    let empty_request = acosmi::ChatRequest::default();
    let mut selected = Vec::with_capacity(raw_models.len());
    let mut rejected: u32 = 0;

    for item in raw_models {
        if !item.is_enabled || item.chat_runtime_supported == Some(false) {
            rejected = rejected.checked_add(1).ok_or(Error::Unavailable)?;
            continue;
        }
        if item.id.is_empty()
            || item.id.len() > MAX_SDK_GATEWAY_MODEL_BYTES
            || item.id.trim() != item.id
            || item.id.chars().any(char::is_control)
        {
            rejected = rejected.checked_add(1).ok_or(Error::Unavailable)?;
            continue;
        }
        let trimmed_name = item.name.trim();
        if trimmed_name.is_empty()
            || trimmed_name.len() > MAX_SDK_GATEWAY_MODEL_NAME_BYTES
            || trimmed_name.chars().any(char::is_control)
        {
            rejected = rejected.checked_add(1).ok_or(Error::Unavailable)?;
            continue;
        }
        let protocol = match acosmi::get_adapter_for_model(&item) {
            acosmi::Adapter::Anthropic => SdkGatewayModelProtocol::AnthropicMessages,
            acosmi::Adapter::OpenAI => SdkGatewayModelProtocol::OpenaiChatCompletions,
        };
        let image_input = item
            .input_modalities
            .as_ref()
            .map(|modalities| modalities.contains(&acosmi::InputModality::Image));
        let request_betas = match protocol {
            SdkGatewayModelProtocol::OpenaiChatCompletions => String::new(),
            SdkGatewayModelProtocol::AnthropicMessages => {
                acosmi::build_betas(&item.capabilities, &empty_request).join(",")
            }
        };
        if request_betas.len() > MAX_REQUEST_BETAS_BYTES
            || request_betas.chars().any(char::is_control)
        {
            rejected = rejected.checked_add(1).ok_or(Error::Unavailable)?;
            continue;
        }
        let model_id = format!("sdk_gateway:{connection_id}:{}", item.id);
        if !valid_sdk_gateway_model_id_shape(&model_id) {
            rejected = rejected.checked_add(1).ok_or(Error::Unavailable)?;
            continue;
        }
        let thinking_levels = match item.thinking_levels {
            None => None,
            Some(levels) => {
                let mut invalid = false;
                let mut deduped = Vec::with_capacity(levels.len());
                for level in levels {
                    if level.is_empty()
                        || level.trim() != level
                        || level.len() > MAX_THINKING_LEVEL_BYTES
                        || level.chars().any(char::is_control)
                    {
                        invalid = true;
                        break;
                    }
                    if !deduped.contains(&level) {
                        deduped.push(level);
                    }
                }
                if invalid || deduped.len() > MAX_THINKING_LEVELS_COUNT {
                    rejected = rejected.checked_add(1).ok_or(Error::Unavailable)?;
                    continue;
                }
                Some(deduped)
            }
        };
        let vendor_provider = {
            let trimmed = item.provider.trim();
            if !trimmed.is_empty()
                && trimmed.len() <= MAX_VENDOR_PROVIDER_BYTES
                && !trimmed.chars().any(char::is_control)
            {
                Some(trimmed.to_owned())
            } else {
                None
            }
        };
        selected.push(NormalizedCatalogItem {
            model_id,
            model: item.id,
            protocol,
            name: trimmed_name.to_owned(),
            image_input,
            request_betas,
            free_pool_eligible: item.free_pool_eligible,
            thinking_levels,
            vendor_provider,
        });
    }
    Ok((selected, rejected))
}

#[async_trait]
impl SdkGatewayModelCatalog for PostgresSdkGatewayModelCatalog {
    async fn refresh(
        &self,
        auth: &AuthContext,
        input: &RefreshSdkGatewayModelCatalog,
    ) -> Result<SdkGatewayModelCatalogRefresh, Error> {
        let expected_actor_gen = self.check_auth_scope(auth)?;
        if !input.has_valid_connection_id() {
            return Err(Error::InvalidInput {
                field: "connection_id",
            });
        }
        if input.expected_connection_revision <= 0 {
            return Err(Error::InvalidInput {
                field: "expected_connection_revision",
            });
        }
        let connection_id =
            Uuid::parse_str(&input.connection_id).map_err(|_| Error::InvalidInput {
                field: "connection_id",
            })?;

        let target = RefreshTarget {
            auth,
            expected_actor_gen,
            connection_id,
            expected_revision: input.expected_connection_revision,
        };
        let started = Instant::now();
        let preflight_deadline = started + DB_PHASE_BUDGET;
        let credential_generation = match self
            .observe_connection_read_only(target, preflight_deadline)
            .await?
        {
            ConnectionCheck::OperableAtExpectedRevision {
                credential_generation,
            } => credential_generation,
            ConnectionCheck::Inoperable => return Err(Error::NotVisible),
            ConnectionCheck::RevisionMismatch => return Err(Error::Conflict),
        };

        // Coalesce concurrent refreshes ONLY after caller auth and connection operability were
        // verified, strictly isolated by `(deployment, tenant, actor, connection_id, revision,
        // credential_generation)` (`spec revision R495`).
        let flight_key = RefreshFlightKey {
            deployment: self.deployment.as_str().to_owned(),
            tenant: self.tenant.as_str().to_owned(),
            actor: auth.actor().as_str().to_owned(),
            connection_id,
            expected_revision: input.expected_connection_revision,
            credential_generation,
        };
        let (flight, is_leader) = {
            let mut guard = self
                .in_flight_refreshes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing) = guard.get(&flight_key) {
                (Arc::clone(existing), false)
            } else {
                let created = Arc::new(RefreshFlight {
                    result: Mutex::new(None),
                    finished: AtomicBool::new(false),
                    done: Notify::new(),
                });
                guard.insert(flight_key.clone(), Arc::clone(&created));
                (created, true)
            }
        };

        if !is_leader {
            let wait_deadline = started + REFRESH_OPERATION_BUDGET + DB_PHASE_BUDGET;
            return wait_for_refresh_flight(&flight, wait_deadline).await;
        }

        let _flight_guard = RefreshFlightGuard {
            map: &self.in_flight_refreshes,
            key: flight_key,
            flight: Arc::clone(&flight),
        };
        let result: Result<SdkGatewayModelCatalogRefresh, Error> = async {
            let op_deadline = started + REFRESH_OPERATION_BUDGET;
            let raw_models = match self
                .fetch_gateway_models(
                    auth,
                    connection_id,
                    input.expected_connection_revision,
                    op_deadline,
                )
                .await
            {
                Ok(models) => models,
                Err((failure, outcomes)) => {
                    let recheck_deadline = Instant::now() + DB_PHASE_BUDGET;
                    return match self
                        .observe_connection_read_only(target, recheck_deadline)
                        .await?
                    {
                        ConnectionCheck::OperableAtExpectedRevision { .. } => {
                            Err(classify_post_recheck_failure(failure, &outcomes))
                        }
                        ConnectionCheck::Inoperable | ConnectionCheck::RevisionMismatch => {
                            Err(Error::Conflict)
                        }
                    };
                }
            };

        let (selected, rejected) = normalize_gateway_items(connection_id, raw_models)?;

        let write_deadline = Instant::now() + DB_PHASE_BUDGET;
        let admission = self
            .recovery_gate
            .borrow_worker_before(write_deadline)
            .await
            .map_err(|_| Error::Unavailable)?;
        let mut client = bounded_pool(&self.pool, write_deadline).await?;
        let tx = bounded(write_deadline, client.transaction()).await?;
        set_local_timeouts(&tx, write_deadline).await?;

        let lock_key = format!("sdk_gateway_catalog:{connection_id}");
        if bounded(
            write_deadline,
            tx.query_one(
                "SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))",
                &[&lock_key],
            ),
        )
        .await
        .is_err()
        {
            let _ = tx.rollback().await;
            return Err(Error::Unavailable);
        }

        match self
            .inspect_connection_in_tx(&tx, &admission, target, true, write_deadline)
            .await
        {
            Ok(ConnectionCheck::OperableAtExpectedRevision { .. }) => {}
            Ok(ConnectionCheck::Inoperable | ConnectionCheck::RevisionMismatch) => {
                let _ = bounded(write_deadline, tx.rollback()).await;
                return Err(Error::Conflict);
            }
            Err(error) => {
                let _ = tx.rollback().await;
                return Err(error);
            }
        }

        let tx_now: OffsetDateTime = match bounded(
            write_deadline,
            tx.query_one("SELECT clock_timestamp()", &[]),
        )
        .await
        {
            Ok(row) => row.try_get(0).map_err(|_| Error::Unavailable)?,
            Err(error) => {
                let _ = tx.rollback().await;
                return Err(error);
            }
        };

        let existing_rows = match bounded(
            write_deadline,
            tx.query(
                "SELECT model_id, protocol, name, image_input, request_betas, free_pool_eligible, thinking_levels, vendor_provider, catalog_revision, retired
                 FROM public.sdk_gateway_model_catalogs
                 WHERE connection_id = $1
                   AND deployment_id = $2
                   AND tenant_id = $3
                   AND owner_user_id = $4
                 FOR UPDATE",
                &[
                    &connection_id,
                    &self.deployment.as_str(),
                    &self.tenant.as_str(),
                    &auth.actor().as_str(),
                ],
            ),
        )
        .await
        {
            Ok(rows) => rows,
            Err(error) => {
                let _ = tx.rollback().await;
                return Err(error);
            }
        };

        let mut existing_by_id = BTreeMap::new();
        for row in existing_rows {
            let model_id: String = row.try_get("model_id").map_err(|_| Error::Unavailable)?;
            let existing = ExistingCatalogRow {
                protocol: row.try_get("protocol").map_err(|_| Error::Unavailable)?,
                name: row.try_get("name").map_err(|_| Error::Unavailable)?,
                image_input: row.try_get("image_input").map_err(|_| Error::Unavailable)?,
                request_betas: row
                    .try_get("request_betas")
                    .map_err(|_| Error::Unavailable)?,
                free_pool_eligible: row
                    .try_get("free_pool_eligible")
                    .map_err(|_| Error::Unavailable)?,
                thinking_levels: row
                    .try_get("thinking_levels")
                    .map_err(|_| Error::Unavailable)?,
                vendor_provider: row
                    .try_get("vendor_provider")
                    .map_err(|_| Error::Unavailable)?,
                catalog_revision: row
                    .try_get("catalog_revision")
                    .map_err(|_| Error::Unavailable)?,
                retired: row.try_get("retired").map_err(|_| Error::Unavailable)?,
            };
            existing_by_id.insert(model_id, existing);
        }

        let total = u32::try_from(selected.len()).map_err(|_| Error::Unavailable)?;
        let mut added: u32 = 0;
        let mut changed: u32 = 0;
        let mut retired_count: u32 = 0;

        for item in &selected {
            match existing_by_id.remove(&item.model_id) {
                None => {
                    let protocol_str = item.protocol.as_str();
                    if let Err(error) = bounded(
                        write_deadline,
                        tx.execute(
                            "INSERT INTO public.sdk_gateway_model_catalogs (
                                model_id, connection_id, deployment_id, tenant_id, owner_user_id,
                                model, protocol, name, image_input, request_betas, free_pool_eligible,
                                thinking_levels, vendor_provider,
                                catalog_revision, retired, refreshed_at, created_at, updated_at
                             ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,1,false,$14,$14,$14)",
                            &[
                                &item.model_id,
                                &connection_id,
                                &self.deployment.as_str(),
                                &self.tenant.as_str(),
                                &auth.actor().as_str(),
                                &item.model,
                                &protocol_str,
                                &item.name,
                                &item.image_input,
                                &item.request_betas,
                                &item.free_pool_eligible,
                                &item.thinking_levels,
                                &item.vendor_provider,
                                &tx_now,
                            ],
                        ),
                    )
                    .await
                    {
                        let _ = tx.rollback().await;
                        return Err(error);
                    }
                    added = added.checked_add(1).ok_or(Error::Unavailable)?;
                }
                Some(old) => {
                    let protocol_str = item.protocol.as_str();
                    // Display-only `name`, `free_pool_eligible`, and `vendor_provider` transitions MUST NOT advance `catalog_revision`.
                    let semantic_change = old.retired
                        || old.protocol != protocol_str
                        || old.image_input != item.image_input
                        || old.request_betas != item.request_betas
                        || old.thinking_levels != item.thinking_levels;
                    if semantic_change {
                        let next_rev = old
                            .catalog_revision
                            .checked_add(1)
                            .ok_or(Error::Unavailable)?;
                        if let Err(error) = bounded(
                            write_deadline,
                            tx.execute(
                                "UPDATE public.sdk_gateway_model_catalogs
                                 SET protocol = $2,
                                     name = $3,
                                     image_input = $4,
                                     request_betas = $5,
                                     free_pool_eligible = $6,
                                     thinking_levels = $7,
                                     vendor_provider = $8,
                                     catalog_revision = $9,
                                     retired = false,
                                     refreshed_at = $10,
                                     updated_at = $10
                                 WHERE model_id = $1",
                                &[
                                    &item.model_id,
                                    &protocol_str,
                                    &item.name,
                                    &item.image_input,
                                    &item.request_betas,
                                    &item.free_pool_eligible,
                                    &item.thinking_levels,
                                    &item.vendor_provider,
                                    &next_rev,
                                    &tx_now,
                                ],
                            ),
                        )
                        .await
                        {
                            let _ = tx.rollback().await;
                            return Err(error);
                        }
                        changed = changed.checked_add(1).ok_or(Error::Unavailable)?;
                    } else {
                        let next_updated = if old.name != item.name
                            || old.free_pool_eligible != item.free_pool_eligible
                            || old.vendor_provider != item.vendor_provider
                        {
                            Some(tx_now)
                        } else {
                            None
                        };
                        if let Err(error) = bounded(
                            write_deadline,
                            tx.execute(
                                "UPDATE public.sdk_gateway_model_catalogs
                                 SET name = $2,
                                     free_pool_eligible = $3,
                                     vendor_provider = $4,
                                     refreshed_at = $5,
                                     updated_at = COALESCE($6, updated_at)
                                 WHERE model_id = $1",
                                &[
                                    &item.model_id,
                                    &item.name,
                                    &item.free_pool_eligible,
                                    &item.vendor_provider,
                                    &tx_now,
                                    &next_updated,
                                ],
                            ),
                        )
                        .await
                        {
                            let _ = tx.rollback().await;
                            return Err(error);
                        }
                    }
                }
            }
        }

        for (old_model_id, old) in existing_by_id {
            if !old.retired {
                let next_rev = old
                    .catalog_revision
                    .checked_add(1)
                    .ok_or(Error::Unavailable)?;
                if let Err(error) = bounded(
                    write_deadline,
                    tx.execute(
                        "UPDATE public.sdk_gateway_model_catalogs
                         SET retired = true,
                             catalog_revision = $2,
                             updated_at = $3
                         WHERE model_id = $1",
                        &[&old_model_id, &next_rev, &tx_now],
                    ),
                )
                .await
                {
                    let _ = tx.rollback().await;
                    return Err(error);
                }
                retired_count = retired_count.checked_add(1).ok_or(Error::Unavailable)?;
            }
        }

        if admission.verify_current_before(write_deadline).is_err() {
            let _ = tx.rollback().await;
            return Err(Error::Unavailable);
        }

        let remaining = write_deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or(Error::Unavailable)?;
        tokio::time::timeout(remaining, tx.commit())
            .await
            .map_err(|_| Error::CommitUnknown)?
            .map_err(|_| Error::CommitUnknown)?;

        Ok(SdkGatewayModelCatalogRefresh {
            connection_id: connection_id.to_string(),
            connection_revision: input.expected_connection_revision,
            total,
            added,
            changed,
            retired: retired_count,
            rejected,
        })
        }
        .await;
        {
            let mut slot = flight
                .result
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *slot = Some(result.clone());
        }
        result
    }

    async fn list(
        &self,
        auth: &AuthContext,
        request: &SdkGatewayModelCatalogPageRequest,
    ) -> Result<SdkGatewayModelCatalogPage, Error> {
        let expected_actor_gen = self.check_auth_scope(auth)?;
        let decoded_cursor = match request.cursor.as_deref() {
            None => None,
            Some(hex) => Some(
                decode_sdk_gateway_catalog_cursor(hex)
                    .ok_or(Error::InvalidInput { field: "query" })?,
            ),
        };

        let deadline = Instant::now() + DB_PHASE_BUDGET;
        let admission = self
            .recovery_gate
            .borrow_worker_before(deadline)
            .await
            .map_err(|_| Error::Unavailable)?;
        let mut client = bounded_pool(&self.pool, deadline).await?;
        let tx = bounded(deadline, client.build_transaction().read_only(true).start()).await?;
        set_local_timeouts(&tx, deadline).await?;

        let result = async {
            let Some(current_actor_gen) = self
                .verify_current_actor(&tx, auth, expected_actor_gen, false, deadline)
                .await?
            else {
                return Err(Error::NotVisible);
            };

            let limit = i64::try_from(SDK_GATEWAY_MODEL_CATALOG_PAGE_SIZE + 1)
                .map_err(|_| Error::Unavailable)?;
            let rows = bounded(
                deadline,
                tx.query(
                    "SELECT cat.model_id,
                            cat.connection_id,
                            cat.model,
                            cat.protocol,
                            cat.name,
                            cat.image_input,
                            cat.free_pool_eligible,
                            cat.thinking_levels,
                            cat.vendor_provider,
                            cat.catalog_revision,
                            cat.retired,
                            c.revision AS connection_revision,
                            c.enabled AS conn_enabled,
                            c.state AS conn_state,
                            c.auth_generation AS conn_auth_generation,
                            c.issuer AS conn_issuer
                     FROM public.sdk_gateway_model_catalogs cat
                     JOIN public.sdk_gateway_connections c
                       ON c.id = cat.connection_id
                      AND c.deployment_id = cat.deployment_id
                      AND c.tenant_id = cat.tenant_id
                      AND c.owner_user_id = cat.owner_user_id
                     WHERE cat.deployment_id = $1
                       AND cat.tenant_id = $2
                       AND cat.owner_user_id = $3
                       AND c.deleted_at IS NULL
                       AND ($4::text IS NULL OR cat.model_id COLLATE \"C\" > $4::text COLLATE \"C\")
                     ORDER BY cat.model_id COLLATE \"C\" ASC
                     LIMIT $5",
                    &[
                        &self.deployment.as_str(),
                        &self.tenant.as_str(),
                        &auth.actor().as_str(),
                        &decoded_cursor,
                        &limit,
                    ],
                ),
            )
            .await?;

            let mut confirmed_cache: BTreeMap<Uuid, bool> = BTreeMap::new();
            let mut entries = Vec::with_capacity(rows.len());

            for row in rows {
                let model_id: String = row.try_get("model_id").map_err(|_| Error::Unavailable)?;
                let connection_id: Uuid = row
                    .try_get("connection_id")
                    .map_err(|_| Error::Unavailable)?;
                let model: String = row.try_get("model").map_err(|_| Error::Unavailable)?;
                let protocol_raw: String =
                    row.try_get("protocol").map_err(|_| Error::Unavailable)?;
                let protocol =
                    SdkGatewayModelProtocol::parse(&protocol_raw).ok_or(Error::Unavailable)?;
                let name: String = row.try_get("name").map_err(|_| Error::Unavailable)?;
                let image_input: Option<bool> =
                    row.try_get("image_input").map_err(|_| Error::Unavailable)?;
                let free_pool_eligible: Option<bool> = row
                    .try_get("free_pool_eligible")
                    .map_err(|_| Error::Unavailable)?;
                let thinking_levels: Option<Vec<String>> = row
                    .try_get("thinking_levels")
                    .map_err(|_| Error::Unavailable)?;
                let vendor_provider: Option<String> = row
                    .try_get("vendor_provider")
                    .map_err(|_| Error::Unavailable)?;
                let catalog_revision: i64 = row
                    .try_get("catalog_revision")
                    .map_err(|_| Error::Unavailable)?;
                let retired: bool = row.try_get("retired").map_err(|_| Error::Unavailable)?;
                let connection_revision: i64 = row
                    .try_get("connection_revision")
                    .map_err(|_| Error::Unavailable)?;
                let conn_enabled: bool = row
                    .try_get("conn_enabled")
                    .map_err(|_| Error::Unavailable)?;
                let conn_state: String =
                    row.try_get("conn_state").map_err(|_| Error::Unavailable)?;
                let conn_auth_generation: i64 = row
                    .try_get("conn_auth_generation")
                    .map_err(|_| Error::Unavailable)?;
                let conn_issuer: String =
                    row.try_get("conn_issuer").map_err(|_| Error::Unavailable)?;

                let connection_id_str = connection_id.to_string();
                let sdk_secret_confirmed =
                    if let Some(&cached) = confirmed_cache.get(&connection_id) {
                        cached
                    } else {
                        let confirmed = match require_confirmed_before(
                            &*tx,
                            RequirementSource {
                                cohort: admission.restore_cohort(),
                                kind: RequirementKind::SdkSecret,
                                source_ref: &connection_id_str,
                            },
                            deadline.min(admission.deadline()),
                        )
                        .await
                        {
                            Ok(()) => true,
                            Err(RestoreReconfirmationError::NotConfirmed) => false,
                            Err(_) => return Err(Error::Unavailable),
                        };
                        confirmed_cache.insert(connection_id, confirmed);
                        confirmed
                    };

                let conn_operable = conn_enabled
                    && conn_state == "ready"
                    && conn_auth_generation == current_actor_gen
                    && conn_issuer == self.origin
                    && sdk_secret_confirmed;
                let entry = SdkGatewayModelCatalogEntry {
                    source: ModelConnectionSource::SdkGateway,
                    connection_id: connection_id_str,
                    connection_revision,
                    model_id,
                    catalog_revision,
                    name,
                    protocol,
                    model,
                    image_input,
                    enabled: conn_operable && !retired,
                    free_pool_eligible,
                    supported_thinking_efforts: parse_sdk_thinking_efforts(
                        thinking_levels.as_deref(),
                    ),
                    default_thinking_effort: None,
                    vendor_brand: vendor_provider
                        .as_deref()
                        .and_then(ModelVendorBrand::from_provider_hint),
                };
                if !entry.is_valid() {
                    return Err(Error::Unavailable);
                }
                entries.push(entry);
            }

            let next_cursor = if entries.len() > SDK_GATEWAY_MODEL_CATALOG_PAGE_SIZE {
                entries.truncate(SDK_GATEWAY_MODEL_CATALOG_PAGE_SIZE);
                Some(encode_sdk_gateway_catalog_cursor(
                    &entries[SDK_GATEWAY_MODEL_CATALOG_PAGE_SIZE - 1].model_id,
                ))
            } else {
                None
            };
            let page = SdkGatewayModelCatalogPage {
                models: entries,
                next_cursor,
            };
            if !page.is_valid() {
                return Err(Error::Unavailable);
            }
            Ok(page)
        }
        .await;

        let current = admission
            .verify_current_before(deadline)
            .map_err(|_| Error::Unavailable);
        let rollback = bounded(deadline, tx.rollback()).await;
        let page = result?;
        current?;
        rollback?;
        Ok(page)
    }

    async fn get_quota_summary(
        &self,
        auth: &AuthContext,
        input: &GetSdkGatewayQuotaSummary,
    ) -> Result<SdkGatewayQuotaSummaryResponse, Error> {
        let expected_actor_gen = self.check_auth_scope(auth)?;
        if !input.is_valid() {
            return Err(Error::InvalidInput {
                field: "connection_id",
            });
        }
        let connection_id =
            Uuid::parse_str(&input.connection_id).map_err(|_| Error::InvalidInput {
                field: "connection_id",
            })?;

        let started = Instant::now();
        let preflight_deadline = started + DB_PHASE_BUDGET;
        let Some(observed_revision) = self
            .observe_operable_connection_revision(
                auth,
                expected_actor_gen,
                connection_id,
                preflight_deadline,
            )
            .await?
        else {
            return Err(Error::NotVisible);
        };

        let op_deadline = started + REFRESH_OPERATION_BUDGET;
        let summary = match self
            .fetch_gateway_quota_summary(auth, connection_id, observed_revision, op_deadline)
            .await
        {
            Ok(summary) => summary,
            Err((failure, outcomes)) => {
                let recheck_deadline = Instant::now() + DB_PHASE_BUDGET;
                let target = RefreshTarget {
                    auth,
                    expected_actor_gen,
                    connection_id,
                    expected_revision: observed_revision,
                };
                return match self
                    .observe_connection_read_only(target, recheck_deadline)
                    .await?
                {
                    ConnectionCheck::OperableAtExpectedRevision { .. } => {
                        Err(classify_post_recheck_failure(failure, &outcomes))
                    }
                    ConnectionCheck::Inoperable | ConnectionCheck::RevisionMismatch => {
                        Err(Error::Conflict)
                    }
                };
            }
        };

        let response = project_quota_summary(connection_id, summary);
        if !response.is_valid() {
            return Err(Error::Unavailable);
        }
        Ok(response)
    }

    async fn set_window_continue_preference(
        &self,
        auth: &AuthContext,
        input: &SetSdkGatewayWindowContinuePreferenceRequest,
    ) -> Result<SdkGatewayWindowContinuePreferenceResponse, Error> {
        let expected_actor_gen = self.check_auth_scope(auth)?;
        if !input.is_valid() {
            return Err(Error::InvalidInput {
                field: "connection_id",
            });
        }
        let connection_id =
            Uuid::parse_str(&input.connection_id).map_err(|_| Error::InvalidInput {
                field: "connection_id",
            })?;

        let started = Instant::now();
        let preflight_deadline = started + DB_PHASE_BUDGET;
        let Some(observed_revision) = self
            .observe_operable_connection_revision(
                auth,
                expected_actor_gen,
                connection_id,
                preflight_deadline,
            )
            .await?
        else {
            return Err(Error::NotVisible);
        };

        let op_deadline = started + REFRESH_OPERATION_BUDGET;
        let enabled = match self
            .post_window_continue_preference(
                auth,
                connection_id,
                observed_revision,
                input.enabled,
                op_deadline,
            )
            .await
        {
            Ok(enabled) => enabled,
            Err((failure, outcomes)) => {
                let recheck_deadline = Instant::now() + DB_PHASE_BUDGET;
                let target = RefreshTarget {
                    auth,
                    expected_actor_gen,
                    connection_id,
                    expected_revision: observed_revision,
                };
                return match self
                    .observe_connection_read_only(target, recheck_deadline)
                    .await?
                {
                    ConnectionCheck::OperableAtExpectedRevision { .. } => {
                        Err(classify_window_continue_pref_failure(failure, &outcomes))
                    }
                    ConnectionCheck::Inoperable | ConnectionCheck::RevisionMismatch => {
                        Err(Error::Conflict)
                    }
                };
            }
        };

        let response = SdkGatewayWindowContinuePreferenceResponse {
            connection_id: connection_id.to_string(),
            enabled,
        };
        if !response.is_valid() {
            return Err(Error::Unavailable);
        }
        Ok(response)
    }
}

fn build_window_continue_pref_body(enabled: bool) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(&serde_json::json!({
        "enabled": enabled,
        "source": WINDOW_CONTINUE_PREF_SOURCE,
    }))
}

fn parse_window_continue_pref_response(raw: &[u8]) -> Result<bool, ()> {
    #[derive(serde::Deserialize)]
    struct PrefData {
        enabled: bool,
    }
    #[derive(serde::Deserialize)]
    struct Envelope {
        code: i64,
        data: PrefData,
    }
    let envelope: Envelope = serde_json::from_slice(raw).map_err(|_| ())?;
    if envelope.code != 0 {
        return Err(());
    }
    Ok(envelope.data.enabled)
}

fn classify_window_continue_pref_failure(
    failure: FetchFailure,
    outcomes: &RefreshOutcomes,
) -> Error {
    classify_window_continue_pref_snapshots(failure, &outcomes.snapshots())
}

fn classify_window_continue_pref_snapshots(
    failure: FetchFailure,
    snapshots: &[(Option<GatewayRequestDescriptor>, GatewayAttemptSnapshot)],
) -> Error {
    match failure {
        FetchFailure::AuthoritySetup => Error::Unavailable,
        FetchFailure::InventoryViolation => Error::VendorFailure,
        FetchFailure::SdkCall => {
            // Inspect the final attempt directly so a trailing pre-framing `(None, unsent)`
            // timeout/rejection never falls back to an earlier 401 POST snapshot.
            let Some((Some(desc), snap)) = snapshots.last() else {
                return Error::Unavailable;
            };
            if desc.kind() != GatewayRequestKind::WindowContinuePreference
                || !snap.may_have_sent()
                || (!snap.permit_released()
                    && snap.failure() == Some(GatewayFailure::CleanupUnknown))
            {
                return Error::Unavailable;
            }
            Error::VendorFailure
        }
    }
}

fn project_quota_summary(
    connection_id: Uuid,
    summary: acosmi::QuotaSummary,
) -> SdkGatewayQuotaSummaryResponse {
    // Strictly project only the closed R492 display DTO fields; never expose paidTotalEtu,
    // freeBuckets, paidBuckets, nextFreeExpiresAt, or nextPaidExpiresAt.
    SdkGatewayQuotaSummaryResponse {
        schema_version: SDK_GATEWAY_QUOTA_SUMMARY_SCHEMA_VERSION,
        connection_id: connection_id.to_string(),
        free_total_etu: summary.free_total_etu,
        credit_unit: summary.credit_unit,
        subscription_pool: summary
            .subscription_pool
            .map(|pool| SdkGatewaySubscriptionPool {
                quota: pool.quota,
                used: pool.used,
                remaining: pool.remaining,
                expires_at: pool.expires_at,
                unit: pool.unit,
                booster_remaining: pool.booster_remaining,
                booster_count: pool.booster_count,
                booster_next_expires_at: pool.booster_next_expires_at,
            }),
        free_pool: summary.free_pool.map(|pool| SdkGatewayFreePool {
            quota: pool.quota,
            used: pool.used,
            remaining: pool.remaining,
            expires_at: pool.expires_at,
            unit: pool.unit,
            eligible_models: pool.eligible_models,
        }),
        window_limits: summary.window_limits.map(|limits| {
            limits
                .into_iter()
                .map(|limit| SdkGatewayWindowLimit {
                    kind: limit.kind,
                    limit_credits: limit.limit_credits,
                    used_credits: limit.used_credits,
                    reset_at: limit.reset_at,
                    overridable: limit.overridable,
                    five_hour_soft_continuing: limit.five_hour_soft_continuing,
                    inflight_held_credits: limit.inflight_held_credits,
                })
                .collect()
        }),
        window_five_hour_continue_enabled: summary.window_five_hour_continue_enabled,
    }
}

fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 512
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

async fn bounded_pool(
    pool: &DatabasePool,
    deadline: Instant,
) -> Result<crate::db::pool::PooledClient, Error> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or(Error::Unavailable)?;
    tokio::time::timeout(remaining, pool.get())
        .await
        .map_err(|_| Error::Unavailable)?
        .map_err(|_| Error::Unavailable)
}

async fn bounded<T, E, F>(deadline: Instant, future: F) -> Result<T, Error>
where
    F: Future<Output = Result<T, E>>,
{
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or(Error::Unavailable)?;
    tokio::time::timeout(remaining, future)
        .await
        .map_err(|_| Error::Unavailable)?
        .map_err(|_| Error::Unavailable)
}

async fn set_local_timeouts(tx: &Transaction<'_>, deadline: Instant) -> Result<(), Error> {
    let ms = deadline
        .checked_duration_since(Instant::now())
        .map(|left| left.as_millis().min(5_000))
        .filter(|ms| *ms > 0)
        .ok_or(Error::Unavailable)?;
    bounded(
        deadline,
        tx.batch_execute(&format!(
            "SET LOCAL statement_timeout = '{ms}ms'; SET LOCAL lock_timeout = '{ms}ms'"
        )),
    )
    .await
}

#[cfg(all(test, feature = "desktop-local", target_os = "macos"))]
mod tests {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use openmybot_contracts::auth::{AuthContextBuilder, AuthGeneration};
    use openmybot_contracts::ids::ActorId;
    use openmybot_domain::vault::{
        KeyVersion, SecretBytes, SecretKind, SecretPrincipal, ServiceId, WrappingKey,
    };

    use super::*;
    use crate::net::safe_http::{DnsResolver, DnsUnavailable, EgressPolicy, SafeDialer};
    use crate::vault::CredentialRecordVault;

    struct CountingDns(AtomicUsize);

    #[async_trait]
    impl DnsResolver for CountingDns {
        async fn resolve(
            &self,
            _host: &str,
            _port: u16,
        ) -> Result<Vec<SocketAddr>, DnsUnavailable> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(DnsUnavailable)
        }
    }

    #[tokio::test]
    #[ignore = "requires isolated PostgreSQL 17.11; explicit include-ignored only"]
    async fn t046_32_unconfirmed_sdk_secret_refuses_catalog_refresh_as_404_and_marks_list_disabled()
    {
        use crate::recovery_control::tests::restore_current::RestoreCurrentFixture;

        let restored = RestoreCurrentFixture::publish(
            "ALTER DATABASE openmybot SET TimeZone = 'UTC';",
            async |_| {},
        )
        .await;
        let (pool, dep, ten) = (
            restored.pool.clone(),
            DeploymentId::new("dep"),
            TenantId::new("ten"),
        );
        let origin = "https://restored-catalog.example.test";
        let vault = CredentialRecordVault::single_key(
            ten.clone(),
            KeyVersion::new(1),
            WrappingKey::from_bytes(vec![0x79; 32]).unwrap(),
        );
        let conn_id = Uuid::now_v7();
        let secret_id = Uuid::now_v7();
        let model_id = format!("sdk_gateway:{conn_id}:claude-sonnet-4");
        let ciphertext = vault
            .seal(
                &secret_id,
                SecretKind::Model,
                SecretPrincipal::Actor(ActorId::new("alice")),
                SecretPrincipal::Service(ServiceId::new(conn_id.to_string())),
                &SecretBytes::new(b"{}".to_vec()),
            )
            .unwrap();
        {
            let mut db = pool.get().await.unwrap();
            let tx = db.transaction().await.unwrap();
            tx.batch_execute(
                "INSERT INTO public.users(id,email,auth_generation) VALUES('alice','restored-alice@example.test',7);
                 INSERT INTO public.user_roles(user_id,role) VALUES('alice','user');",
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO public.sdk_gateway_connections(
                    id,deployment_id,tenant_id,owner_user_id,name,issuer,client_id,account_id,
                    organization_id,auth_contract_version,error_contract_version,enabled,revision,
                    credential_generation,auth_generation,state,current_secret_id,pending_operation_id,
                    created_at,updated_at,deleted_at
                 ) VALUES ($1,'dep','ten','alice','Restored SDK',$2,'client-1','acct-1','org-1',
                           2,1,true,1,1,7,'ready',$3,NULL,clock_timestamp(),clock_timestamp(),NULL)",
                &[&conn_id, &origin, &secret_id],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO public.sdk_gateway_secrets(
                    id,connection_id,deployment_id,tenant_id,owner_user_id,credential_generation,
                    encrypted_value,created_at,retired_at
                 ) VALUES ($1,$2,'dep','ten','alice',1,$3,clock_timestamp(),NULL)",
                &[&secret_id, &conn_id, &ciphertext],
            )
            .await
            .unwrap();
            tx.execute(
                "INSERT INTO public.sdk_gateway_model_catalogs(
                    model_id,connection_id,deployment_id,tenant_id,owner_user_id,model,protocol,
                    name,image_input,request_betas,catalog_revision,retired,refreshed_at,
                    created_at,updated_at
                 ) VALUES ($1,$2,'dep','ten','alice','claude-sonnet-4','anthropic_messages',
                           'Claude Sonnet 4',NULL,'',1,false,clock_timestamp(),clock_timestamp(),clock_timestamp())",
                &[&model_id, &conn_id],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }

        let dns = Arc::new(CountingDns(AtomicUsize::new(0)));
        let dialer = SafeDialer::with_resolver(EgressPolicy::default(), dns.clone());
        let accounts = Arc::new(
            PostgresGatewayAccounts::new(
                pool.clone(),
                vault,
                dep.clone(),
                ten.clone(),
                SecretBytes::new(vec![0x7a; 32]),
                dialer,
                origin,
                restored.read_gate(),
            )
            .unwrap(),
        );
        let catalog = PostgresSdkGatewayModelCatalog::new(
            pool.clone(),
            dep.clone(),
            ten.clone(),
            accounts,
            origin,
            restored.read_gate(),
        )
        .unwrap();
        let auth = AuthContextBuilder::from_verified_session(
            dep,
            ten,
            ActorId::new("alice"),
            AuthGeneration::new(7),
            false,
        )
        .with_roles([Role::User])
        .build();

        // Bind unconfirmed sdk_secret requirement in restored cohort.
        let requirement = crate::restore_reconfirmation::tests::bound_requirement(
            &restored,
            "sdk_secret",
            &conn_id.to_string(),
        )
        .await;

        // Refresh and quota-summary both refuse with 404 NotVisible and zero outbound DNS!
        assert_eq!(
            catalog
                .refresh(
                    &auth,
                    &RefreshSdkGatewayModelCatalog {
                        connection_id: conn_id.to_string(),
                        expected_connection_revision: 99,
                    },
                )
                .await,
            Err(Error::NotVisible)
        );
        assert_eq!(
            catalog
                .get_quota_summary(
                    &auth,
                    &GetSdkGatewayQuotaSummary {
                        connection_id: conn_id.to_string(),
                    },
                )
                .await,
            Err(Error::NotVisible)
        );
        assert_eq!(dns.0.load(Ordering::SeqCst), 0);

        // List still returns the row, with `enabled = false`!
        let unconfirmed_page = catalog
            .list(&auth, &SdkGatewayModelCatalogPageRequest { cursor: None })
            .await
            .unwrap();
        assert_eq!(unconfirmed_page.models.len(), 1);
        assert!(!unconfirmed_page.models[0].enabled);

        // Positive control: confirming sdk_secret restores `enabled = true` on `list`.
        restored.confirm(requirement, "alice", "fresh_actor").await;
        let confirmed_page = catalog
            .list(&auth, &SdkGatewayModelCatalogPageRequest { cursor: None })
            .await
            .unwrap();
        assert_eq!(confirmed_page.models.len(), 1);
        assert!(confirmed_page.models[0].enabled);
    }
}

#[cfg(test)]
mod singleflight_tests {
    use super::*;

    #[tokio::test]
    async fn r495_refresh_singleflight_isolates_six_tuple_and_releases_on_drop() {
        let conn_a = Uuid::now_v7();
        let conn_b = Uuid::now_v7();
        let base = RefreshFlightKey {
            deployment: "dep-1".to_owned(),
            tenant: "ten-1".to_owned(),
            actor: "alice".to_owned(),
            connection_id: conn_a,
            expected_revision: 1,
            credential_generation: 1,
        };
        // Every dimension of the 6-tuple must produce a distinct flight key.
        let variants = [
            RefreshFlightKey {
                deployment: "dep-2".to_owned(),
                ..base.clone()
            },
            RefreshFlightKey {
                tenant: "ten-2".to_owned(),
                ..base.clone()
            },
            RefreshFlightKey {
                actor: "bob".to_owned(),
                ..base.clone()
            },
            RefreshFlightKey {
                connection_id: conn_b,
                ..base.clone()
            },
            RefreshFlightKey {
                expected_revision: 2,
                ..base.clone()
            },
            RefreshFlightKey {
                credential_generation: 2,
                ..base.clone()
            },
        ];
        for variant in variants {
            assert_ne!(base, variant);
        }

        // Case 1: Dropping RefreshFlightGuard BEFORE follower enables notification (exact leader
        // cancel/panic lost-wakeup race window) MUST resolve immediately without waiting 35s!
        let map = Mutex::new(HashMap::<RefreshFlightKey, Arc<RefreshFlight>>::new());
        let flight = Arc::new(RefreshFlight {
            result: Mutex::new(None),
            finished: AtomicBool::new(false),
            done: Notify::new(),
        });
        map.lock()
            .unwrap()
            .insert(base.clone(), Arc::clone(&flight));
        {
            let _guard = RefreshFlightGuard {
                map: &map,
                key: base.clone(),
                flight: Arc::clone(&flight),
            };
            assert!(map.lock().unwrap().contains_key(&base));
            // Drop guard BEFORE follower calls `wait_for_refresh_flight` (and without storing result).
        }
        assert!(!map.lock().unwrap().contains_key(&base));
        assert!(flight.finished.load(Ordering::Acquire));
        let started = Instant::now();
        let outcome = wait_for_refresh_flight(&flight, started + Duration::from_secs(35)).await;
        assert_eq!(outcome, Err(Error::Unavailable));
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "follower must never hang after leader cancel/drop"
        );

        // Case 2: Concurrent leader & follower on identical 6-tuple execute upstream fetch once;
        // different credential_generation executes independently.
        let upstream_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let map = Arc::new(Mutex::new(
            HashMap::<RefreshFlightKey, Arc<RefreshFlight>>::new(),
        ));
        let run_coalesced = |key: RefreshFlightKey,
                             map: Arc<Mutex<HashMap<RefreshFlightKey, Arc<RefreshFlight>>>>,
                             calls: Arc<std::sync::atomic::AtomicUsize>,
                             gate: Arc<Notify>| async move {
            let (flight, is_leader) = {
                let mut guard = map.lock().unwrap();
                if let Some(existing) = guard.get(&key) {
                    (Arc::clone(existing), false)
                } else {
                    let created = Arc::new(RefreshFlight {
                        result: Mutex::new(None),
                        finished: AtomicBool::new(false),
                        done: Notify::new(),
                    });
                    guard.insert(key.clone(), Arc::clone(&created));
                    (created, true)
                }
            };
            if !is_leader {
                return wait_for_refresh_flight(&flight, Instant::now() + Duration::from_secs(5))
                    .await;
            }
            let _guard = RefreshFlightGuard {
                map: &map,
                key,
                flight: Arc::clone(&flight),
            };
            calls.fetch_add(1, Ordering::SeqCst);
            gate.notified().await;
            let receipt = SdkGatewayModelCatalogRefresh {
                connection_id: conn_a.to_string(),
                connection_revision: 1,
                total: 3,
                added: 3,
                changed: 0,
                retired: 0,
                rejected: 0,
            };
            *flight.result.lock().unwrap() = Some(Ok(receipt.clone()));
            Ok(receipt)
        };

        let gate_gen1 = Arc::new(Notify::new());
        let f1 = tokio::spawn(run_coalesced(
            base.clone(),
            Arc::clone(&map),
            Arc::clone(&upstream_calls),
            Arc::clone(&gate_gen1),
        ));
        tokio::task::yield_now().await;
        let f2 = tokio::spawn(run_coalesced(
            base.clone(),
            Arc::clone(&map),
            Arc::clone(&upstream_calls),
            Arc::clone(&gate_gen1),
        ));
        // Different credential_generation must NOT coalesce with gen 1!
        let gen2_key = RefreshFlightKey {
            credential_generation: 2,
            ..base.clone()
        };
        let gate_gen2 = Arc::new(Notify::new());
        let f3 = tokio::spawn(run_coalesced(
            gen2_key,
            Arc::clone(&map),
            Arc::clone(&upstream_calls),
            Arc::clone(&gate_gen2),
        ));
        tokio::time::sleep(Duration::from_millis(20)).await;
        gate_gen1.notify_waiters();
        gate_gen2.notify_waiters();
        let (r1, r2, r3) = tokio::join!(f1, f2, f3);
        assert_eq!(r1.unwrap().unwrap().total, 3);
        assert_eq!(r2.unwrap().unwrap().total, 3);
        assert_eq!(r3.unwrap().unwrap().total, 3);
        assert_eq!(upstream_calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn classify_window_continue_pref_checks_only_final_pref_snapshot() {
        assert_eq!(
            classify_window_continue_pref_failure(
                FetchFailure::AuthoritySetup,
                &RefreshOutcomes::default(),
            ),
            Error::Unavailable
        );
        assert_eq!(
            classify_window_continue_pref_failure(
                FetchFailure::SdkCall,
                &RefreshOutcomes::default(),
            ),
            Error::Unavailable
        );

        let desc_pref = GatewayRequestDescriptor::new_for_test(
            GatewayRequestKind::WindowContinuePreference,
            false,
        );
        let desc_meta =
            GatewayRequestDescriptor::new_for_test(GatewayRequestKind::OAuthDiscovery, false);
        let desc_token =
            GatewayRequestDescriptor::new_for_test(GatewayRequestKind::OAuthToken, false);

        // Post-refresh final 401 or 403 after authority succeeded and permit released -> VendorFailure.
        let snap_for = |status: u16| {
            crate::gateway_transport::snapshot_for_test(true, Some(status), true, None)
        };
        for final_status in [401, 403, 500] {
            let outcomes = vec![
                (Some(desc_pref), snap_for(401)),
                (Some(desc_meta), snap_for(200)),
                (Some(desc_meta), snap_for(200)),
                (Some(desc_token), snap_for(200)),
                (Some(desc_pref), snap_for(final_status)),
            ];
            assert_eq!(
                classify_window_continue_pref_snapshots(FetchFailure::SdkCall, &outcomes),
                Error::VendorFailure
            );
        }

        // Trailing pre-framing `(None, unsent)` after a 401 retry must NOT fall back to the 1st 401 -> Unavailable.
        let unsent = crate::gateway_transport::snapshot_for_test(false, None, true, None);
        let outcomes_preframe = vec![
            (Some(desc_pref), snap_for(401)),
            (Some(desc_token), snap_for(200)),
            (None, unsent),
        ];
        assert_eq!(
            classify_window_continue_pref_snapshots(FetchFailure::SdkCall, &outcomes_preframe),
            Error::Unavailable
        );

        // Unsent or CleanupUnknown -> Unavailable.
        assert_eq!(
            classify_window_continue_pref_snapshots(
                FetchFailure::SdkCall,
                &[(Some(desc_pref), unsent)],
            ),
            Error::Unavailable
        );
        assert_eq!(
            classify_window_continue_pref_snapshots(
                FetchFailure::SdkCall,
                &[(
                    Some(desc_pref),
                    crate::gateway_transport::snapshot_for_test(
                        true,
                        None,
                        false,
                        Some(GatewayFailure::CleanupUnknown),
                    ),
                )],
            ),
            Error::Unavailable
        );
    }

    #[test]
    fn window_continue_pref_body_and_response_envelope_are_strict() {
        for enabled in [true, false] {
            let body: serde_json::Value =
                serde_json::from_slice(&build_window_continue_pref_body(enabled).unwrap()).unwrap();
            assert_eq!(
                body,
                serde_json::json!({ "enabled": enabled, "source": "wrokbot-gui" })
            );
        }
        assert_eq!(
            parse_window_continue_pref_response(br#"{"code":0,"data":{"enabled":true}}"#),
            Ok(true)
        );
        assert_eq!(
            parse_window_continue_pref_response(
                br#"{"code":0,"message":"ok","data":{"enabled":false}}"#
            ),
            Ok(false)
        );
        for bad in [
            br#"{"code":1,"data":{"enabled":true}}"#.as_slice(),
            br#"{"code":0,"data":{}}"#.as_slice(),
            br#"{"code":0,"data":{"enabled":"true"}}"#.as_slice(),
            br#"{"data":{"enabled":true}}"#.as_slice(),
        ] {
            assert_eq!(parse_window_continue_pref_response(bad), Err(()));
        }
    }

    #[test]
    fn normalize_gateway_items_and_parse_thinking_efforts_preserve_tri_state_and_bounds() {
        let conn = Uuid::from_u128(0x0196_ea23_0000_7000_8000_0000_0000_0001);
        let mk = |id: &str, provider: &str, levels: Option<Vec<&str>>| acosmi::ManagedModel {
            id: id.to_owned(),
            name: id.to_owned(),
            provider: provider.to_owned(),
            model_id: id.to_owned(),
            is_enabled: true,
            thinking_levels: levels.map(|v| v.into_iter().map(str::to_owned).collect()),
            ..Default::default()
        };
        let (items, rejected) = normalize_gateway_items(
            conn,
            vec![
                mk("m-none", "anthropic", None),
                mk("m-empty", "openai", Some(vec![])),
                mk(
                    "m-dedup",
                    " DashScope ",
                    Some(vec!["low", "high", "low", "future_level", "max"]),
                ),
                mk("m-long-prov", &"p".repeat(65), Some(vec!["medium"])),
                mk(
                    "m-too-many",
                    "openai",
                    Some(vec!["1", "2", "3", "4", "5", "6", "7", "8", "9"]),
                ),
                mk("m-ctrl", "openai", Some(vec!["hi\n"])),
                mk("m-ws", "openai", Some(vec![" high"])),
                mk("m-empty-item", "openai", Some(vec![""])),
            ],
        )
        .unwrap();
        assert_eq!(rejected, 4);
        assert_eq!(items.len(), 4);
        assert_eq!(items[0].thinking_levels, None);
        assert_eq!(
            parse_sdk_thinking_efforts(items[0].thinking_levels.as_deref()),
            None
        );
        assert_eq!(items[1].thinking_levels, Some(vec![]));
        assert_eq!(
            parse_sdk_thinking_efforts(items[1].thinking_levels.as_deref()),
            Some(vec![])
        );
        assert_eq!(
            items[2].thinking_levels,
            Some(vec![
                "low".to_owned(),
                "high".to_owned(),
                "future_level".to_owned(),
                "max".to_owned(),
            ])
        );
        assert_eq!(
            parse_sdk_thinking_efforts(items[2].thinking_levels.as_deref()),
            Some(vec![
                ThinkingEffort::Low,
                ThinkingEffort::High,
                ThinkingEffort::Max,
            ])
        );
        assert_eq!(items[2].vendor_provider.as_deref(), Some("DashScope"));
        assert_eq!(items[3].vendor_provider, None);
    }
}
