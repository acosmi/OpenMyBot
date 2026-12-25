//! Shared PostgreSQL strict-authority primitives for SDK Gateway and Account Bridge
//! (`spec revision R486`).
//!
//! Centralizes the bounded 8-permit detached session pool, per-connection advisory lock hashing
//! with domain separation, compile-time parameterized rotation/secret/operation SQL transitions,
//! and `configuration.changed` audit emission.

use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use deadpool_postgres::ClientWrapper;
use openmybot_contracts::auth::{AuthContext, Role};
use openmybot_contracts::ids::{DeploymentId, TenantId};
use openmybot_domain::audit::{
    event::{AuditEvent, AuditEventType},
    hash::Sha256Digest,
    payload::{AuditFact, AuditIdentifier, AuditLabel, AuditPayload},
};
use openmybot_domain::vault::{SecretPrincipal, ServiceId};
use time::OffsetDateTime;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use tokio_postgres::{Row, types::ToSql};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::db::pool::DatabasePool as Pool;
use crate::repo::audit::{append_event_in_transaction, next_event_coordinates};

const SQL_TIMEOUT: Duration = Duration::from_secs(5);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(1);

/// Domain separator for SDK Gateway per-connection advisory locks (unchanged from R367).
pub(crate) const SDK_GATEWAY_LOCK_DOMAIN: &[u8] = b"wrokbot-sdk-token-lock-v1";
/// Domain separator for Account Bridge per-connection advisory locks (`spec revision R486`).
pub(crate) const ACCOUNT_BRIDGE_LOCK_DOMAIN: &[u8] = b"wrokbot-account-bridge-token-lock-v1";

static SESSION_PERMITS: OnceLock<Arc<Semaphore>> = OnceLock::new();

fn permits() -> Arc<Semaphore> {
    SESSION_PERMITS
        .get_or_init(|| Arc::new(Semaphore::new(8)))
        .clone()
}

/// Closed, payload-free errors produced by shared strict-authority store primitives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum StrictStoreError {
    #[error("strict_store_not_visible")]
    NotVisible,
    #[error("strict_store_conflict")]
    Conflict,
    #[error("strict_store_unavailable")]
    Unavailable,
    #[error("strict_store_cancelled")]
    Cancelled,
    #[error("strict_store_timeout")]
    Timeout,
    #[error("strict_store_reconciliation_required")]
    ReconciliationRequired,
    #[error("strict_store_corrupt")]
    Corrupt,
}

/// Compile-time fixed table and audit target coordinates for one strict-authority family.
#[derive(Clone, Copy, Debug)]
pub(crate) struct AuthorityTableNames {
    pub(crate) connections: &'static str,
    pub(crate) secrets: &'static str,
    pub(crate) operations: &'static str,
    pub(crate) audit_target_kind: &'static str,
}

pub(crate) const SDK_GATEWAY_TABLES: AuthorityTableNames = AuthorityTableNames {
    connections: "public.sdk_gateway_connections",
    secrets: "public.sdk_gateway_secrets",
    operations: "public.sdk_gateway_operations",
    audit_target_kind: "sdk_gateway_connection",
};

pub(crate) const ACCOUNT_BRIDGE_TABLES: AuthorityTableNames = AuthorityTableNames {
    connections: "public.account_bridge_connections",
    secrets: "public.account_bridge_secrets",
    operations: "public.account_bridge_operations",
    audit_target_kind: "account_bridge_connection",
};

/// Shared ownership and concurrency-control coordinates for one connection row.
#[derive(Clone, Copy)]
pub(crate) struct AuthorityRowScope<'a> {
    pub(crate) auth: &'a AuthContext,
    pub(crate) deployment: &'a DeploymentId,
    pub(crate) tenant: &'a TenantId,
    pub(crate) connection_id: Uuid,
    pub(crate) expected_revision: i64,
    pub(crate) auth_generation: i64,
}

/// Decoded operation row shared by `sdk_gateway_operations` and `account_bridge_operations`.
pub(crate) struct OperationRow {
    pub(crate) id: Uuid,
    pub(crate) from_generation: i64,
    pub(crate) to_generation: i64,
    pub(crate) state: String,
    pub(crate) candidate_secret_id: Option<Uuid>,
    pub(crate) token_admitted_at: Option<OffsetDateTime>,
}

/// Bounded JSON byte counter refusing envelopes exceeding `max_bytes` before allocation.
pub(crate) struct BoundedCountWriter {
    pub(crate) bytes: usize,
    pub(crate) max_bytes: usize,
}

impl BoundedCountWriter {
    pub(crate) const fn new(max_bytes: usize) -> Self {
        Self {
            bytes: 0,
            max_bytes,
        }
    }
}

impl Write for BoundedCountWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes = self
            .bytes
            .checked_add(buf.len())
            .filter(|value| *value <= self.max_bytes)
            .ok_or_else(|| io::Error::other("bounded token envelope"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Compute a domain-separated PostgreSQL session advisory-lock key for one connection ID.
pub(crate) fn advisory_key(domain: &[u8], connection: Uuid) -> i64 {
    let mut bytes = Vec::with_capacity(domain.len() + 16);
    bytes.extend_from_slice(domain);
    bytes.extend_from_slice(connection.as_bytes());
    let digest = Sha256Digest::of(&bytes);
    i64::from_be_bytes(
        digest.as_bytes()[..8]
            .try_into()
            .expect("eight digest bytes"),
    )
}

/// Vault consumer principal for one model/bridge connection (`SecretPrincipal::Service(<uuid>)`).
pub(crate) fn vault_service_principal(connection_id: Uuid) -> SecretPrincipal {
    SecretPrincipal::Service(ServiceId::new(connection_id.to_string()))
}

/// Borrow one permit from the shared eight-session authority semaphore.
pub(crate) async fn acquire_session_permit(
    cancel: &CancellationToken,
    acquisition_deadline: Instant,
) -> Result<OwnedSemaphorePermit, StrictStoreError> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(StrictStoreError::Cancelled),
        () = tokio::time::sleep_until(acquisition_deadline) => Err(StrictStoreError::Timeout),
        permit = permits().acquire_owned() => permit.map_err(|_| StrictStoreError::Unavailable),
    }
}

/// Dedicated PostgreSQL session detached from the pool with bounded SQL timeouts and
/// cancellation-safe background teardown.
pub(crate) struct DetachedSession {
    client: tokio::sync::Mutex<Option<ClientWrapper>>,
    permit: Mutex<Option<OwnedSemaphorePermit>>,
    in_transaction: AtomicBool,
    closing: AtomicBool,
}

impl DetachedSession {
    pub(crate) async fn acquire(
        pool: &Pool,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<Arc<Self>, StrictStoreError> {
        let sql_deadline = deadline.min(Instant::now() + SQL_TIMEOUT);
        let permit = acquire_session_permit(cancel, sql_deadline).await?;
        let pooled = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(StrictStoreError::Cancelled),
            _ = tokio::time::sleep_until(sql_deadline) => return Err(StrictStoreError::Timeout),
            client = pool.get() => client.map_err(|_| StrictStoreError::Unavailable)?,
        };
        let client = crate::db::pool::PooledClient::take(pooled);
        let session = Arc::new(Self {
            client: tokio::sync::Mutex::new(Some(client)),
            permit: Mutex::new(Some(permit)),
            in_transaction: AtomicBool::new(false),
            closing: AtomicBool::new(false),
        });
        session
            .batch_execute(
                "SET statement_timeout='5000ms';SET lock_timeout='5000ms';SET idle_in_transaction_session_timeout='15000ms'",
                cancel,
                sql_deadline,
            )
            .await?;
        Ok(session)
    }

    async fn run<T>(
        self: &Arc<Self>,
        cancel: &CancellationToken,
        deadline: Instant,
        future: impl std::future::Future<Output = Result<T, tokio_postgres::Error>>,
    ) -> Result<T, StrictStoreError> {
        if self.closing.load(Ordering::SeqCst) {
            return Err(StrictStoreError::ReconciliationRequired);
        }
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(StrictStoreError::Cancelled),
            _ = tokio::time::sleep_until(deadline.min(Instant::now() + SQL_TIMEOUT)) => Err(StrictStoreError::Timeout),
            result = future => result.map_err(|_| StrictStoreError::Unavailable),
        };
        if matches!(
            &result,
            Err(StrictStoreError::Cancelled
                | StrictStoreError::Timeout
                | StrictStoreError::Unavailable)
        ) {
            self.schedule_close();
        }
        result
    }

    pub(crate) async fn lock_client(
        self: &Arc<Self>,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<tokio::sync::MutexGuard<'_, Option<ClientWrapper>>, StrictStoreError> {
        if self.closing.load(Ordering::SeqCst) {
            return Err(StrictStoreError::ReconciliationRequired);
        }
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(StrictStoreError::Cancelled),
            _ = tokio::time::sleep_until(deadline.min(Instant::now() + SQL_TIMEOUT)) => Err(StrictStoreError::Timeout),
            guard = self.client.lock() => Ok(guard),
        };
        if matches!(
            &result,
            Err(StrictStoreError::Cancelled | StrictStoreError::Timeout)
        ) {
            self.schedule_close();
        }
        result
    }

    pub(crate) async fn batch_execute(
        self: &Arc<Self>,
        sql: &str,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<(), StrictStoreError> {
        let guard = self.lock_client(cancel, deadline).await?;
        let client = guard.as_ref().ok_or(StrictStoreError::Unavailable)?;
        self.run(cancel, deadline, client.batch_execute(sql)).await
    }

    pub(crate) async fn query_opt(
        self: &Arc<Self>,
        sql: &str,
        params: &[&(dyn ToSql + Sync)],
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<Option<Row>, StrictStoreError> {
        let guard = self.lock_client(cancel, deadline).await?;
        let client = guard.as_ref().ok_or(StrictStoreError::Unavailable)?;
        self.run(cancel, deadline, client.query_opt(sql, params))
            .await
    }

    pub(crate) async fn query(
        self: &Arc<Self>,
        sql: &str,
        params: &[&(dyn ToSql + Sync)],
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<Vec<Row>, StrictStoreError> {
        let guard = self.lock_client(cancel, deadline).await?;
        let client = guard.as_ref().ok_or(StrictStoreError::Unavailable)?;
        self.run(cancel, deadline, client.query(sql, params)).await
    }

    pub(crate) async fn begin(
        self: &Arc<Self>,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<(), StrictStoreError> {
        if self.in_transaction.swap(true, Ordering::SeqCst) {
            return Err(StrictStoreError::ReconciliationRequired);
        }
        if let Err(error) = self.batch_execute("BEGIN", cancel, deadline).await {
            self.in_transaction.store(false, Ordering::SeqCst);
            return Err(error);
        }
        Ok(())
    }

    pub(crate) async fn rollback(
        self: &Arc<Self>,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<(), StrictStoreError> {
        if !self.in_transaction.load(Ordering::SeqCst) {
            return Ok(());
        }
        let result = self.batch_execute("ROLLBACK", cancel, deadline).await;
        if result.is_ok() {
            self.in_transaction.store(false, Ordering::SeqCst);
        }
        result.map_err(|_| StrictStoreError::ReconciliationRequired)
    }

    pub(crate) async fn advisory_lock(
        self: &Arc<Self>,
        key: i64,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<(), StrictStoreError> {
        if self.closing.load(Ordering::SeqCst) {
            return Err(StrictStoreError::ReconciliationRequired);
        }
        if Instant::now() >= deadline {
            self.schedule_close();
            return Err(StrictStoreError::Timeout);
        }
        self.batch_execute(
            "SET statement_timeout = 0; SET lock_timeout = 0",
            cancel,
            deadline,
        )
        .await?;
        let guard = self.lock_client(cancel, deadline).await?;
        let Some(client) = guard.as_ref() else {
            drop(guard);
            self.schedule_close();
            return Err(StrictStoreError::Unavailable);
        };
        let params: [&(dyn ToSql + Sync); 1] = [&key];
        let wait_result = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(StrictStoreError::Cancelled),
            _ = tokio::time::sleep_until(deadline) => Err(StrictStoreError::Timeout),
            result = client.query_one("SELECT pg_advisory_lock($1)", &params) => {
                result.map(|_| ()).map_err(|_| StrictStoreError::Unavailable)
            }
        };
        drop(guard);
        if let Err(error) = wait_result {
            self.schedule_close();
            return Err(error);
        }
        if let Err(error) = self
            .batch_execute(
                "SET statement_timeout='5000ms';SET lock_timeout='5000ms'",
                cancel,
                deadline,
            )
            .await
        {
            self.schedule_close();
            return Err(error);
        }
        Ok(())
    }

    pub(crate) async fn verify_actor(
        self: &Arc<Self>,
        auth: &AuthContext,
        cancel: &CancellationToken,
        deadline: Instant,
        lock: bool,
    ) -> Result<i64, StrictStoreError> {
        if !(auth.has_role(Role::User) || auth.has_role(Role::Admin)) {
            return Err(StrictStoreError::NotVisible);
        }
        let generation = i64::try_from(auth.auth_generation().get())
            .map_err(|_| StrictStoreError::NotVisible)?;
        let suffix = if lock { " FOR SHARE OF u" } else { "" };
        let row = self
            .query_opt(
                &format!("SELECT coalesce(u.auth_generation,0) AS auth_generation FROM public.users u WHERE u.id=$1 AND coalesce(u.auth_generation,0)=$2 AND EXISTS(SELECT 1 FROM public.user_roles r WHERE r.user_id=u.id AND r.role IN ('user','admin')) AND NOT EXISTS(SELECT 1 FROM public.revoked_access a WHERE a.email=lower(u.email)){suffix}"),
                &[&auth.actor().as_str(), &generation],
                cancel,
                deadline,
            )
            .await?
            .ok_or(StrictStoreError::NotVisible)?;
        row.try_get("auth_generation")
            .map_err(|_| StrictStoreError::Corrupt)
    }

    pub(crate) fn schedule_close(self: &Arc<Self>) {
        if self.closing.swap(true, Ordering::SeqCst) {
            return;
        }
        let session = Arc::clone(self);
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let close = async {
                    let client = session.client.lock().await.take();
                    drop(client);
                    session
                        .permit
                        .lock()
                        .ok()
                        .and_then(|mut permit| permit.take());
                };
                let _ = tokio::time::timeout(CLEANUP_TIMEOUT, close).await;
            });
        }
    }
}

impl Drop for DetachedSession {
    fn drop(&mut self) {
        let client = self.client.get_mut().take();
        drop(client);
        if let Ok(mut permit) = self.permit.lock() {
            permit.take();
        }
    }
}

pub(crate) async fn bounded_operation<T, E>(
    session: &Arc<DetachedSession>,
    cancel: &CancellationToken,
    deadline: Instant,
    on_cancelled: impl FnOnce() -> E,
    on_timeout: impl FnOnce() -> E,
    should_close: impl FnOnce(&E) -> bool,
    future: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, E> {
    let result = tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(on_cancelled()),
        _ = tokio::time::sleep_until(deadline) => Err(on_timeout()),
        result = future => result,
    };
    if let Err(ref error) = result
        && should_close(error)
    {
        session.schedule_close();
    }
    result
}

pub(crate) async fn verify_actor_tx(
    tx: &deadpool_postgres::Transaction<'_>,
    auth: &AuthContext,
    auth_generation: i64,
) -> Result<(), StrictStoreError> {
    let row = tx
        .query_opt(
            "SELECT u.id FROM public.users u \
             WHERE u.id=$1 AND coalesce(u.auth_generation,0)=$2 \
               AND EXISTS(SELECT 1 FROM public.user_roles r WHERE r.user_id=u.id AND r.role IN ('user','admin')) \
               AND NOT EXISTS(SELECT 1 FROM public.revoked_access a WHERE a.email=lower(u.email)) \
             FOR SHARE OF u",
            &[&auth.actor().as_str(), &auth_generation],
        )
        .await
        .map_err(|_| StrictStoreError::Unavailable)?;
    row.map(|_| ()).ok_or(StrictStoreError::NotVisible)
}

pub(crate) async fn append_authority_audit_tx(
    tx: &tokio_postgres::Transaction<'_>,
    auth: &AuthContext,
    target_kind: &'static str,
    target_id: Uuid,
    audit_key: &[u8],
    change: &'static str,
) -> Result<(), StrictStoreError> {
    let (id, created_at) = next_event_coordinates(tx)
        .await
        .map_err(|_| StrictStoreError::Unavailable)?;
    let event = AuditEvent {
        id,
        actor: Some(auth.actor().clone()),
        event_type: AuditEventType::parse("configuration.changed")
            .ok_or(StrictStoreError::Corrupt)?,
        target_kind: AuditLabel::new(target_kind),
        target_id: Some(
            AuditIdentifier::new(target_id.to_string()).map_err(|_| StrictStoreError::Corrupt)?,
        ),
        payload: AuditPayload::from_facts(vec![AuditFact::ConfigurationChange(AuditLabel::new(
            change,
        ))])
        .map_err(|_| StrictStoreError::Corrupt)?,
        created_at,
    };
    append_event_in_transaction(tx, &event, audit_key)
        .await
        .map(|_| ())
        .map_err(|_| StrictStoreError::Unavailable)
}

pub(crate) async fn load_operation_row(
    tables: AuthorityTableNames,
    session: &Arc<DetachedSession>,
    scope: &AuthorityRowScope<'_>,
    id: Uuid,
    for_update: bool,
    cancel: &CancellationToken,
    deadline: Instant,
) -> Result<OperationRow, StrictStoreError> {
    let lock = if for_update {
        " FOR UPDATE"
    } else {
        " FOR SHARE"
    };
    let sql = format!(
        "SELECT id,from_generation,to_generation,state,candidate_secret_id,token_admitted_at \
         FROM {} WHERE id=$1 AND connection_id=$2 AND deployment_id=$3 AND tenant_id=$4 \
           AND owner_user_id=$5 AND expected_revision=$6 AND auth_generation=$7{lock}",
        tables.operations
    );
    let row = session
        .query_opt(
            &sql,
            &[
                &id,
                &scope.connection_id,
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
                &scope.expected_revision,
                &scope.auth_generation,
            ],
            cancel,
            deadline,
        )
        .await?
        .ok_or(StrictStoreError::Corrupt)?;
    decode_operation_row(&row, Some(id))
}

pub(crate) async fn load_operation_tx(
    tables: AuthorityTableNames,
    tx: &deadpool_postgres::Transaction<'_>,
    scope: &AuthorityRowScope<'_>,
    id: Uuid,
) -> Result<OperationRow, StrictStoreError> {
    let sql = format!(
        "SELECT id,from_generation,to_generation,state,candidate_secret_id,token_admitted_at \
         FROM {} WHERE id=$1 AND connection_id=$2 AND deployment_id=$3 AND tenant_id=$4 \
           AND owner_user_id=$5 AND expected_revision=$6 AND auth_generation=$7 FOR UPDATE",
        tables.operations
    );
    let row = tx
        .query_opt(
            &sql,
            &[
                &id,
                &scope.connection_id,
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
                &scope.expected_revision,
                &scope.auth_generation,
            ],
        )
        .await
        .map_err(|_| StrictStoreError::Unavailable)?
        .ok_or(StrictStoreError::Corrupt)?;
    decode_operation_row(&row, Some(id))
}

fn decode_operation_row(
    row: &Row,
    fallback_id: Option<Uuid>,
) -> Result<OperationRow, StrictStoreError> {
    let id = match fallback_id {
        Some(expected) => {
            let actual: Uuid = row.try_get("id").map_err(|_| StrictStoreError::Corrupt)?;
            if actual != expected {
                return Err(StrictStoreError::Corrupt);
            }
            actual
        }
        None => row.try_get("id").map_err(|_| StrictStoreError::Corrupt)?,
    };
    Ok(OperationRow {
        id,
        from_generation: row
            .try_get("from_generation")
            .map_err(|_| StrictStoreError::Corrupt)?,
        to_generation: row
            .try_get("to_generation")
            .map_err(|_| StrictStoreError::Corrupt)?,
        state: row
            .try_get("state")
            .map_err(|_| StrictStoreError::Corrupt)?,
        candidate_secret_id: row
            .try_get("candidate_secret_id")
            .map_err(|_| StrictStoreError::Corrupt)?,
        token_admitted_at: row
            .try_get("token_admitted_at")
            .map_err(|_| StrictStoreError::Corrupt)?,
    })
}

pub(crate) async fn load_secret_ciphertext(
    tables: AuthorityTableNames,
    session: &Arc<DetachedSession>,
    scope: &AuthorityRowScope<'_>,
    secret_id: Uuid,
    generation: i64,
    cancel: &CancellationToken,
    deadline: Instant,
) -> Result<String, StrictStoreError> {
    let sql = format!(
        "SELECT encrypted_value FROM {} \
         WHERE id=$1 AND connection_id=$2 AND deployment_id=$3 AND tenant_id=$4 \
           AND owner_user_id=$5 AND credential_generation=$6 AND retired_at IS NULL FOR SHARE",
        tables.secrets
    );
    let row = session
        .query_opt(
            &sql,
            &[
                &secret_id,
                &scope.connection_id,
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
                &generation,
            ],
            cancel,
            deadline,
        )
        .await?
        .ok_or(StrictStoreError::Corrupt)?;
    row.try_get("encrypted_value")
        .map_err(|_| StrictStoreError::Corrupt)
}

pub(crate) async fn insert_pending_rotation_tx(
    tables: AuthorityTableNames,
    tx: &deadpool_postgres::Transaction<'_>,
    scope: &AuthorityRowScope<'_>,
    operation_id: Uuid,
    from_generation: i64,
    to_generation: i64,
    now: OffsetDateTime,
) -> Result<(), StrictStoreError> {
    let insert_sql = format!(
        "INSERT INTO {}(id,connection_id,deployment_id,tenant_id,owner_user_id,expected_revision,auth_generation,from_generation,to_generation,state,candidate_secret_id,token_admitted_at,created_at,updated_at,completed_at) \
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'pending',NULL,NULL,$10,$10,NULL)",
        tables.operations
    );
    tx.execute(
        &insert_sql,
        &[
            &operation_id,
            &scope.connection_id,
            &scope.deployment.as_str(),
            &scope.tenant.as_str(),
            &scope.auth.actor().as_str(),
            &scope.expected_revision,
            &scope.auth_generation,
            &from_generation,
            &to_generation,
            &now,
        ],
    )
    .await
    .map_err(|_| StrictStoreError::Unavailable)?;
    let update_sql = format!(
        "UPDATE {} SET state='rotation_pending',pending_operation_id=$2,updated_at=$3 \
         WHERE id=$1 AND deployment_id=$4 AND tenant_id=$5 AND owner_user_id=$6 \
           AND enabled AND deleted_at IS NULL AND revision=$7 AND auth_generation=$8 \
           AND credential_generation=$9 AND state='ready' \
           AND current_secret_id IS NOT NULL AND pending_operation_id IS NULL",
        tables.connections
    );
    let affected = tx
        .execute(
            &update_sql,
            &[
                &scope.connection_id,
                &operation_id,
                &now,
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
                &scope.expected_revision,
                &scope.auth_generation,
                &from_generation,
            ],
        )
        .await
        .map_err(|_| StrictStoreError::Unavailable)?;
    if affected != 1 {
        return Err(StrictStoreError::Conflict);
    }
    Ok(())
}

pub(crate) async fn admit_operation_send_tx(
    tables: AuthorityTableNames,
    tx: &deadpool_postgres::Transaction<'_>,
    scope: &AuthorityRowScope<'_>,
    operation_id: Uuid,
    from_generation: i64,
    to_generation: i64,
) -> Result<(), StrictStoreError> {
    let sql = format!(
        "UPDATE {} SET token_admitted_at=clock_timestamp(),updated_at=clock_timestamp() \
         WHERE id=$1 AND connection_id=$2 AND deployment_id=$3 AND tenant_id=$4 AND owner_user_id=$5 \
           AND expected_revision=$6 AND auth_generation=$7 AND from_generation=$8 AND to_generation=$9 \
           AND state='pending' AND candidate_secret_id IS NULL AND token_admitted_at IS NULL",
        tables.operations
    );
    let affected = tx
        .execute(
            &sql,
            &[
                &operation_id,
                &scope.connection_id,
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
                &scope.expected_revision,
                &scope.auth_generation,
                &from_generation,
                &to_generation,
            ],
        )
        .await
        .map_err(|_| StrictStoreError::Unavailable)?;
    if affected != 1 {
        return Err(StrictStoreError::ReconciliationRequired);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn stage_candidate_secret_tx(
    tables: AuthorityTableNames,
    tx: &deadpool_postgres::Transaction<'_>,
    scope: &AuthorityRowScope<'_>,
    operation_id: Uuid,
    secret_id: Uuid,
    from_generation: i64,
    to_generation: i64,
    encrypted: &str,
    now: OffsetDateTime,
) -> Result<(), StrictStoreError> {
    let insert_sql = format!(
        "INSERT INTO {}(id,connection_id,deployment_id,tenant_id,owner_user_id,credential_generation,encrypted_value,created_at) \
         VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
        tables.secrets
    );
    tx.execute(
        &insert_sql,
        &[
            &secret_id,
            &scope.connection_id,
            &scope.deployment.as_str(),
            &scope.tenant.as_str(),
            &scope.auth.actor().as_str(),
            &to_generation,
            &encrypted,
            &now,
        ],
    )
    .await
    .map_err(|_| StrictStoreError::Unavailable)?;
    let update_sql = format!(
        "UPDATE {} SET state='staged',candidate_secret_id=$2,updated_at=$3 \
         WHERE id=$1 AND connection_id=$4 AND deployment_id=$5 AND tenant_id=$6 AND owner_user_id=$7 \
           AND expected_revision=$8 AND auth_generation=$9 AND from_generation=$10 AND to_generation=$11 \
           AND state='pending' AND token_admitted_at IS NOT NULL AND candidate_secret_id IS NULL",
        tables.operations
    );
    let affected = tx
        .execute(
            &update_sql,
            &[
                &operation_id,
                &secret_id,
                &now,
                &scope.connection_id,
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
                &scope.expected_revision,
                &scope.auth_generation,
                &from_generation,
                &to_generation,
            ],
        )
        .await
        .map_err(|_| StrictStoreError::Unavailable)?;
    if affected != 1 {
        return Err(StrictStoreError::ReconciliationRequired);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn finalize_rotation_tx(
    tables: AuthorityTableNames,
    tx: &deadpool_postgres::Transaction<'_>,
    scope: &AuthorityRowScope<'_>,
    operation_id: Uuid,
    old_secret_id: Uuid,
    new_secret_id: Uuid,
    from_generation: i64,
    to_generation: i64,
    now: OffsetDateTime,
) -> Result<(), StrictStoreError> {
    let op_sql = format!(
        "UPDATE {} SET state='committed',updated_at=$2,completed_at=$2 \
         WHERE id=$1 AND connection_id=$3 AND deployment_id=$4 AND tenant_id=$5 AND owner_user_id=$6 \
           AND expected_revision=$7 AND auth_generation=$8 AND from_generation=$9 AND to_generation=$10 \
           AND state='staged' AND candidate_secret_id=$11 AND token_admitted_at IS NOT NULL",
        tables.operations
    );
    let affected = tx
        .execute(
            &op_sql,
            &[
                &operation_id,
                &now,
                &scope.connection_id,
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
                &scope.expected_revision,
                &scope.auth_generation,
                &from_generation,
                &to_generation,
                &new_secret_id,
            ],
        )
        .await
        .map_err(|_| StrictStoreError::Unavailable)?;
    if affected != 1 {
        return Err(StrictStoreError::ReconciliationRequired);
    }
    let conn_sql = format!(
        "UPDATE {} SET state='ready',current_secret_id=$2,credential_generation=$3,pending_operation_id=NULL,updated_at=$4 \
         WHERE id=$1 AND deployment_id=$5 AND tenant_id=$6 AND owner_user_id=$7 \
           AND enabled AND deleted_at IS NULL AND revision=$8 AND auth_generation=$9 \
           AND state='rotation_pending' AND current_secret_id=$10 AND credential_generation=$11 \
           AND pending_operation_id=$12",
        tables.connections
    );
    let affected = tx
        .execute(
            &conn_sql,
            &[
                &scope.connection_id,
                &new_secret_id,
                &to_generation,
                &now,
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
                &scope.expected_revision,
                &scope.auth_generation,
                &old_secret_id,
                &from_generation,
                &operation_id,
            ],
        )
        .await
        .map_err(|_| StrictStoreError::Unavailable)?;
    if affected != 1 {
        return Err(StrictStoreError::Conflict);
    }
    let retire_sql = format!(
        "UPDATE {} SET retired_at=$2 \
         WHERE id=$1 AND connection_id=$3 AND deployment_id=$4 AND tenant_id=$5 \
           AND owner_user_id=$6 AND credential_generation=$7 AND retired_at IS NULL",
        tables.secrets
    );
    let affected = tx
        .execute(
            &retire_sql,
            &[
                &old_secret_id,
                &now,
                &scope.connection_id,
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
                &from_generation,
            ],
        )
        .await
        .map_err(|_| StrictStoreError::Unavailable)?;
    if affected != 1 {
        return Err(StrictStoreError::Corrupt);
    }
    Ok(())
}

pub(crate) async fn clear_pending_operations_and_retire_secrets_tx(
    tables: AuthorityTableNames,
    tx: &deadpool_postgres::Transaction<'_>,
    connection_id: Uuid,
    deployment: &DeploymentId,
    tenant: &TenantId,
    auth: &AuthContext,
    now: OffsetDateTime,
) -> Result<(), StrictStoreError> {
    let op_sql = format!(
        "UPDATE {} SET state='cleared',updated_at=$5,completed_at=coalesce(completed_at,$5) \
         WHERE connection_id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
           AND state IN ('pending','staged')",
        tables.operations
    );
    tx.execute(
        &op_sql,
        &[
            &connection_id,
            &deployment.as_str(),
            &tenant.as_str(),
            &auth.actor().as_str(),
            &now,
        ],
    )
    .await
    .map_err(|_| StrictStoreError::Unavailable)?;
    let secret_sql = format!(
        "UPDATE {} SET retired_at=coalesce(retired_at,$5) \
         WHERE connection_id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4",
        tables.secrets
    );
    tx.execute(
        &secret_sql,
        &[
            &connection_id,
            &deployment.as_str(),
            &tenant.as_str(),
            &auth.actor().as_str(),
            &now,
        ],
    )
    .await
    .map_err(|_| StrictStoreError::Unavailable)?;
    Ok(())
}
