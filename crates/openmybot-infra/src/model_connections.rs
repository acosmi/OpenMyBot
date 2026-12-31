//! Personal model metadata, scoped Vault records and audit share one PostgreSQL transaction.

use crate::{
    net::safe_http::{SafeDialer, SafeHttpBudget},
    provider::{
        anthropic::{AnthropicApiKey, AnthropicProvider, AnthropicProviderConfig},
        common::RawProbeOutcome,
        openai::{OpenAiApiKey, OpenAiProtocol, OpenAiProvider, OpenAiProviderConfig},
    },
    repo::audit::{append_event_in_transaction, next_event_coordinates},
    vault::CredentialRecordVault,
};
use async_trait::async_trait;
use openmybot_application::{
    ProviderMessage, ProviderMessageRole, ProviderRequest, ProviderRoute,
    model_connections::{
        ModelConnectionAdministration, ModelConnectionError as Error, NormalizedModelConnection,
        normalize_model_configuration,
    },
};
use openmybot_contracts::{
    auth::{AuthContext, Role},
    ids::{DeploymentId, TenantId},
    model_connections::*,
    recovery::RecoveryAdmissionLease,
    request_binding::VerifiedHostRequestBinding,
    thinking_effort::ThinkingEffort,
    vendor_brand::ModelVendorBrand,
};
use openmybot_domain::{
    audit::{
        event::{AuditEvent, AuditEventType},
        hash::Sha256Digest,
        payload::{AuditFact, AuditIdentifier, AuditLabel, AuditPayload},
    },
    vault::{SecretBytes, SecretKind, SecretPrincipal, ServiceId},
};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tokio_postgres::{Row, Transaction};
use uuid::Uuid;

const BASE_COLUMNS: &str = "c.id,c.name,c.protocol,c.endpoint,c.model,c.enabled,c.revision,c.current_secret_id,c.created_at,c.updated_at,EXISTS(SELECT 1 FROM public.model_connection_secrets s WHERE s.id=c.current_secret_id AND s.connection_id=c.id AND s.deployment_id=c.deployment_id AND s.tenant_id=c.tenant_id AND s.owner_user_id=c.owner_user_id AND s.retired_at IS NULL) AS has_credential";
const PROBE_COLUMNS: &str = "p.config_fingerprint AS probe_fingerprint,p.outcome AS probe_outcome,p.http_status AS probe_http_status,p.latency_ms AS probe_latency_ms,p.tested_at AS probe_tested_at";
const NO_PROBE_COLUMNS: &str = "NULL::text AS probe_fingerprint,NULL::text AS probe_outcome,NULL::smallint AS probe_http_status,NULL::integer AS probe_latency_ms,NULL::timestamptz AS probe_tested_at";
const PROBE_JOIN: &str = "LEFT JOIN public.model_connection_probes p ON p.connection_id=c.id AND p.deployment_id=c.deployment_id AND p.tenant_id=c.tenant_id AND p.owner_user_id=c.owner_user_id";
const META_COLUMNS: &str = "md.image_input AS meta_image_input,md.supported_thinking_efforts AS meta_supported_thinking_efforts,md.default_thinking_effort AS meta_default_thinking_effort,md.vendor_brand AS meta_vendor_brand";
const NO_META_COLUMNS: &str = "NULL::boolean AS meta_image_input,NULL::text[] AS meta_supported_thinking_efforts,NULL::text AS meta_default_thinking_effort,NULL::text AS meta_vendor_brand";
const META_JOIN: &str = "LEFT JOIN public.model_connection_metadata md ON md.connection_id=c.id AND md.deployment_id=c.deployment_id AND md.tenant_id=c.tenant_id AND md.owner_user_id=c.owner_user_id";

/// Validated custom model metadata side-table row shared with `custom_model_catalog`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DecodedModelMetadata {
    pub(crate) image_input: Option<bool>,
    pub(crate) supported_thinking_efforts: Option<Vec<ThinkingEffort>>,
    pub(crate) default_thinking_effort: Option<ThinkingEffort>,
    pub(crate) vendor_brand: Option<ModelVendorBrand>,
}

/// Shared strict validator for `public.model_connection_metadata` columns.
pub(crate) fn decode_model_metadata(
    image_input: Option<bool>,
    supported_raw: Option<Vec<String>>,
    default_raw: Option<String>,
    brand_raw: Option<String>,
) -> Result<DecodedModelMetadata, ()> {
    let supported_thinking_efforts = match supported_raw {
        None => None,
        Some(items) => {
            if items.len() > 6 {
                return Err(());
            }
            let mut parsed = Vec::with_capacity(items.len());
            for item in items {
                let effort = ThinkingEffort::parse(&item).ok_or(())?;
                if parsed.contains(&effort) {
                    return Err(());
                }
                parsed.push(effort);
            }
            Some(parsed)
        }
    };
    let default_thinking_effort = match default_raw {
        None => None,
        Some(item) => Some(ThinkingEffort::parse(&item).ok_or(())?),
    };
    if !ThinkingEffort::is_valid_effort_config(
        supported_thinking_efforts.as_deref(),
        default_thinking_effort,
    ) {
        return Err(());
    }
    let vendor_brand = match brand_raw {
        None => None,
        Some(item) => Some(ModelVendorBrand::parse(&item).ok_or(())?),
    };
    Ok(DecodedModelMetadata {
        image_input,
        supported_thinking_efforts,
        default_thinking_effort,
        vendor_brand,
    })
}

async fn select_parts(tx: &Transaction<'_>) -> Result<(String, String), Error> {
    let (probes, meta) = (has_probes_table(tx).await?, has_metadata_table(tx).await?);
    let cols = format!(
        "{BASE_COLUMNS},{},{}",
        if probes {
            PROBE_COLUMNS
        } else {
            NO_PROBE_COLUMNS
        },
        if meta { META_COLUMNS } else { NO_META_COLUMNS }
    );
    let join = format!(
        "{} {}",
        if probes { PROBE_JOIN } else { "" },
        if meta { META_JOIN } else { "" }
    );
    Ok((cols, join))
}

fn validate_metadata_input(
    supported: Option<&[ThinkingEffort]>,
    default: Option<ThinkingEffort>,
) -> Result<(), Error> {
    if ThinkingEffort::is_valid_effort_config(supported, default) {
        Ok(())
    } else {
        Err(Error::InvalidInput {
            field: "supportedThinkingEfforts",
        })
    }
}
const PROBE_COOLDOWN: Duration = Duration::from_secs(10);
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const PROBE_MAX_RESPONSE_BYTES: usize = 64 * 1024;
const PROBE_MAX_OUTPUT_TOKENS: u32 = 16;

/// Reuse create/update validation in the non-effectful capability inventory.
pub(crate) fn readonly_configuration_valid(
    name: &str,
    protocol: openmybot_contracts::model_connections::CustomModelProtocol,
    endpoint: &str,
    model: &str,
    revision: Option<i64>,
) -> bool {
    revision.is_some_and(|value| value > 0)
        && openmybot_application::model_connections::normalize_model_configuration(
            name, protocol, endpoint, model, true,
        )
        .is_ok()
}

#[derive(Default)]
struct ProbeLimiterState {
    in_flight: HashSet<(String, String, String)>,
    last_started: HashMap<(String, String, String, Uuid), Instant>,
}

#[derive(Clone)]
struct ProbeLimiter {
    cooldown: Duration,
    state: Arc<Mutex<ProbeLimiterState>>,
}

struct ProbeInFlightGuard {
    state: Arc<Mutex<ProbeLimiterState>>,
    actor_key: (String, String, String),
}

impl Drop for ProbeInFlightGuard {
    fn drop(&mut self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.in_flight.remove(&self.actor_key);
    }
}

impl ProbeLimiter {
    fn new(cooldown: Duration) -> Self {
        Self {
            cooldown,
            state: Arc::new(Mutex::new(ProbeLimiterState::default())),
        }
    }

    fn try_acquire(
        &self,
        deployment: &str,
        tenant: &str,
        actor: &str,
        connection_id: Uuid,
    ) -> Result<ProbeInFlightGuard, Error> {
        let now = Instant::now();
        let actor_key = (deployment.to_owned(), tenant.to_owned(), actor.to_owned());
        let conn_key = (
            deployment.to_owned(),
            tenant.to_owned(),
            actor.to_owned(),
            connection_id,
        );
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.in_flight.contains(&actor_key) {
            return Err(Error::RateLimited);
        }
        if !self.cooldown.is_zero()
            && let Some(prev) = guard.last_started.get(&conn_key)
            && now.saturating_duration_since(*prev) < self.cooldown
        {
            return Err(Error::RateLimited);
        }
        if guard.last_started.len() > 256 {
            let cooldown = self.cooldown;
            guard
                .last_started
                .retain(|_, ts| now.saturating_duration_since(*ts) < cooldown);
        }
        guard.in_flight.insert(actor_key.clone());
        guard.last_started.insert(conn_key, now);
        Ok(ProbeInFlightGuard {
            state: Arc::clone(&self.state),
            actor_key,
        })
    }
}

/// Deterministic SHA-256 fingerprint binding probe results to `(protocol, endpoint, model, secret_id)`.
pub(crate) fn probe_config_fingerprint(
    protocol: CustomModelProtocol,
    endpoint: &str,
    model: &str,
    secret_id: Uuid,
) -> String {
    let mut material =
        String::with_capacity(protocol.as_str().len() + endpoint.len() + model.len() + 40);
    material.push_str(protocol.as_str());
    material.push('\0');
    material.push_str(endpoint);
    material.push('\0');
    material.push_str(model);
    material.push('\0');
    material.push_str(&secret_id.to_string());
    Sha256Digest::of(material.as_bytes()).to_hex()
}

/// One configured deployment/tenant; no caller can manufacture another scope or owner.
pub struct PostgresModelConnections {
    pool: crate::db::pool::DatabasePool,
    vault: CredentialRecordVault,
    deployment: DeploymentId,
    tenant: TenantId,
    audit_key: SecretBytes,
    probe_dialer: Option<SafeDialer>,
    probe_limiter: ProbeLimiter,
}

impl PostgresModelConnections {
    /// Bind the existing PG/Vault/audit infrastructure without accessing it at construction.
    pub fn new(
        pool: crate::db::pool::DatabasePool,
        vault: CredentialRecordVault,
        deployment: DeploymentId,
        tenant: TenantId,
        audit_key: SecretBytes,
    ) -> Result<Self, Error> {
        if deployment.as_str().is_empty()
            || tenant.as_str().is_empty()
            || audit_key.expose().len() < 32
        {
            return Err(Error::InvalidInput {
                field: "model_connection_configuration",
            });
        }
        Ok(Self {
            pool,
            vault,
            deployment,
            tenant,
            audit_key,
            probe_dialer: None,
            probe_limiter: ProbeLimiter::new(PROBE_COOLDOWN),
        })
    }

    /// Attach the egress-safe HTTP dialer used by `test_connection`.
    #[must_use]
    pub fn with_probe_dialer(mut self, dialer: SafeDialer) -> Self {
        self.probe_dialer = Some(dialer);
        self
    }

    /// Override probe cooldown duration for deterministic integration tests.
    #[doc(hidden)]
    #[must_use]
    pub fn with_probe_cooldown_for_test(mut self, cooldown: Duration) -> Self {
        self.probe_limiter = ProbeLimiter::new(cooldown);
        self
    }

    fn scope(&self, auth: &AuthContext) -> Result<(), Error> {
        if auth.deployment() != &self.deployment
            || auth.tenant() != &self.tenant
            || !(auth.has_role(Role::User) || auth.has_role(Role::Admin))
        {
            return Err(Error::NotVisible);
        }
        Ok(())
    }

    async fn row(
        &self,
        tx: &Transaction<'_>,
        auth: &AuthContext,
        id: Uuid,
        lock: bool,
    ) -> Result<Row, Error> {
        let lock = if lock { " FOR UPDATE OF c" } else { "" };
        let (columns, join) = select_parts(tx).await?;
        tx.query_opt(&format!("SELECT {columns} FROM public.model_connections c {join} WHERE c.id=$1 AND c.deployment_id=$2 AND c.tenant_id=$3 AND c.owner_user_id=$4 AND c.deleted_at IS NULL{lock}"),
            &[&id, &self.deployment.as_str(), &self.tenant.as_str(), &auth.actor().as_str()])
            .await.map_err(unavailable)?.ok_or(Error::NotVisible)
    }

    fn principal(id: Uuid) -> SecretPrincipal {
        SecretPrincipal::Service(ServiceId::new(id.to_string()))
    }

    async fn new_secret(
        &self,
        tx: &Transaction<'_>,
        auth: &AuthContext,
        connection: Uuid,
        input: &ModelApiKey,
        now: OffsetDateTime,
    ) -> Result<Uuid, Error> {
        let id = Uuid::now_v7();
        let secret = SecretBytes::new(input.expose().as_bytes().to_vec());
        let owner = SecretPrincipal::Actor(auth.actor().clone());
        let encrypted = self
            .vault
            .seal(
                &id,
                SecretKind::Model,
                owner.clone(),
                Self::principal(connection),
                &secret,
            )
            .map_err(|_| Error::Corrupt)?;
        let row = tx.query_one("INSERT INTO public.model_connection_secrets(id,connection_id,deployment_id,tenant_id,owner_user_id,encrypted_value,created_at) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING encrypted_value",
            &[&id,&connection,&self.deployment.as_str(),&self.tenant.as_str(),&auth.actor().as_str(),&encrypted,&now]).await.map_err(unavailable)?;
        let stored: String = row.try_get(0).map_err(|_| Error::Corrupt)?;
        let opened = self
            .vault
            .open(
                &id,
                SecretKind::Model,
                owner,
                Self::principal(connection),
                &stored,
            )
            .map_err(|_| Error::Corrupt)?;
        // This new table has no legacy credentials: accepting v1 would discard the owner AAD.
        if opened.needs_migration() {
            return Err(Error::Corrupt);
        }
        let verified = opened.into_secret();
        if !secret.ct_eq(&verified) {
            return Err(Error::Corrupt);
        }
        Ok(id)
    }

    async fn check_current_secret(
        &self,
        tx: &Transaction<'_>,
        auth: &AuthContext,
        connection: Uuid,
        secret: Uuid,
    ) -> Result<(), Error> {
        let row = tx.query_opt("SELECT encrypted_value FROM public.model_connection_secrets WHERE id=$1 AND connection_id=$2 AND deployment_id=$3 AND tenant_id=$4 AND owner_user_id=$5 AND retired_at IS NULL FOR UPDATE",
            &[&secret,&connection,&self.deployment.as_str(),&self.tenant.as_str(),&auth.actor().as_str()]).await.map_err(unavailable)?.ok_or(Error::Corrupt)?;
        let encrypted: String = row.try_get(0).map_err(|_| Error::Corrupt)?;
        let opened = self
            .vault
            .open(
                &secret,
                SecretKind::Model,
                SecretPrincipal::Actor(auth.actor().clone()),
                Self::principal(connection),
                &encrypted,
            )
            .map_err(|_| Error::Corrupt)?;
        if opened.needs_migration() {
            return Err(Error::Corrupt);
        }
        Ok(())
    }

    async fn audit(
        &self,
        tx: &Transaction<'_>,
        auth: &AuthContext,
        connection: Uuid,
        change: &'static str,
    ) -> Result<(), Error> {
        let (id, created_at) = next_event_coordinates(tx)
            .await
            .map_err(|_| Error::Unavailable)?;
        let event = AuditEvent {
            id,
            actor: Some(auth.actor().clone()),
            event_type: AuditEventType::parse("configuration.changed").ok_or(Error::Corrupt)?,
            target_kind: AuditLabel::new("model_connection"),
            target_id: Some(
                AuditIdentifier::new(connection.to_string()).map_err(|_| Error::Corrupt)?,
            ),
            payload: AuditPayload::from_facts(vec![AuditFact::ConfigurationChange(
                AuditLabel::new(change),
            )])
            .map_err(|_| Error::Corrupt)?,
            created_at,
        };
        append_event_in_transaction(tx, &event, self.audit_key.expose())
            .await
            .map_err(|_| Error::Unavailable)?;
        Ok(())
    }
}

impl std::fmt::Debug for PostgresModelConnections {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresModelConnections")
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl ModelConnectionAdministration for PostgresModelConnections {
    async fn list(
        &self,
        auth: &AuthContext,
        request: &ModelConnectionPageRequest,
    ) -> Result<ModelConnectionPage, Error> {
        self.scope(auth)?;
        let cursor = request.cursor.as_deref().map(parse_id).transpose()?;
        let mut client = self.pool.get().await.map_err(|_| Error::Unavailable)?;
        let tx = client
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::ReadCommitted)
            .start()
            .await
            .map_err(unavailable)?;
        lock_actor(&tx, auth).await?;
        let limit = (MODEL_CONNECTION_PAGE_SIZE + 1) as i64;
        let (columns, join) = select_parts(&tx).await?;
        let rows = tx.query(&format!("SELECT {columns} FROM public.model_connections c {join} WHERE c.deployment_id=$1 AND c.tenant_id=$2 AND c.owner_user_id=$3 AND c.deleted_at IS NULL AND ($4::uuid IS NULL OR c.id>$4) ORDER BY c.id LIMIT $5"),
            &[&self.deployment.as_str(),&self.tenant.as_str(),&auth.actor().as_str(),&cursor,&limit]).await.map_err(unavailable)?;
        let connections: Vec<_> = rows
            .iter()
            .take(MODEL_CONNECTION_PAGE_SIZE)
            .map(project)
            .collect::<Result<_, _>>()?;
        let next_cursor = if rows.len() > MODEL_CONNECTION_PAGE_SIZE {
            connections.last().map(|r| r.id.clone())
        } else {
            None
        };
        tx.commit().await.map_err(unavailable)?;
        Ok(ModelConnectionPage {
            connections,
            next_cursor,
        })
    }

    async fn get(&self, auth: &AuthContext, id: &str) -> Result<ModelConnection, Error> {
        self.scope(auth)?;
        let id = parse_id(id)?;
        let mut client = self.pool.get().await.map_err(|_| Error::Unavailable)?;
        let tx = client
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::ReadCommitted)
            .start()
            .await
            .map_err(unavailable)?;
        lock_actor(&tx, auth).await?;
        let result = project(&self.row(&tx, auth, id, false).await?)?;
        tx.commit().await.map_err(unavailable)?;
        Ok(result)
    }

    async fn create(
        &self,
        auth: &AuthContext,
        input: &CreateModelConnection,
    ) -> Result<ModelConnection, Error> {
        self.scope(auth)?;
        let config = normalize_model_configuration(
            &input.name,
            input.protocol,
            &input.endpoint,
            &input.model,
            input.enabled,
        )?;
        validate_metadata_input(
            input.supported_thinking_efforts.as_deref(),
            input.default_thinking_effort,
        )?;
        let (binding, admission, deadline) = admitted(auth).await?;
        let mut client = self.pool.get().await.map_err(|_| Error::Unavailable)?;
        let tx = client
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::ReadCommitted)
            .start()
            .await
            .map_err(unavailable)?;
        lock_actor(&tx, auth).await?;
        let id = Uuid::now_v7();
        let now = now(&tx).await?;
        let secret = self.new_secret(&tx, auth, id, &input.api_key, now).await?;
        tx.execute("INSERT INTO public.model_connections(id,deployment_id,tenant_id,owner_user_id,name,protocol,endpoint,model,enabled,revision,current_secret_id,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,1,$10,$11,$11)",
            &[&id,&self.deployment.as_str(),&self.tenant.as_str(),&auth.actor().as_str(),&config.name,&config.protocol.as_str(),&config.endpoint,&config.model,&config.enabled,&secret,&now]).await.map_err(unavailable)?;
        self.write_metadata(
            &tx,
            auth,
            id,
            input.image_input,
            input.supported_thinking_efforts.as_deref(),
            input.default_thinking_effort,
            input.vendor_brand,
            now,
        )
        .await?;
        self.audit(&tx, auth, id, "model_connection_created")
            .await?;
        let result = project(&self.row(&tx, auth, id, false).await?)?;
        current(&admission, binding, auth, deadline)?;
        tx.commit().await.map_err(|_| Error::CommitUnknown)?;
        Ok(result)
    }

    async fn update(
        &self,
        auth: &AuthContext,
        id: &str,
        input: &UpdateModelConnection,
    ) -> Result<ModelConnection, Error> {
        self.scope(auth)?;
        let id = parse_id(id)?;
        revision(input.expected_revision)?;
        let config = normalize_model_configuration(
            &input.name,
            input.protocol,
            &input.endpoint,
            &input.model,
            input.enabled,
        )?;
        if let MetadataPatch::Set(efforts) = &input.supported_thinking_efforts {
            validate_metadata_input(Some(efforts.as_slice()), None)?;
        }
        let (binding, admission, deadline) = admitted(auth).await?;
        let mut client = self.pool.get().await.map_err(|_| Error::Unavailable)?;
        let tx = client
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::ReadCommitted)
            .start()
            .await
            .map_err(unavailable)?;
        lock_actor(&tx, auth).await?;
        let old = self.row(&tx, auth, id, true).await?;
        let previous = project(&old)?;
        if previous.revision != input.expected_revision {
            return Err(stale_snapshot(&previous)?);
        }
        let image_input = input.image_input.apply_ref(previous.image_input);
        let supported_thinking_efforts = input
            .supported_thinking_efforts
            .apply_ref(previous.supported_thinking_efforts.clone());
        let default_thinking_effort = input
            .default_thinking_effort
            .apply_ref(previous.default_thinking_effort);
        let vendor_brand = input.vendor_brand.apply_ref(previous.vendor_brand);
        validate_metadata_input(
            supported_thinking_efforts.as_deref(),
            default_thinking_effort,
        )?;
        if (previous.protocol != config.protocol || previous.endpoint != config.endpoint)
            && input.api_key.is_none()
        {
            return Err(Error::InvalidInput { field: "apiKey" });
        }
        let old_secret: Uuid = old
            .try_get("current_secret_id")
            .map_err(|_| Error::Corrupt)?;
        // The restored logical connection, not its rotating secret row, is the source.
        crate::restore_reconfirmation::require_confirmed_before(
            &*tx,
            crate::restore_reconfirmation::RequirementSource {
                cohort: admission.restore_cohort(),
                kind: crate::restore_reconfirmation::RequirementKind::ModelSecret,
                source_ref: &id.to_string(),
            },
            deadline,
        )
        .await
        .map_err(|error| match error {
            crate::restore_reconfirmation::RestoreReconfirmationError::NotConfirmed => {
                Error::NotVisible
            }
            _ => Error::Unavailable,
        })?;
        current(&admission, binding, auth, deadline)?;
        self.check_current_secret(&tx, auth, id, old_secret).await?;
        let now = now(&tx).await?;
        let secret = match &input.api_key {
            Some(key) => self.new_secret(&tx, auth, id, key, now).await?,
            None => old_secret,
        };
        let revision = previous.revision.checked_add(1).ok_or(Error::Conflict)?;
        // Semantic configuration changes form a new incarnation under this original owner/CAS.
        let birth = if previous.protocol != config.protocol
            || previous.endpoint != config.endpoint
            || previous.model != config.model
        {
            now
        } else {
            previous.created_at
        };
        tx.execute("UPDATE public.model_connections SET name=$2,protocol=$3,endpoint=$4,model=$5,enabled=$6,revision=$7,current_secret_id=$8,updated_at=$9,created_at=$10 WHERE id=$1",
            &[&id,&config.name,&config.protocol.as_str(),&config.endpoint,&config.model,&config.enabled,&revision,&secret,&now,&birth]).await.map_err(unavailable)?;
        self.write_metadata(
            &tx,
            auth,
            id,
            image_input,
            supported_thinking_efforts.as_deref(),
            default_thinking_effort,
            vendor_brand,
            now,
        )
        .await?;
        if secret != old_secret {
            tx.execute("UPDATE public.model_connection_secrets SET retired_at=$2 WHERE id=$1 AND retired_at IS NULL", &[&old_secret,&now]).await.map_err(unavailable)?;
        }
        let change = if secret != old_secret {
            "model_connection_key_rotated"
        } else {
            "model_connection_updated"
        };
        self.audit(&tx, auth, id, change).await?;
        let result = project(&self.row(&tx, auth, id, false).await?)?;
        current(&admission, binding, auth, deadline)?;
        tx.commit().await.map_err(|_| Error::CommitUnknown)?;
        Ok(result)
    }

    async fn delete(
        &self,
        auth: &AuthContext,
        id: &str,
        input: &DeleteModelConnection,
    ) -> Result<ModelConnectionDeleted, Error> {
        self.scope(auth)?;
        let id = parse_id(id)?;
        revision(input.expected_revision)?;
        let (binding, admission, deadline) = admitted(auth).await?;
        let mut client = self.pool.get().await.map_err(|_| Error::Unavailable)?;
        let tx = client
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::ReadCommitted)
            .start()
            .await
            .map_err(unavailable)?;
        lock_actor(&tx, auth).await?;
        let row = self.row(&tx, auth, id, true).await?;
        let old_revision: i64 = row.try_get("revision").map_err(|_| Error::Corrupt)?;
        if old_revision != input.expected_revision {
            return Err(stale_snapshot(&project(&row)?)?);
        }
        let revision = old_revision.checked_add(1).ok_or(Error::Conflict)?;
        let now = now(&tx).await?;
        tx.execute("UPDATE public.model_connections SET enabled=false,deleted_at=$2,updated_at=$2,revision=$3 WHERE id=$1", &[&id,&now,&revision]).await.map_err(unavailable)?;
        tx.execute("UPDATE public.model_connection_secrets SET retired_at=coalesce(retired_at,$2) WHERE connection_id=$1", &[&id,&now]).await.map_err(unavailable)?;
        if has_probes_table(&tx).await? {
            tx.execute(
                "DELETE FROM public.model_connection_probes WHERE connection_id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4",
                &[&id, &self.deployment.as_str(), &self.tenant.as_str(), &auth.actor().as_str()],
            )
            .await
            .map_err(unavailable)?;
        }
        if has_metadata_table(&tx).await? {
            tx.execute(
                "DELETE FROM public.model_connection_metadata WHERE connection_id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4",
                &[&id, &self.deployment.as_str(), &self.tenant.as_str(), &auth.actor().as_str()],
            )
            .await
            .map_err(unavailable)?;
        }
        self.audit(&tx, auth, id, "model_connection_deleted")
            .await?;
        current(&admission, binding, auth, deadline)?;
        tx.commit().await.map_err(|_| Error::CommitUnknown)?;
        Ok(ModelConnectionDeleted {
            id: id.to_string(),
            revision,
            deleted_at: now,
        })
    }

    async fn test_connection(
        &self,
        auth: &AuthContext,
        id: &str,
        input: &TestModelConnection,
    ) -> Result<ModelConnectionProbeResult, Error> {
        self.scope(auth)?;
        let id = parse_id(id)?;
        revision(input.expected_revision)?;
        let dialer = self.probe_dialer.clone().ok_or(Error::Unavailable)?;
        let (binding, admission, deadline) =
            admitted_with_timeout(auth, Duration::from_secs(15)).await?;
        let _probe_guard = self.probe_limiter.try_acquire(
            self.deployment.as_str(),
            self.tenant.as_str(),
            auth.actor().as_str(),
            id,
        )?;

        // Phase 1: short read-only transaction to verify actor, CAS revision, restore confirmation,
        // and open the Vault secret. Closed before any network I/O begins.
        let (protocol, endpoint_url, model, observed_revision, fingerprint, key) = {
            let mut client = self.pool.get().await.map_err(|_| Error::Unavailable)?;
            let tx = client
                .build_transaction()
                .isolation_level(tokio_postgres::IsolationLevel::ReadCommitted)
                .start()
                .await
                .map_err(unavailable)?;
            lock_actor(&tx, auth).await?;
            if !has_probes_table(&tx).await? {
                return Err(Error::Unavailable);
            }
            let row = self.row(&tx, auth, id, false).await?;
            let previous = project(&row)?;
            if previous.revision != input.expected_revision {
                return Err(stale_snapshot(&previous)?);
            }
            let secret_id: Uuid = row
                .try_get("current_secret_id")
                .map_err(|_| Error::Corrupt)?;
            crate::restore_reconfirmation::require_confirmed_before(
                &*tx,
                crate::restore_reconfirmation::RequirementSource {
                    cohort: admission.restore_cohort(),
                    kind: crate::restore_reconfirmation::RequirementKind::ModelSecret,
                    source_ref: &id.to_string(),
                },
                deadline,
            )
            .await
            .map_err(|error| match error {
                crate::restore_reconfirmation::RestoreReconfirmationError::NotConfirmed => {
                    Error::NotVisible
                }
                _ => Error::Unavailable,
            })?;
            current(&admission, binding, auth, deadline)?;
            let secret_row = tx
                .query_opt(
                    "SELECT encrypted_value FROM public.model_connection_secrets WHERE id=$1 AND connection_id=$2 AND deployment_id=$3 AND tenant_id=$4 AND owner_user_id=$5 AND retired_at IS NULL",
                    &[
                        &secret_id,
                        &id,
                        &self.deployment.as_str(),
                        &self.tenant.as_str(),
                        &auth.actor().as_str(),
                    ],
                )
                .await
                .map_err(unavailable)?
                .ok_or(Error::Corrupt)?;
            let encrypted: String = secret_row.try_get(0).map_err(|_| Error::Corrupt)?;
            let opened = self
                .vault
                .open(
                    &secret_id,
                    SecretKind::Model,
                    SecretPrincipal::Actor(auth.actor().clone()),
                    Self::principal(id),
                    &encrypted,
                )
                .map_err(|_| Error::Corrupt)?;
            if opened.needs_migration() {
                return Err(Error::Corrupt);
            }
            let key = opened.into_secret();
            let text = core::str::from_utf8(key.expose()).map_err(|_| Error::Corrupt)?;
            if text.is_empty()
                || text.len() > openmybot_contracts::credential_admin::MAX_CREDENTIAL_TOKEN_BYTES
                || text.trim() != text
                || text.contains(['\r', '\n', '\0'])
            {
                return Err(Error::Corrupt);
            }
            let endpoint_url = url::Url::parse(&previous.endpoint).map_err(|_| Error::Corrupt)?;
            let fingerprint = probe_config_fingerprint(
                previous.protocol,
                &previous.endpoint,
                &previous.model,
                secret_id,
            );
            let _ = tx.rollback().await;
            (
                previous.protocol,
                endpoint_url,
                previous.model,
                previous.revision,
                fingerprint,
                key,
            )
        };

        // Phase 2: streaming upstream probe with no PostgreSQL connection held.
        let started = Instant::now();
        let budget = SafeHttpBudget::new(PROBE_MAX_RESPONSE_BYTES, PROBE_TIMEOUT)
            .map_err(|_| Error::Corrupt)?;
        let probe_request = ProviderRequest {
            route: ProviderRoute::Managed,
            messages: vec![ProviderMessage {
                role: ProviderMessageRole::User,
                content: "ping".to_owned(),
                tool_call_id: None,
                tool_name: None,
                tool_calls: Vec::new(),
                reasoning_blocks: Vec::new(),
            }],
            tools: Vec::new(),
            max_output_tokens: Some(PROBE_MAX_OUTPUT_TOKENS),
            rate_card: None,
            cost_cap: None,
            thinking_effort: None,
        };
        let raw_probe = match tokio::time::timeout(PROBE_TIMEOUT, async {
            match protocol {
                CustomModelProtocol::OpenaiChatCompletions
                | CustomModelProtocol::OpenaiResponses => {
                    let wire = if protocol == CustomModelProtocol::OpenaiResponses {
                        OpenAiProtocol::Responses
                    } else {
                        OpenAiProtocol::ChatCompletions
                    };
                    let config = OpenAiProviderConfig::new(
                        endpoint_url,
                        model,
                        wire,
                        budget,
                        Some(PROBE_TIMEOUT),
                    )
                    .map_err(|_| Error::Corrupt)?;
                    let api_key = OpenAiApiKey::from_secret(key).map_err(|_| Error::Corrupt)?;
                    Ok(OpenAiProvider::new(config, api_key, dialer)
                        .probe(probe_request)
                        .await)
                }
                CustomModelProtocol::AnthropicMessages => {
                    let api_key = AnthropicApiKey::from_secret(key).map_err(|_| Error::Corrupt)?;
                    let config = AnthropicProviderConfig::new(
                        endpoint_url,
                        model,
                        api_key,
                        budget,
                        Some(PROBE_TIMEOUT),
                    )
                    .map_err(|_| Error::Corrupt)?;
                    Ok(AnthropicProvider::new(config, dialer)
                        .probe(probe_request)
                        .await)
                }
            }
        })
        .await
        {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(err)) => return Err(err),
            Err(_) => RawProbeOutcome {
                outcome: ModelConnectionProbeOutcome::Timeout,
                http_status: None,
            },
        };
        let latency_ms = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
        let latency_ms_i32 = i32::try_from(latency_ms).unwrap_or(i32::MAX);
        let http_status_i16 = raw_probe
            .http_status
            .and_then(|status| i16::try_from(status).ok());

        // Phase 3: persist probe status in the separate side table + audit, never touching
        // public.model_connections or incrementing revision.
        current(&admission, binding, auth, deadline)?;
        let mut client = self.pool.get().await.map_err(|_| Error::Unavailable)?;
        let tx = client
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::ReadCommitted)
            .start()
            .await
            .map_err(unavailable)?;
        lock_actor(&tx, auth).await?;
        let current_row = self.row(&tx, auth, id, false).await?;
        let current_projection = project(&current_row)?;
        let current_secret_id: Uuid = current_row
            .try_get("current_secret_id")
            .map_err(|_| Error::Corrupt)?;
        let current_fp = probe_config_fingerprint(
            current_projection.protocol,
            &current_projection.endpoint,
            &current_projection.model,
            current_secret_id,
        );
        if current_projection.revision != observed_revision || current_fp != fingerprint {
            return Err(stale_snapshot(&current_projection)?);
        }
        let tested_at = now(&tx).await?;
        tx.execute(
            "INSERT INTO public.model_connection_probes(connection_id,deployment_id,tenant_id,owner_user_id,config_fingerprint,outcome,http_status,latency_ms,tested_at) \
             VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) \
             ON CONFLICT (connection_id) DO UPDATE SET \
               deployment_id=EXCLUDED.deployment_id,\
               tenant_id=EXCLUDED.tenant_id,\
               owner_user_id=EXCLUDED.owner_user_id,\
               config_fingerprint=EXCLUDED.config_fingerprint,\
               outcome=EXCLUDED.outcome,\
               http_status=EXCLUDED.http_status,\
               latency_ms=EXCLUDED.latency_ms,\
               tested_at=EXCLUDED.tested_at",
            &[
                &id,
                &self.deployment.as_str(),
                &self.tenant.as_str(),
                &auth.actor().as_str(),
                &fingerprint,
                &raw_probe.outcome.as_str(),
                &http_status_i16,
                &latency_ms_i32,
                &tested_at,
            ],
        )
        .await
        .map_err(unavailable)?;
        self.audit(&tx, auth, id, "model_connection_tested").await?;
        current(&admission, binding, auth, deadline)?;
        tx.commit().await.map_err(|_| Error::CommitUnknown)?;
        Ok(ModelConnectionProbeResult {
            id: id.to_string(),
            revision: observed_revision,
            outcome: raw_probe.outcome,
            http_status: raw_probe.http_status,
            latency_ms,
            tested_at,
        })
    }
}

/// Each writer takes its one deadline at entry (no per-step bound,
/// so the 5 s precedent) and borrows the original request's recovery admission.
async fn admitted(
    auth: &AuthContext,
) -> Result<
    (
        &VerifiedHostRequestBinding,
        RecoveryAdmissionLease<'_>,
        std::time::Instant,
    ),
    Error,
> {
    admitted_with_timeout(auth, Duration::from_secs(5)).await
}

async fn admitted_with_timeout(
    auth: &AuthContext,
    timeout: Duration,
) -> Result<
    (
        &VerifiedHostRequestBinding,
        RecoveryAdmissionLease<'_>,
        std::time::Instant,
    ),
    Error,
> {
    let deadline = std::time::Instant::now() + timeout;
    let binding = auth.request_binding().ok_or(Error::Unavailable)?;
    let admission = binding
        .borrow_recovery_admission_before(auth, deadline)
        .await
        .map_err(|_| Error::Unavailable)?;
    Ok((binding, admission, deadline))
}

/// The same admission, rechecked before a Vault-open and before COMMIT.
fn current(
    admission: &RecoveryAdmissionLease<'_>,
    binding: &VerifiedHostRequestBinding,
    auth: &AuthContext,
    deadline: std::time::Instant,
) -> Result<(), Error> {
    admission
        .verify_current_before(binding, auth, deadline)
        .map_err(|_| Error::Unavailable)
}

async fn has_probes_table(tx: &Transaction<'_>) -> Result<bool, Error> {
    tx.query_one(
        "SELECT to_regclass('public.model_connection_probes') IS NOT NULL",
        &[],
    )
    .await
    .map_err(unavailable)?
    .try_get(0)
    .map_err(|_| Error::Corrupt)
}

async fn has_metadata_table(tx: &Transaction<'_>) -> Result<bool, Error> {
    tx.query_one(
        "SELECT to_regclass('public.model_connection_metadata') IS NOT NULL",
        &[],
    )
    .await
    .map_err(unavailable)?
    .try_get(0)
    .map_err(|_| Error::Corrupt)
}

impl PostgresModelConnections {
    #[allow(clippy::too_many_arguments)]
    async fn write_metadata(
        &self,
        tx: &Transaction<'_>,
        auth: &AuthContext,
        id: Uuid,
        image_input: Option<bool>,
        supported: Option<&[ThinkingEffort]>,
        default: Option<ThinkingEffort>,
        brand: Option<ModelVendorBrand>,
        now: OffsetDateTime,
    ) -> Result<(), Error> {
        let all_none =
            image_input.is_none() && supported.is_none() && default.is_none() && brand.is_none();
        if !has_metadata_table(tx).await? {
            return if all_none {
                Ok(())
            } else {
                Err(Error::Unavailable)
            };
        }
        if all_none {
            let deleted = tx
                .execute(
                    "DELETE FROM public.model_connection_metadata WHERE connection_id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4",
                    &[&id, &self.deployment.as_str(), &self.tenant.as_str(), &auth.actor().as_str()],
                )
                .await
                .map_err(unavailable)?;
            if deleted == 0 {
                let wrong_scope = tx
                    .query_opt(
                        "SELECT 1 FROM public.model_connection_metadata WHERE connection_id=$1",
                        &[&id],
                    )
                    .await
                    .map_err(unavailable)?;
                if wrong_scope.is_some() {
                    return Err(Error::Corrupt);
                }
            }
            return Ok(());
        }
        let supported_wire: Option<Vec<String>> =
            supported.map(|items| items.iter().map(|e| e.as_str().to_owned()).collect());
        let default_wire: Option<&str> = default.map(ThinkingEffort::as_str);
        let brand_wire: Option<&str> = brand.map(ModelVendorBrand::as_str);
        let affected = tx
            .execute(
                "INSERT INTO public.model_connection_metadata(connection_id,deployment_id,tenant_id,owner_user_id,image_input,supported_thinking_efforts,default_thinking_effort,vendor_brand,updated_at) \
                 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) \
                 ON CONFLICT (connection_id) DO UPDATE SET \
                   image_input=EXCLUDED.image_input,\
                   supported_thinking_efforts=EXCLUDED.supported_thinking_efforts,\
                   default_thinking_effort=EXCLUDED.default_thinking_effort,\
                   vendor_brand=EXCLUDED.vendor_brand,\
                   updated_at=EXCLUDED.updated_at \
                 WHERE public.model_connection_metadata.deployment_id=EXCLUDED.deployment_id \
                   AND public.model_connection_metadata.tenant_id=EXCLUDED.tenant_id \
                   AND public.model_connection_metadata.owner_user_id=EXCLUDED.owner_user_id",
                &[
                    &id,
                    &self.deployment.as_str(),
                    &self.tenant.as_str(),
                    &auth.actor().as_str(),
                    &image_input,
                    &supported_wire,
                    &default_wire,
                    &brand_wire,
                    &now,
                ],
            )
            .await
            .map_err(unavailable)?;
        if affected != 1 {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
}

async fn lock_actor(tx: &Transaction<'_>, auth: &AuthContext) -> Result<(), Error> {
    let generation = i64::try_from(auth.auth_generation().get()).map_err(|_| Error::NotVisible)?;
    let row = tx.query_opt("SELECT u.id FROM public.users u WHERE u.id=$1 AND coalesce(u.auth_generation,0)=$2 AND EXISTS(SELECT 1 FROM public.user_roles r WHERE r.user_id=u.id AND r.role IN ('user','admin')) AND NOT EXISTS(SELECT 1 FROM public.revoked_access a WHERE a.email=lower(u.email)) FOR SHARE OF u", &[&auth.actor().as_str(),&generation]).await.map_err(unavailable)?;
    row.map(|_| ()).ok_or(Error::NotVisible)
}

fn stale_snapshot(row: &ModelConnection) -> Result<Error, Error> {
    openmybot_contracts::revision::RevisionSnapshot::from_public(row.revision, row.updated_at, row)
        .map(Error::StaleSnapshot)
        .map_err(|_| Error::Corrupt)
}
fn parse_id(value: &str) -> Result<Uuid, Error> {
    if value.len() != 36 {
        return Err(Error::InvalidInput {
            field: "connection_id",
        });
    }
    Uuid::parse_str(value).map_err(|_| Error::InvalidInput {
        field: "connection_id",
    })
}
fn revision(value: i64) -> Result<(), Error> {
    if value <= 0 {
        Err(Error::InvalidInput {
            field: "expectedRevision",
        })
    } else {
        Ok(())
    }
}
async fn now(tx: &Transaction<'_>) -> Result<OffsetDateTime, Error> {
    tx.query_one("SELECT clock_timestamp()", &[])
        .await
        .map_err(unavailable)?
        .try_get(0)
        .map_err(|_| Error::Corrupt)
}
fn unavailable(_: tokio_postgres::Error) -> Error {
    Error::Unavailable
}

fn project(row: &Row) -> Result<ModelConnection, Error> {
    fn get<T: for<'a> tokio_postgres::types::FromSql<'a>>(
        row: &Row,
        field: &str,
    ) -> Result<T, Error> {
        row.try_get(field).map_err(|_| Error::Corrupt)
    }
    let protocol = match get::<String>(row, "protocol")?.as_str() {
        "openai_chat_completions" => CustomModelProtocol::OpenaiChatCompletions,
        "openai_responses" => CustomModelProtocol::OpenaiResponses,
        "anthropic_messages" => CustomModelProtocol::AnthropicMessages,
        _ => return Err(Error::Corrupt),
    };
    let stored_endpoint: String = get(row, "endpoint")?;
    let config: NormalizedModelConnection = normalize_model_configuration(
        &get::<String>(row, "name")?,
        protocol,
        &stored_endpoint,
        &get::<String>(row, "model")?,
        get(row, "enabled")?,
    )
    .map_err(|_| Error::Corrupt)?;
    if stored_endpoint != config.endpoint {
        return Err(Error::Corrupt);
    }
    let revision: i64 = get(row, "revision")?;
    if revision <= 0 {
        return Err(Error::Corrupt);
    }
    let current_secret_id: Uuid = get(row, "current_secret_id")?;
    let expected_fingerprint =
        probe_config_fingerprint(protocol, &config.endpoint, &config.model, current_secret_id);
    let probe_fingerprint: Option<String> = get(row, "probe_fingerprint")?;
    let last_probe = if probe_fingerprint.as_deref() == Some(expected_fingerprint.as_str()) {
        let outcome_str: String =
            get::<Option<String>>(row, "probe_outcome")?.ok_or(Error::Corrupt)?;
        let outcome = ModelConnectionProbeOutcome::parse(&outcome_str).ok_or(Error::Corrupt)?;
        let http_status = match get::<Option<i16>>(row, "probe_http_status")? {
            Some(status) => {
                let status = u16::try_from(status).map_err(|_| Error::Corrupt)?;
                if !(100..=599).contains(&status) {
                    return Err(Error::Corrupt);
                }
                Some(status)
            }
            None => None,
        };
        let latency_ms_i32: i32 =
            get::<Option<i32>>(row, "probe_latency_ms")?.ok_or(Error::Corrupt)?;
        let latency_ms = u32::try_from(latency_ms_i32).map_err(|_| Error::Corrupt)?;
        let tested_at: OffsetDateTime =
            get::<Option<OffsetDateTime>>(row, "probe_tested_at")?.ok_or(Error::Corrupt)?;
        Some(ModelConnectionProbeSummary {
            outcome,
            http_status,
            latency_ms,
            tested_at,
        })
    } else {
        None
    };
    let meta = decode_model_metadata(
        get::<Option<bool>>(row, "meta_image_input")?,
        get::<Option<Vec<String>>>(row, "meta_supported_thinking_efforts")?,
        get::<Option<String>>(row, "meta_default_thinking_effort")?,
        get::<Option<String>>(row, "meta_vendor_brand")?,
    )
    .map_err(|()| Error::Corrupt)?;
    Ok(ModelConnection {
        id: get::<Uuid>(row, "id")?.to_string(),
        source: ModelConnectionSource::Custom,
        name: config.name,
        protocol,
        endpoint: config.endpoint,
        model: config.model,
        enabled: config.enabled,
        revision,
        has_credential: get(row, "has_credential")?,
        created_at: get(row, "created_at")?,
        updated_at: get(row, "updated_at")?,
        last_probe,
        image_input: meta.image_input,
        supported_thinking_efforts: meta.supported_thinking_efforts,
        default_thinking_effort: meta.default_thinking_effort,
        vendor_brand: meta.vendor_brand,
    })
}

#[cfg(test)]
mod probe_unit_tests {
    use super::*;

    #[test]
    fn probe_fingerprint_tracks_protocol_endpoint_model_and_secret() {
        let secret_a = Uuid::now_v7();
        let secret_b = Uuid::now_v7();
        let base = probe_config_fingerprint(
            CustomModelProtocol::OpenaiChatCompletions,
            "https://example.test/v1/chat/completions",
            "gpt-4o",
            secret_a,
        );
        assert_eq!(base.len(), 64);
        assert_ne!(
            base,
            probe_config_fingerprint(
                CustomModelProtocol::OpenaiResponses,
                "https://example.test/v1/chat/completions",
                "gpt-4o",
                secret_a,
            )
        );
        assert_ne!(
            base,
            probe_config_fingerprint(
                CustomModelProtocol::OpenaiChatCompletions,
                "https://other.test/v1/chat/completions",
                "gpt-4o",
                secret_a,
            )
        );
        assert_ne!(
            base,
            probe_config_fingerprint(
                CustomModelProtocol::OpenaiChatCompletions,
                "https://example.test/v1/chat/completions",
                "gpt-4o-mini",
                secret_a,
            )
        );
        assert_ne!(
            base,
            probe_config_fingerprint(
                CustomModelProtocol::OpenaiChatCompletions,
                "https://example.test/v1/chat/completions",
                "gpt-4o",
                secret_b,
            )
        );
    }

    #[test]
    fn probe_limiter_enforces_single_inflight_per_user_and_per_connection_cooldown() {
        let limiter = ProbeLimiter::new(Duration::from_secs(10));
        let conn_a = Uuid::now_v7();
        let conn_b = Uuid::now_v7();

        let guard_a = limiter.try_acquire("dep", "ten", "user-1", conn_a).unwrap();
        // Same user cannot probe another connection concurrently.
        assert_eq!(
            limiter.try_acquire("dep", "ten", "user-1", conn_b).err(),
            Some(Error::RateLimited)
        );
        // Different user can probe concurrently.
        let guard_other = limiter.try_acquire("dep", "ten", "user-2", conn_a).unwrap();
        drop(guard_a);
        // After drop, conn_a is still in 10s cooldown, while conn_b is allowed.
        assert_eq!(
            limiter.try_acquire("dep", "ten", "user-1", conn_a).err(),
            Some(Error::RateLimited)
        );
        let guard_b = limiter.try_acquire("dep", "ten", "user-1", conn_b).unwrap();
        drop(guard_b);
        drop(guard_other);
    }
}
