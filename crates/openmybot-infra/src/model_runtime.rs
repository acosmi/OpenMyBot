//! Explicit custom run acceptance. Source locks never grant later credential access.

use openmybot_application::model_connections::normalize_model_configuration;
use openmybot_application::{BeginThreadRunRequest, ThreadDirectoryError as Error};
use openmybot_contracts::{
    command::ThreadRunAnchor, model_connections::CustomModelProtocol,
    thinking_effort::ThinkingEffort,
};
use time::OffsetDateTime;
use tokio_postgres::{Row, Transaction};
use uuid::Uuid;

pub(crate) struct SelectionSnapshot {
    connection_id: Uuid,
    connection_revision: i64,
    secret_id: Uuid,
    protocol: CustomModelProtocol,
    endpoint: String,
    model: String,
}

fn corrupt() -> Error {
    Error::Corrupt {
        field: "model_selection",
    }
}
fn value<T: for<'a> tokio_postgres::types::FromSql<'a>>(row: &Row, name: &str) -> Result<T, Error> {
    row.try_get(name).map_err(|_| corrupt())
}

pub(crate) async fn validate_actor(
    tx: &Transaction<'_>,
    request: &BeginThreadRunRequest,
) -> Result<(), Error> {
    let Some(selection) = &request.command.model_selection else {
        return Ok(());
    };
    if !selection.is_valid() {
        return Err(Error::InvalidInput {
            field: "model_selection",
        });
    }
    let generation = i64::try_from(request.auth_generation.get()).map_err(|_| Error::NotVisible)?;
    let row = tx.query_opt("SELECT u.id FROM public.users u WHERE u.id=$1 AND coalesce(u.auth_generation,0)=$2
        AND EXISTS(SELECT 1 FROM public.user_roles ur WHERE ur.user_id=u.id AND ur.role IN ('user','admin'))
        AND NOT EXISTS(SELECT 1 FROM public.revoked_access ra WHERE ra.email=lower(u.email)) FOR SHARE OF u",
        &[&request.actor.as_str(), &generation]).await.map_err(|_| Error::Unavailable)?;
    row.map(|_| ()).ok_or(Error::NotVisible)
}

/// Validate the new target before creating a thread; a visible remote target is a bad selection.
pub(crate) async fn validate_target(
    tx: &Transaction<'_>,
    request: &BeginThreadRunRequest,
) -> Result<(), Error> {
    let channel = match &request.command.anchor {
        ThreadRunAnchor::DirectBot => None,
        ThreadRunAnchor::Channel { channel_id } => Some(channel_id.as_str()),
    };
    let row = tx
        .query_opt(
            "SELECT a.type::text AS agent_type FROM public.agents a
        JOIN public.agent_profiles p ON p.agent_id=a.id
        LEFT JOIN public.deployment_packages dp ON dp.id=a.package_id
        WHERE a.id=$1 AND p.deleted_at IS NULL AND (a.package_id IS NULL OR dp.tenant_id=$3)
          AND (p.visibility='public' OR p.owner_user_id=$2 OR EXISTS(
            SELECT 1 FROM public.user_roles ur WHERE ur.user_id=$2 AND ur.role='admin'))
          AND ($4::text IS NULL OR EXISTS(SELECT 1 FROM public.channels c
            JOIN public.channel_memberships cm ON cm.channel_id=c.id AND cm.user_id=$2
            JOIN public.channel_agents ca ON ca.channel_id=c.id AND ca.agent_id=a.id
            LEFT JOIN public.deployment_packages cp ON cp.id=c.package_id
            WHERE c.id=$4 AND (c.package_id IS NULL OR cp.tenant_id=$3)))",
            &[
                &request.command.bot_id.as_str(),
                &request.actor.as_str(),
                &request.tenant.as_str(),
                &channel,
            ],
        )
        .await
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::NotVisible)?;
    if value::<String>(&row, "agent_type")? != "built_in" {
        return Err(Error::InvalidInput {
            field: "model_selection",
        });
    }
    Ok(())
}

/// Historical replay requires current thread visibility but does not reselect a source object.
pub(crate) async fn validate_thread(
    tx: &Transaction<'_>,
    request: &BeginThreadRunRequest,
) -> Result<(), Error> {
    let visible: bool = tx.query_one("SELECT EXISTS(SELECT 1 FROM public.threads t
        WHERE t.thread_id=$1 AND t.deployment_id=$2 AND t.tenant_id=$3 AND t.status<>'deleted'
        AND ((t.anchor_kind='direct_bot' AND EXISTS(SELECT 1 FROM public.thread_memberships tm
          WHERE tm.thread_id=t.thread_id AND tm.user_id=$4)) OR (t.anchor_kind='channel' AND EXISTS(
          SELECT 1 FROM public.channels c JOIN public.channel_memberships cm ON cm.channel_id=c.id
          LEFT JOIN public.deployment_packages cp ON cp.id=c.package_id
          WHERE c.id=t.anchor_id AND cm.user_id=$4 AND (c.package_id IS NULL OR cp.tenant_id=$3))))) AS visible",
        &[&request.command.thread_id.as_str(), &request.deployment.as_str(), &request.tenant.as_str(), &request.actor.as_str()])
        .await.map_err(|_| Error::Unavailable)?.try_get("visible").map_err(|_| corrupt())?;
    if !visible {
        return Err(Error::NotVisible);
    }
    Ok(())
}

/// Lock order after user/thread/lease/skills: connection, then its current active secret.
async fn validate_custom_thinking_effort(
    tx: &Transaction<'_>,
    connection_id: Uuid,
    deployment: &str,
    tenant: &str,
    actor: &str,
    requested: ThinkingEffort,
) -> Result<(), Error> {
    let row = tx
        .query_opt(
            "SELECT supported_thinking_efforts
             FROM public.model_connection_metadata
             WHERE connection_id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4
             FOR SHARE",
            &[&connection_id, &deployment, &tenant, &actor],
        )
        .await
        .map_err(|_| Error::Unavailable)?;
    let Some(row) = row else {
        return Err(Error::InvalidInput {
            field: "thinking_effort",
        });
    };
    let raw: Option<Vec<String>> =
        row.try_get("supported_thinking_efforts")
            .map_err(|_| Error::Corrupt {
                field: "thinking_effort",
            })?;
    let Some(raw_vec) = raw else {
        return Err(Error::InvalidInput {
            field: "thinking_effort",
        });
    };
    let mut parsed = Vec::with_capacity(raw_vec.len());
    for item in &raw_vec {
        let effort = ThinkingEffort::parse(item).ok_or(Error::Corrupt {
            field: "thinking_effort",
        })?;
        parsed.push(effort);
    }
    if !ThinkingEffort::is_valid_supported_list(&parsed) {
        return Err(Error::Corrupt {
            field: "thinking_effort",
        });
    }
    if parsed.contains(&requested) {
        Ok(())
    } else {
        Err(Error::InvalidInput {
            field: "thinking_effort",
        })
    }
}

pub(crate) async fn resolve(
    tx: &Transaction<'_>,
    request: &BeginThreadRunRequest,
    admission: &crate::recovery_control::RecoveryWorkerLease<'_>,
) -> Result<Option<SelectionSnapshot>, Error> {
    let Some(selection) = &request.command.model_selection else {
        if request.command.thinking_effort.is_some() {
            return Err(Error::InvalidInput {
                field: "thinking_effort",
            });
        }
        return Ok(None);
    };
    let id = Uuid::parse_str(&selection.connection_id).map_err(|_| Error::InvalidInput {
        field: "model_selection",
    })?;
    // Target, current membership, source ownership and source configuration share this SQL snapshot.
    let row = tx.query_opt("SELECT c.id,c.revision,c.current_secret_id,c.name,c.protocol,c.endpoint,c.model
        FROM public.model_connections c
        WHERE c.id=$1 AND c.deployment_id=$2 AND c.tenant_id=$3 AND c.owner_user_id=$4
          AND c.deleted_at IS NULL AND c.enabled
          AND EXISTS(SELECT 1 FROM public.threads t JOIN public.agents a ON a.id=$6
            JOIN public.agent_profiles p ON p.agent_id=a.id
            LEFT JOIN public.deployment_packages dp ON dp.id=a.package_id
            WHERE t.thread_id=$5 AND t.deployment_id=$2 AND t.tenant_id=$3 AND t.status='active'
              AND a.type='built_in' AND p.deleted_at IS NULL AND (a.package_id IS NULL OR dp.tenant_id=$3)
              AND (p.visibility='public' OR p.owner_user_id=$4 OR EXISTS(
                SELECT 1 FROM public.user_roles ur WHERE ur.user_id=$4 AND ur.role='admin'))
              AND ((t.anchor_kind='direct_bot' AND t.anchor_id=a.id AND EXISTS(
                SELECT 1 FROM public.thread_memberships tm WHERE tm.thread_id=t.thread_id AND tm.user_id=$4))
                OR (t.anchor_kind='channel' AND EXISTS(SELECT 1 FROM public.channels ch
                  JOIN public.channel_memberships cm ON cm.channel_id=ch.id AND cm.user_id=$4
                  JOIN public.channel_agents ca ON ca.channel_id=ch.id AND ca.agent_id=a.id
                  LEFT JOIN public.deployment_packages cp ON cp.id=ch.package_id
                  WHERE ch.id=t.anchor_id AND (ch.package_id IS NULL OR cp.tenant_id=$3)))))
        FOR SHARE OF c", &[&id,&request.deployment.as_str(),&request.tenant.as_str(),&request.actor.as_str(),
            &request.command.thread_id.as_str(),&request.command.bot_id.as_str()])
        .await.map_err(|_| Error::Unavailable)?.ok_or(Error::NotVisible)?;
    let revision = value::<i64>(&row, "revision")?;
    if revision != selection.expected_revision {
        return Err(Error::RequestConflict);
    }
    let secret_id: Uuid = value(&row, "current_secret_id")?;
    tx.query_opt(
        "SELECT s.id FROM public.model_connection_secrets s
        WHERE s.id=$1 AND s.connection_id=$2 AND s.deployment_id=$3 AND s.tenant_id=$4
          AND s.owner_user_id=$5 AND s.retired_at IS NULL FOR SHARE OF s",
        &[
            &secret_id,
            &id,
            &request.deployment.as_str(),
            &request.tenant.as_str(),
            &request.actor.as_str(),
        ],
    )
    .await
    .map_err(|_| Error::Unavailable)?
    .ok_or_else(corrupt)?;
    require_model_confirmed(tx, &id, admission).await?;
    let protocol = match value::<String>(&row, "protocol")?.as_str() {
        "openai_chat_completions" => CustomModelProtocol::OpenaiChatCompletions,
        "openai_responses" => CustomModelProtocol::OpenaiResponses,
        "anthropic_messages" => CustomModelProtocol::AnthropicMessages,
        _ => return Err(corrupt()),
    };
    let endpoint: String = value(&row, "endpoint")?;
    let normalized = normalize_model_configuration(
        &value::<String>(&row, "name")?,
        protocol,
        &endpoint,
        &value::<String>(&row, "model")?,
        true,
    )
    .map_err(|_| corrupt())?;
    if normalized.endpoint != endpoint {
        return Err(corrupt());
    }
    if let Some(requested) = request.command.thinking_effort {
        validate_custom_thinking_effort(
            tx,
            id,
            request.deployment.as_str(),
            request.tenant.as_str(),
            request.actor.as_str(),
            requested,
        )
        .await?;
    }
    Ok(Some(SelectionSnapshot {
        connection_id: id,
        connection_revision: revision,
        secret_id,
        protocol,
        endpoint,
        model: normalized.model,
    }))
}

/// The restored logical connection, not its rotating secret row, is the source.
/// Shared by the legacy and v2 acceptance; the lease is rechecked after the read.
async fn require_model_confirmed(
    tx: &Transaction<'_>,
    connection: &Uuid,
    admission: &crate::recovery_control::RecoveryWorkerLease<'_>,
) -> Result<(), Error> {
    crate::restore_reconfirmation::require_confirmed_before(
        tx,
        crate::restore_reconfirmation::RequirementSource {
            cohort: admission.restore_cohort(),
            kind: crate::restore_reconfirmation::RequirementKind::ModelSecret,
            source_ref: &connection.to_string(),
        },
        admission.deadline(),
    )
    .await
    .map_err(|error| match error {
        crate::restore_reconfirmation::RestoreReconfirmationError::NotConfirmed => {
            Error::NotVisible
        }
        _ => Error::Unavailable,
    })?;
    admission
        .verify_current_before(admission.deadline())
        .map_err(|_| Error::Unavailable)
}

pub(crate) async fn insert(
    tx: &Transaction<'_>,
    request: &BeginThreadRunRequest,
    snapshot: &SelectionSnapshot,
    now: OffsetDateTime,
) -> Result<(), Error> {
    let generation = i64::try_from(request.auth_generation.get()).map_err(|_| Error::NotVisible)?;
    let affected = tx.execute("INSERT INTO public.run_model_selections(run_id,deployment_id,tenant_id,owner_user_id,
        auth_generation,connection_id,connection_revision,secret_id,protocol,endpoint,model,created_at)
        SELECT r.run_id,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12 FROM public.runs r
        JOIN public.threads t ON t.thread_id=r.thread_id WHERE r.run_id=$1 AND r.actor_id=$4
          AND t.deployment_id=$2 AND t.tenant_id=$3 AND r.thread_id=$13 AND r.bot_id=$14",
        &[&request.command.run_id.as_str(),&request.deployment.as_str(),&request.tenant.as_str(),&request.actor.as_str(),
          &generation,&snapshot.connection_id,&snapshot.connection_revision,&snapshot.secret_id,
          &snapshot.protocol.as_str(),&snapshot.endpoint,&snapshot.model,&now,
          &request.command.thread_id.as_str(),&request.command.bot_id.as_str()])
        .await.map_err(|_| Error::Unavailable)?;
    if affected != 1 {
        return Err(corrupt());
    }
    Ok(())
}

/// Current source material stays inside Infra. Ciphertext is never projected into a request.
pub(crate) struct LoadedSelection {
    pub(crate) binding: openmybot_application::RunModelBinding,
    pub(crate) has_cost_cap: bool,
    pub(crate) encrypted_value: zeroize::Zeroizing<String>,
}

/// Read-only context validation takes no authority row locks and cannot authorize a send.
/// Each read ends before the next one; the final source statement repeats current actor predicates.
pub(crate) async fn load_selection_for_context(
    client: &tokio_postgres::Client,
    deployment: &openmybot_contracts::ids::DeploymentId,
    tenant: &openmybot_contracts::ids::TenantId,
    lease: &openmybot_application::RunExecutionLease,
) -> Result<Option<openmybot_application::RunModelBinding>, openmybot_application::AgentContextError>
{
    if classify_selection_storage(client, deployment, tenant, lease).await?
        == StoredSelectionKind::V2
    {
        return Err(openmybot_application::AgentContextError::Corrupt {
            field: "model_dataset_binding",
        });
    }
    load_selection(
        client,
        deployment,
        tenant,
        lease,
        SelectionPurpose::ContextCheck,
    )
    .await
    .map(|value| value.map(|loaded| loaded.binding))
}

/// A real start owns a guarded transaction and takes user → connection → current secret SHARE.
/// Both immutable intent and snapshot must exist; neither missing half means a legacy route.
pub(crate) async fn load_current_selection(
    tx: &Transaction<'_>,
    deployment: &openmybot_contracts::ids::DeploymentId,
    tenant: &openmybot_contracts::ids::TenantId,
    lease: &openmybot_application::RunExecutionLease,
) -> Result<Option<LoadedSelection>, openmybot_application::AgentContextError> {
    if classify_selection_storage(tx, deployment, tenant, lease).await? == StoredSelectionKind::V2 {
        return Err(openmybot_application::AgentContextError::Corrupt {
            field: "model_dataset_binding",
        });
    }
    load_selection(
        tx,
        deployment,
        tenant,
        lease,
        SelectionPurpose::AuthorizedStart,
    )
    .await
}

#[derive(Clone, Copy)]
enum SelectionPurpose {
    ContextCheck,
    AuthorizedStart,
}
impl SelectionPurpose {
    fn statement(self, query: &'static str, lock: &'static str) -> std::borrow::Cow<'static, str> {
        match self {
            Self::ContextCheck => std::borrow::Cow::Borrowed(query),
            Self::AuthorizedStart => std::borrow::Cow::Owned(format!("{query}{lock}")),
        }
    }
}

async fn load_selection<C: tokio_postgres::GenericClient + Sync>(
    tx: &C,
    deployment: &openmybot_contracts::ids::DeploymentId,
    tenant: &openmybot_contracts::ids::TenantId,
    lease: &openmybot_application::RunExecutionLease,
    purpose: SelectionPurpose,
) -> Result<Option<LoadedSelection>, openmybot_application::AgentContextError> {
    use openmybot_application::AgentContextError as ContextError;
    use openmybot_contracts::model_connections::RunModelSelection;
    let bad = || ContextError::Corrupt {
        field: "model_selection",
    };
    let initial = tx.query_opt("SELECT s.*,
        coalesce(input.content ? 'modelSelection',false) AS has_intent,
        input.content->'modelSelection' AS intent,
        input.run_id AS input_run_id,input.thread_id AS input_thread_id,input.actor_id AS input_actor_id,
        input.role AS input_role
        FROM public.runs r JOIN public.threads t ON t.thread_id=r.thread_id
        LEFT JOIN public.messages input ON input.message_id=r.run_id||':input'
        LEFT JOIN public.run_model_selections s ON s.run_id=r.run_id
        WHERE r.run_id=$1 AND r.thread_id=$2 AND r.bot_id=$3 AND r.actor_id=$4
          AND r.fencing_token=$5 AND r.status='running' AND t.deployment_id=$6 AND t.tenant_id=$7
          AND t.status='active'",
        &[&lease.run_id().as_str(),&lease.thread_id().as_str(),&lease.bot_id().as_str(),&lease.actor_id().as_str(),
          &lease.fencing().get(),&deployment.as_str(),&tenant.as_str()])
        .await.map_err(|_| ContextError::Unavailable)?.ok_or(ContextError::Stale)?;
    // Detect explicit intent by exact input identity only. Corrupt metadata must never hide
    // the marker and turn a missing snapshot into a legacy route.
    let has_intent: bool = initial.try_get("has_intent").map_err(|_| bad())?;
    let snapshot_id: Option<String> = initial.try_get("run_id").map_err(|_| bad())?;
    if !has_intent && snapshot_id.is_none() {
        return Ok(None);
    }
    if !has_intent
        || snapshot_id.is_none()
        || initial
            .try_get::<_, Option<String>>("input_role")
            .map_err(|_| bad())?
            .as_deref()
            != Some("user")
    {
        return Err(bad());
    }
    let intent: serde_json::Value = initial.try_get("intent").map_err(|_| bad())?;
    let selection: RunModelSelection = serde_json::from_value(intent.clone()).map_err(|_| bad())?;
    let stored =
        crate::db::tables::run_model_selections::Row::try_from(&initial).map_err(|_| bad())?;
    let generation = u64::try_from(stored.auth_generation).map_err(|_| bad())?;
    if stored.run_id != lease.run_id().as_str()
        || stored.deployment_id != deployment.as_str()
        || stored.tenant_id != tenant.as_str()
        || stored.owner_user_id != lease.actor_id().as_str()
        || Uuid::parse_str(&selection.connection_id).map_err(|_| bad())? != stored.connection_id
        || selection.expected_revision != stored.connection_revision
        || initial
            .try_get::<_, Option<String>>("input_run_id")
            .map_err(|_| bad())?
            .as_deref()
            != Some(lease.run_id().as_str())
        || initial
            .try_get::<_, Option<String>>("input_thread_id")
            .map_err(|_| bad())?
            .as_deref()
            != Some(lease.thread_id().as_str())
        || initial
            .try_get::<_, Option<String>>("input_actor_id")
            .map_err(|_| bad())?
            .as_deref()
            != Some(lease.actor_id().as_str())
    {
        return Err(bad());
    }
    tx.query_opt(purpose.statement("SELECT u.id FROM public.users u WHERE u.id=$1 AND coalesce(u.auth_generation,0)=$2
        AND EXISTS(SELECT 1 FROM public.user_roles ur WHERE ur.user_id=u.id AND ur.role IN ('user','admin'))
        AND NOT EXISTS(SELECT 1 FROM public.revoked_access ra WHERE ra.email=lower(u.email))", " FOR SHARE OF u").as_ref(),
        &[&lease.actor_id().as_str(),&stored.auth_generation]).await.map_err(|_| ContextError::Unavailable)?
        .ok_or(ContextError::Stale)?;
    let current = tx.query_opt(purpose.statement("SELECT c.name,c.protocol,c.endpoint,c.model,
        (r.budget_cost_currency IS NOT NULL OR r.budget_max_cost_micro_units IS NOT NULL) AS has_cost_cap
        FROM public.model_connections c
        JOIN public.run_model_selections s ON s.connection_id=c.id AND s.run_id=$1
        JOIN public.runs r ON r.run_id=s.run_id JOIN public.threads t ON t.thread_id=r.thread_id
        JOIN public.messages input ON input.message_id=r.run_id||':input'
        JOIN public.agents a ON a.id=r.bot_id JOIN public.agent_profiles p ON p.agent_id=a.id
        LEFT JOIN public.deployment_packages dp ON dp.id=a.package_id
        WHERE r.run_id=$1 AND r.thread_id=$2 AND r.bot_id=$3 AND r.actor_id=$4 AND r.fencing_token=$5
          AND r.status='running' AND t.deployment_id=$6 AND t.tenant_id=$7 AND t.status='active'
          AND EXISTS(SELECT 1 FROM public.users u WHERE u.id=$4 AND coalesce(u.auth_generation,0)=$8
            AND EXISTS(SELECT 1 FROM public.user_roles ur WHERE ur.user_id=u.id AND ur.role IN ('user','admin'))
            AND NOT EXISTS(SELECT 1 FROM public.revoked_access ra WHERE ra.email=lower(u.email)))
          AND EXISTS(SELECT 1 FROM public.thread_leases l WHERE l.thread_id=t.thread_id
            AND l.fencing_token=r.fencing_token AND l.expires_at>clock_timestamp())
          AND input.role='user' AND input.run_id=r.run_id AND input.thread_id=t.thread_id AND input.actor_id=r.actor_id
          AND input.content->'modelSelection'=$15::jsonb
          AND s.deployment_id=$6 AND s.tenant_id=$7 AND s.owner_user_id=$4 AND s.auth_generation=$8
          AND s.connection_id=$9 AND s.connection_revision=$10 AND s.secret_id=$11
          AND s.protocol=$12 AND s.endpoint=$13 AND s.model=$14 AND s.created_at=r.created_at
          AND c.deployment_id=$6 AND c.tenant_id=$7 AND c.owner_user_id=$4
          AND c.revision=s.connection_revision AND c.current_secret_id=s.secret_id
          AND c.protocol=s.protocol AND c.endpoint=s.endpoint AND c.model=s.model
          AND c.enabled AND c.deleted_at IS NULL
          AND a.type='built_in' AND p.deleted_at IS NULL AND (a.package_id IS NULL OR dp.tenant_id=$7)
          AND (p.visibility='public' OR p.owner_user_id=$4 OR EXISTS(
            SELECT 1 FROM public.user_roles ur WHERE ur.user_id=$4 AND ur.role='admin'))
          AND ((t.anchor_kind='direct_bot' AND t.anchor_id=a.id AND EXISTS(
            SELECT 1 FROM public.thread_memberships tm WHERE tm.thread_id=t.thread_id AND tm.user_id=$4))
            OR (t.anchor_kind='channel' AND EXISTS(SELECT 1 FROM public.channels ch
              JOIN public.channel_memberships cm ON cm.channel_id=ch.id AND cm.user_id=$4
              JOIN public.channel_agents ca ON ca.channel_id=ch.id AND ca.agent_id=a.id
              LEFT JOIN public.deployment_packages cp ON cp.id=ch.package_id
              WHERE ch.id=t.anchor_id AND (ch.package_id IS NULL OR cp.tenant_id=$7))))
        ", " FOR SHARE OF c").as_ref(),
        &[&lease.run_id().as_str(),&lease.thread_id().as_str(),&lease.bot_id().as_str(),&lease.actor_id().as_str(),
          &lease.fencing().get(),&deployment.as_str(),&tenant.as_str(),&stored.auth_generation,&stored.connection_id,
          &stored.connection_revision,&stored.secret_id,&stored.protocol,&stored.endpoint,&stored.model,&intent])
        .await.map_err(|_| ContextError::Unavailable)?.ok_or(ContextError::Stale)?;
    let secret = tx
        .query_opt(
            purpose
                .statement(
                    "SELECT s.encrypted_value FROM public.model_connection_secrets s
        WHERE s.id=$1 AND s.connection_id=$2 AND s.deployment_id=$3 AND s.tenant_id=$4
          AND s.owner_user_id=$5 AND s.retired_at IS NULL",
                    " FOR SHARE OF s",
                )
                .as_ref(),
            &[
                &stored.secret_id,
                &stored.connection_id,
                &deployment.as_str(),
                &tenant.as_str(),
                &lease.actor_id().as_str(),
            ],
        )
        .await
        .map_err(|_| ContextError::Unavailable)?
        .ok_or(ContextError::Stale)?;
    let protocol = match stored.protocol.as_str() {
        "openai_chat_completions" => CustomModelProtocol::OpenaiChatCompletions,
        "openai_responses" => CustomModelProtocol::OpenaiResponses,
        "anthropic_messages" => CustomModelProtocol::AnthropicMessages,
        _ => return Err(bad()),
    };
    let name: String = current.try_get("name").map_err(|_| bad())?;
    let normalized =
        normalize_model_configuration(&name, protocol, &stored.endpoint, &stored.model, true)
            .map_err(|_| bad())?;
    if normalized.endpoint != stored.endpoint {
        return Err(bad());
    }
    let binding = openmybot_application::RunModelBinding::from_verified_snapshot(
        lease,
        deployment.clone(),
        tenant.clone(),
        openmybot_contracts::auth::AuthGeneration::new(generation),
        selection,
        stored.secret_id.to_string(),
        normalized,
    )?;
    Ok(Some(LoadedSelection {
        binding,
        has_cost_cap: current.try_get("has_cost_cap").map_err(|_| bad())?,
        encrypted_value: zeroize::Zeroizing::new(
            secret.try_get("encrypted_value").map_err(|_| bad())?,
        ),
    }))
}

/// This classification only chooses a reader. It never establishes model authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StoredSelectionKind {
    None,
    Legacy,
    V2,
}

pub(crate) async fn classify_selection_storage<C: tokio_postgres::GenericClient + Sync>(
    tx: &C,
    deployment: &openmybot_contracts::ids::DeploymentId,
    tenant: &openmybot_contracts::ids::TenantId,
    lease: &openmybot_application::RunExecutionLease,
) -> Result<StoredSelectionKind, openmybot_application::AgentContextError> {
    use openmybot_application::AgentContextError as E;
    use openmybot_contracts::versioned_model_selection::VersionedRunModelSelection;
    let bad = || E::Corrupt {
        field: "model_selection_storage",
    };
    let row = tx
        .query_opt(
            "SELECT
        coalesce(m.content ? 'modelSelection',false) AS has_intent,
        m.content->'modelSelection' AS intent,m.role AS input_role,
        m.run_id AS input_run,m.thread_id AS input_thread,m.actor_id AS input_actor,
        EXISTS(SELECT 1 FROM public.run_model_selections s WHERE s.run_id=r.run_id) AS has_v1
        FROM public.runs r JOIN public.threads t ON t.thread_id=r.thread_id
        LEFT JOIN public.messages m ON m.message_id=r.run_id||':input'
        WHERE r.run_id=$1 AND r.thread_id=$2 AND r.bot_id=$3 AND r.actor_id=$4
          AND r.fencing_token=$5 AND r.status='running' AND t.deployment_id=$6
          AND t.tenant_id=$7 AND t.status='active'",
            &[
                &lease.run_id().as_str(),
                &lease.thread_id().as_str(),
                &lease.bot_id().as_str(),
                &lease.actor_id().as_str(),
                &lease.fencing().get(),
                &deployment.as_str(),
                &tenant.as_str(),
            ],
        )
        .await
        .map_err(|_| E::Unavailable)?
        .ok_or(E::Stale)?;
    // Old constructors may still be used against an older supported native prefix. The
    // new table's absence cannot itself turn a v2 marker into an unselected route.
    let exists: bool = tx
        .query_one(
            "SELECT to_regclass('openbot_internal.run_model_selection_v2_snapshots') IS NOT NULL",
            &[],
        )
        .await
        .map_err(|_| E::Unavailable)?
        .try_get(0)
        .map_err(|_| bad())?;
    let has_v2: bool = if exists {
        tx.query_one("SELECT EXISTS(SELECT 1 FROM openbot_internal.run_model_selection_v2_snapshots WHERE run_id=$1)",
            &[&lease.run_id().as_str()]).await.map_err(|_| E::Unavailable)?
            .try_get(0).map_err(|_| bad())?
    } else {
        false
    };
    let has_v1: bool = row.try_get("has_v1").map_err(|_| bad())?;
    let has_intent: bool = row.try_get("has_intent").map_err(|_| bad())?;
    // Old unselected runs can carry their real user input under any message ID.
    // Only explicit-selection storage requires the new exact run_id:input identity.
    if !has_intent && !has_v1 && !has_v2 {
        return Ok(StoredSelectionKind::None);
    }
    if row
        .try_get::<_, Option<String>>("input_role")
        .map_err(|_| bad())?
        .as_deref()
        != Some("user")
        || row
            .try_get::<_, Option<String>>("input_run")
            .map_err(|_| bad())?
            .as_deref()
            != Some(lease.run_id().as_str())
        || row
            .try_get::<_, Option<String>>("input_thread")
            .map_err(|_| bad())?
            .as_deref()
            != Some(lease.thread_id().as_str())
        || row
            .try_get::<_, Option<String>>("input_actor")
            .map_err(|_| bad())?
            .as_deref()
            != Some(lease.actor_id().as_str())
    {
        return Err(bad());
    }
    if !has_intent || has_v1 == has_v2 {
        return Err(bad());
    }
    let intent: serde_json::Value = row.try_get("intent").map_err(|_| bad())?;
    let selection: VersionedRunModelSelection =
        serde_json::from_value(intent).map_err(|_| bad())?;
    match selection {
        VersionedRunModelSelection::V1(value) if has_v1 && value.is_valid() => {
            Ok(StoredSelectionKind::Legacy)
        }
        VersionedRunModelSelection::V2(value)
            if has_v2 && VersionedRunModelSelection::V2(value.clone()).is_valid() =>
        {
            use openmybot_contracts::versioned_model_selection::ModelSelectionIntentSource;
            match value.source() {
                ModelSelectionIntentSource::Custom
                | ModelSelectionIntentSource::SdkGateway
                | ModelSelectionIntentSource::AccountBridge => Ok(StoredSelectionKind::V2),
            }
        }
        _ => Err(bad()),
    }
}

fn valid_sdk_model_name(model: &str) -> bool {
    !model.is_empty()
        && model.len()
            <= openmybot_contracts::sdk_gateway_model_catalog::MAX_SDK_GATEWAY_MODEL_BYTES
        && model.trim() == model
        && !model.chars().any(char::is_control)
}

fn valid_sdk_account_subject(subject: &str) -> bool {
    !subject.is_empty() && subject.len() <= 256 && !subject.chars().any(char::is_control)
}

fn valid_account_bridge_model_name(model: &str) -> bool {
    !model.is_empty()
        && model.len() <= openmybot_contracts::account_bridge::MAX_ACCOUNT_BRIDGE_MODEL_BYTES
        && model.trim() == model
        && !model.chars().any(char::is_control)
}

fn valid_account_bridge_account_subject(subject: &str) -> bool {
    !subject.is_empty()
        && subject.len() <= openmybot_contracts::account_bridge::MAX_ACCOUNT_BRIDGE_ACCOUNT_ID_BYTES
        && !subject.chars().any(char::is_control)
}

fn validate_account_bridge_model_id_shape(
    intent: &openmybot_contracts::versioned_model_selection::RunModelSelectionV2,
) -> Result<(Uuid, &str), Error> {
    let id = Uuid::parse_str(intent.connection_id()).map_err(|_| Error::InvalidInput {
        field: "model_selection",
    })?;
    let canonical_id = id.to_string();
    if intent.connection_id() != canonical_id {
        return Err(Error::InvalidInput {
            field: "model_selection",
        });
    }
    let prefix = format!("account_bridge:{canonical_id}:");
    let Some(model) = intent.model_id().strip_prefix(&prefix) else {
        return Err(Error::InvalidInput {
            field: "model_selection",
        });
    };
    if !valid_account_bridge_model_name(model) {
        return Err(Error::InvalidInput {
            field: "model_selection",
        });
    }
    Ok((id, model))
}

fn is_canonical_https_origin(endpoint: &str) -> bool {
    !endpoint.is_empty()
        && endpoint.len()
            <= openmybot_contracts::model_connections::MAX_MODEL_CONNECTION_ENDPOINT_BYTES
        && endpoint.trim() == endpoint
        && !endpoint.chars().any(char::is_control)
        && url::Url::parse(endpoint).is_ok_and(|parsed| {
            parsed.scheme() == "https"
                && parsed.host_str().is_some()
                && parsed.username().is_empty()
                && parsed.password().is_none()
                && parsed.query().is_none()
                && parsed.fragment().is_none()
                && parsed.path() == "/"
                && parsed.origin().ascii_serialization() == endpoint
        })
}

fn validate_sdk_gateway_model_id_shape(
    intent: &openmybot_contracts::versioned_model_selection::RunModelSelectionV2,
) -> Result<(Uuid, &str), Error> {
    let id = Uuid::parse_str(intent.connection_id()).map_err(|_| Error::InvalidInput {
        field: "model_selection",
    })?;
    let canonical_id = id.to_string();
    if intent.connection_id() != canonical_id {
        return Err(Error::InvalidInput {
            field: "model_selection",
        });
    }
    let prefix = format!("sdk_gateway:{canonical_id}:");
    let Some(model) = intent.model_id().strip_prefix(&prefix) else {
        return Err(Error::InvalidInput {
            field: "model_selection",
        });
    };
    if !valid_sdk_model_name(model) {
        return Err(Error::InvalidInput {
            field: "model_selection",
        });
    }
    Ok((id, model))
}

pub(crate) async fn validate_actor_v2(
    tx: &Transaction<'_>,
    request: &openmybot_application::BeginThreadRunV2Request,
) -> Result<(), Error> {
    use openmybot_contracts::versioned_model_selection::{
        ModelSelectionIntentSource, VersionedRunModelSelection,
    };
    if !VersionedRunModelSelection::V2(request.command.model_selection.clone()).is_valid() {
        return Err(Error::InvalidInput {
            field: "model_selection",
        });
    }
    match request.command.model_selection.source() {
        ModelSelectionIntentSource::Custom => {}
        ModelSelectionIntentSource::SdkGateway => {
            validate_sdk_gateway_model_id_shape(&request.command.model_selection)?;
        }
        ModelSelectionIntentSource::AccountBridge => {
            validate_account_bridge_model_id_shape(&request.command.model_selection)?;
        }
    }
    let generation = i64::try_from(request.auth_generation.get()).map_err(|_| Error::NotVisible)?;
    tx.query_opt("SELECT u.id FROM public.users u WHERE u.id=$1 AND coalesce(u.auth_generation,0)=$2
        AND EXISTS(SELECT 1 FROM public.user_roles ur WHERE ur.user_id=u.id AND ur.role IN ('user','admin'))
        AND NOT EXISTS(SELECT 1 FROM public.revoked_access ra WHERE ra.email=lower(u.email)) FOR SHARE OF u",
        &[&request.actor.as_str(),&generation]).await.map_err(|_| Error::Unavailable)?
        .ok_or(Error::NotVisible)?;
    if !lock_v2_roles(
        tx,
        request.actor.as_str(),
        SelectionPurpose::AuthorizedStart,
    )
    .await
    .map_err(|_| Error::Unavailable)?
    {
        return Err(Error::NotVisible);
    }
    Ok(())
}

// Only current positive authority rows are locked. An absence (revoked_access) is
// observed again in the final single-statement predicate, never called a row lock.
async fn lock_v2_roles(
    tx: &Transaction<'_>,
    actor: &str,
    purpose: SelectionPurpose,
) -> Result<bool, tokio_postgres::Error> {
    tx.query(
        purpose
            .statement(
                "SELECT ur.role FROM public.user_roles ur
        WHERE ur.user_id=$1 AND ur.role IN ('user','admin') ORDER BY ur.role",
                " FOR SHARE OF ur",
            )
            .as_ref(),
        &[&actor],
    )
    .await
    .map(|rows| !rows.is_empty())
}

async fn lock_v2_agent_package(
    tx: &Transaction<'_>,
    bot: &str,
    tenant: &str,
    packaged: bool,
    purpose: SelectionPurpose,
) -> Result<bool, tokio_postgres::Error> {
    if !packaged {
        return Ok(true);
    }
    tx.query_opt(
        purpose
            .statement(
                "SELECT dp.id FROM public.deployment_packages dp
        JOIN public.agents a ON a.package_id=dp.id
        WHERE a.id=$1 AND dp.tenant_id=$2",
                " FOR SHARE OF dp",
            )
            .as_ref(),
        &[&bot, &tenant],
    )
    .await
    .map(|row| row.is_some())
}

async fn lock_v2_anchor_membership(
    tx: &Transaction<'_>,
    bot: &str,
    actor: &str,
    tenant: &str,
    thread: Option<&str>,
    channel: Option<&str>,
    purpose: SelectionPurpose,
) -> Result<bool, tokio_postgres::Error> {
    if let Some(channel) = channel {
        let row = tx
            .query_opt(
                purpose
                    .statement(
                        "SELECT c.package_id IS NOT NULL AS packaged
            FROM public.channels c
            JOIN public.channel_memberships cm ON cm.channel_id=c.id AND cm.user_id=$2
            JOIN public.channel_agents ca ON ca.channel_id=c.id AND ca.agent_id=$3
            LEFT JOIN public.deployment_packages cp ON cp.id=c.package_id
            WHERE c.id=$1 AND (c.package_id IS NULL OR cp.tenant_id=$4)",
                        " FOR SHARE OF c,cm,ca",
                    )
                    .as_ref(),
                &[&channel, &actor, &bot, &tenant],
            )
            .await?;
        let Some(row) = row else {
            return Ok(false);
        };
        let packaged: bool = row.get("packaged");
        if packaged {
            return tx
                .query_opt(
                    purpose
                        .statement(
                            "SELECT cp.id FROM public.deployment_packages cp
                JOIN public.channels c ON c.package_id=cp.id WHERE c.id=$1 AND cp.tenant_id=$2",
                            " FOR SHARE OF cp",
                        )
                        .as_ref(),
                    &[&channel, &tenant],
                )
                .await
                .map(|row| row.is_some());
        }
    } else if let Some(thread) = thread {
        return tx
            .query_opt(
                purpose
                    .statement(
                        "SELECT tm.thread_id FROM public.thread_memberships tm
            WHERE tm.thread_id=$1 AND tm.user_id=$2",
                        " FOR SHARE OF tm",
                    )
                    .as_ref(),
                &[&thread, &actor],
            )
            .await
            .map(|row| row.is_some());
    }
    Ok(true)
}

pub(crate) async fn validate_target_v2(
    tx: &Transaction<'_>,
    request: &openmybot_application::BeginThreadRunV2Request,
) -> Result<(), Error> {
    let channel = match &request.command.anchor {
        ThreadRunAnchor::DirectBot => None,
        ThreadRunAnchor::Channel { channel_id } => Some(channel_id.as_str()),
    };
    let row = tx
        .query_opt(
            "SELECT a.type::text AS agent_type,a.package_id IS NOT NULL AS packaged
        FROM public.agents a JOIN public.agent_profiles p ON p.agent_id=a.id
        LEFT JOIN public.deployment_packages dp ON dp.id=a.package_id
        WHERE a.id=$1 AND p.deleted_at IS NULL AND (a.package_id IS NULL OR dp.tenant_id=$3)
          AND (p.visibility='public' OR p.owner_user_id=$2 OR EXISTS(
            SELECT 1 FROM public.user_roles ur WHERE ur.user_id=$2 AND ur.role='admin'))
        FOR SHARE OF a,p",
            &[
                &request.command.bot_id.as_str(),
                &request.actor.as_str(),
                &request.tenant.as_str(),
            ],
        )
        .await
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::NotVisible)?;
    if value::<String>(&row, "agent_type")? != "built_in" {
        return Err(Error::InvalidInput {
            field: "model_selection",
        });
    }
    let existing_thread = tx
        .query_opt(
            "SELECT t.thread_id FROM public.threads t WHERE t.thread_id=$1",
            &[&request.command.thread_id.as_str()],
        )
        .await
        .map_err(|_| Error::Unavailable)?
        .is_some();
    if !lock_v2_agent_package(
        tx,
        request.command.bot_id.as_str(),
        request.tenant.as_str(),
        value(&row, "packaged")?,
        SelectionPurpose::AuthorizedStart,
    )
    .await
    .map_err(|_| Error::Unavailable)?
        || !lock_v2_anchor_membership(
            tx,
            request.command.bot_id.as_str(),
            request.actor.as_str(),
            request.tenant.as_str(),
            existing_thread.then_some(request.command.thread_id.as_str()),
            channel,
            SelectionPurpose::AuthorizedStart,
        )
        .await
        .map_err(|_| Error::Unavailable)?
    {
        return Err(Error::NotVisible);
    }
    Ok(())
}

pub(crate) async fn validate_thread_v2(
    tx: &Transaction<'_>,
    request: &openmybot_application::BeginThreadRunV2Request,
) -> Result<(), Error> {
    let visible:bool=tx.query_one("SELECT EXISTS(SELECT 1 FROM public.threads t
        WHERE t.thread_id=$1 AND t.deployment_id=$2 AND t.tenant_id=$3 AND t.status<>'deleted'
        AND ((t.anchor_kind='direct_bot' AND t.anchor_id=$5 AND EXISTS(SELECT 1 FROM public.thread_memberships tm
          WHERE tm.thread_id=t.thread_id AND tm.user_id=$4)) OR (t.anchor_kind='channel' AND EXISTS(
          SELECT 1 FROM public.channels c JOIN public.channel_memberships cm ON cm.channel_id=c.id
          LEFT JOIN public.deployment_packages cp ON cp.id=c.package_id
          WHERE c.id=t.anchor_id AND cm.user_id=$4 AND (c.package_id IS NULL OR cp.tenant_id=$3))))) AS visible",
        &[&request.command.thread_id.as_str(),&request.deployment.as_str(),&request.tenant.as_str(),
            &request.actor.as_str(),&request.command.bot_id.as_str()])
        .await.map_err(|_|Error::Unavailable)?.try_get("visible").map_err(|_|corrupt())?;
    if !visible {
        return Err(Error::NotVisible);
    }
    // Actual target/membership locks are acquired together in validate_target_v2,
    // in the same order used by start, before any connection lock.

    Ok(())
}

pub(crate) struct CustomSelectionSnapshotV2 {
    common: SelectionSnapshot,
    model_id: String,
    catalog_revision: i64,
}

pub(crate) struct SdkSelectionSnapshotV2 {
    connection_id: Uuid,
    connection_revision: i64,
    account_subject: String,
    protocol: openmybot_contracts::sdk_gateway_model_catalog::SdkGatewayModelProtocol,
    endpoint: String,
    model: String,
    model_id: String,
    catalog_revision: i64,
}

pub(crate) struct AccountBridgeSelectionSnapshotV2 {
    connection_id: Uuid,
    connection_revision: i64,
    account_subject: String,
    connector: openmybot_contracts::account_bridge::AccountBridgeConnector,
    model: String,
    model_id: String,
    catalog_revision: i64,
}

pub(crate) enum SelectionSnapshotV2 {
    Custom(CustomSelectionSnapshotV2),
    SdkGateway(SdkSelectionSnapshotV2),
    AccountBridge(AccountBridgeSelectionSnapshotV2),
}

#[derive(Clone, Copy)]
pub(crate) struct V2SourceAccess<'a> {
    pub(crate) sdk_origin: Option<&'a str>,
    pub(crate) account_bridge_enabled: bool,
}

async fn require_sdk_confirmed(
    tx: &Transaction<'_>,
    connection: &Uuid,
    admission: &crate::recovery_control::RecoveryWorkerLease<'_>,
) -> Result<(), Error> {
    crate::restore_reconfirmation::require_confirmed_before(
        tx,
        crate::restore_reconfirmation::RequirementSource {
            cohort: admission.restore_cohort(),
            kind: crate::restore_reconfirmation::RequirementKind::SdkSecret,
            source_ref: &connection.to_string(),
        },
        admission.deadline(),
    )
    .await
    .map_err(|error| match error {
        crate::restore_reconfirmation::RestoreReconfirmationError::NotConfirmed => {
            Error::NotVisible
        }
        _ => Error::Unavailable,
    })?;
    admission
        .verify_current_before(admission.deadline())
        .map_err(|_| Error::Unavailable)
}

pub(crate) async fn resolve_v2(
    tx: &Transaction<'_>,
    request: &openmybot_application::BeginThreadRunV2Request,
    admission: &crate::recovery_control::RecoveryWorkerLease<'_>,
    source_access: V2SourceAccess<'_>,
) -> Result<SelectionSnapshotV2, Error> {
    let sdk_origin = source_access.sdk_origin;
    use openmybot_contracts::versioned_model_selection::ModelSelectionIntentSource;
    let selection = &request.command.model_selection;
    match selection.source() {
        ModelSelectionIntentSource::Custom => {
            let id =
                Uuid::parse_str(selection.connection_id()).map_err(|_| Error::InvalidInput {
                    field: "model_selection",
                })?;
            let row = tx
                .query_opt(
                    "SELECT c.id,c.revision,c.current_secret_id,c.name,c.protocol,c.endpoint,c.model
                FROM public.model_connections c WHERE c.id=$1 AND c.deployment_id=$2 AND c.tenant_id=$3
                  AND c.owner_user_id=$4 AND c.enabled AND c.deleted_at IS NULL FOR SHARE OF c",
                    &[
                        &id,
                        &request.deployment.as_str(),
                        &request.tenant.as_str(),
                        &request.actor.as_str(),
                    ],
                )
                .await
                .map_err(|_| Error::Unavailable)?
                .ok_or(Error::NotVisible)?;
            let revision: i64 = value(&row, "revision")?;
            if revision != selection.expected_connection_revision() {
                return Err(Error::RequestConflict);
            }
            let secret_id: Uuid = value(&row, "current_secret_id")?;
            let protocol_text: String = value(&row, "protocol")?;
            let protocol = protocol_from_text(&protocol_text).map_err(|_| corrupt())?;
            let endpoint: String = value(&row, "endpoint")?;
            let model: String = value(&row, "model")?;
            let catalog = tx
                .query_opt(
                    "SELECT model_id,catalog_revision,protocol,endpoint,model FROM public.custom_model_catalogs
                WHERE connection_id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4
                  AND enabled AND NOT retired FOR SHARE",
                    &[
                        &id,
                        &request.deployment.as_str(),
                        &request.tenant.as_str(),
                        &request.actor.as_str(),
                    ],
                )
                .await
                .map_err(|_| Error::Unavailable)?
                .ok_or(Error::NotVisible)?;
            let model_id: String = value(&catalog, "model_id")?;
            let catalog_revision: i64 = value(&catalog, "catalog_revision")?;
            if model_id != selection.model_id()
                || catalog_revision != selection.expected_catalog_revision()
            {
                return Err(Error::RequestConflict);
            }
            if model_id != format!("custom:{id}")
                || value::<String>(&catalog, "protocol")? != protocol_text
                || value::<String>(&catalog, "endpoint")? != endpoint
                || value::<String>(&catalog, "model")? != model
            {
                return Err(corrupt());
            }
            tx.query_opt(
                "SELECT s.id FROM public.model_connection_secrets s WHERE s.id=$1 AND s.connection_id=$2
                AND s.deployment_id=$3 AND s.tenant_id=$4 AND s.owner_user_id=$5 AND s.retired_at IS NULL FOR SHARE OF s",
                &[
                    &secret_id,
                    &id,
                    &request.deployment.as_str(),
                    &request.tenant.as_str(),
                    &request.actor.as_str(),
                ],
            )
            .await
            .map_err(|_| Error::Unavailable)?
            .ok_or_else(corrupt)?;
            require_model_confirmed(tx, &id, admission).await?;
            let normalized = normalize_model_configuration(
                &value::<String>(&row, "name")?,
                protocol,
                &endpoint,
                &model,
                true,
            )
            .map_err(|_| corrupt())?;
            if normalized.endpoint != endpoint || normalized.model != model {
                return Err(corrupt());
            }
            if let Some(requested) = request.command.thinking_effort {
                validate_custom_thinking_effort(
                    tx,
                    id,
                    request.deployment.as_str(),
                    request.tenant.as_str(),
                    request.actor.as_str(),
                    requested,
                )
                .await?;
            }
            Ok(SelectionSnapshotV2::Custom(CustomSelectionSnapshotV2 {
                common: SelectionSnapshot {
                    connection_id: id,
                    connection_revision: revision,
                    secret_id,
                    protocol,
                    endpoint,
                    model,
                },
                model_id,
                catalog_revision,
            }))
        }
        ModelSelectionIntentSource::SdkGateway => {
            let configured_origin = sdk_origin.ok_or(Error::InvalidInput {
                field: "model_selection",
            })?;
            let (id, expected_model) = validate_sdk_gateway_model_id_shape(selection)?;
            let actor_generation =
                i64::try_from(request.auth_generation.get()).map_err(|_| Error::NotVisible)?;
            // 1. Lock operable SDK Gateway connection FOR SHARE (all 7 operability conditions -> 404).
            let row = tx
                .query_opt(
                    "SELECT c.id,c.revision,c.account_id,c.issuer
                     FROM public.sdk_gateway_connections c
                     WHERE c.id=$1 AND c.deployment_id=$2 AND c.tenant_id=$3 AND c.owner_user_id=$4
                       AND c.enabled AND c.deleted_at IS NULL AND c.state='ready'
                       AND c.auth_generation=$5 AND c.issuer=$6
                     FOR SHARE OF c",
                    &[
                        &id,
                        &request.deployment.as_str(),
                        &request.tenant.as_str(),
                        &request.actor.as_str(),
                        &actor_generation,
                        &configured_origin,
                    ],
                )
                .await
                .map_err(|_| Error::Unavailable)?
                .ok_or(Error::NotVisible)?;
            // 2. Lock active (non-retired) SDK model catalog entry FOR SHARE (ignores refreshed_at -> 404).
            let catalog = tx
                .query_opt(
                    "SELECT cat.model_id,cat.catalog_revision,cat.protocol,cat.model,cat.thinking_levels
                     FROM public.sdk_gateway_model_catalogs cat
                     WHERE cat.model_id=$1 AND cat.connection_id=$2
                       AND cat.deployment_id=$3 AND cat.tenant_id=$4 AND cat.owner_user_id=$5
                       AND NOT cat.retired
                     FOR SHARE OF cat",
                    &[
                        &selection.model_id(),
                        &id,
                        &request.deployment.as_str(),
                        &request.tenant.as_str(),
                        &request.actor.as_str(),
                    ],
                )
                .await
                .map_err(|_| Error::Unavailable)?
                .ok_or(Error::NotVisible)?;
            // 3. Restore reconfirmation (SdkSecret) before revision conflict comparison (-> 404).
            require_sdk_confirmed(tx, &id, admission).await?;
            // 4. Compare expected revisions only after connection & catalog operability pass (-> 409).
            let connection_revision: i64 = value(&row, "revision")?;
            let catalog_revision: i64 = value(&catalog, "catalog_revision")?;
            if connection_revision != selection.expected_connection_revision()
                || catalog_revision != selection.expected_catalog_revision()
            {
                return Err(Error::RequestConflict);
            }
            let account_subject: String = value(&row, "account_id")?;
            let issuer: String = value(&row, "issuer")?;
            let model_id: String = value(&catalog, "model_id")?;
            let model: String = value(&catalog, "model")?;
            let protocol = sdk_protocol_from_text(&value::<String>(&catalog, "protocol")?)
                .map_err(|_| corrupt())?;
            if !valid_sdk_account_subject(&account_subject)
                || issuer != configured_origin
                || !is_canonical_https_origin(configured_origin)
                || model != expected_model
                || !valid_sdk_model_name(&model)
                || model_id != selection.model_id()
                || model_id != format!("sdk_gateway:{id}:{model}")
            {
                return Err(corrupt());
            }
            if let Some(requested) = request.command.thinking_effort {
                let thinking_levels: Option<Vec<String>> = value(&catalog, "thinking_levels")?;
                let allowed = crate::sdk_gateway_model_catalog::parse_sdk_thinking_efforts(
                    thinking_levels.as_deref(),
                )
                .is_some_and(|list| list.contains(&requested));
                if !allowed {
                    return Err(Error::InvalidInput {
                        field: "thinking_effort",
                    });
                }
            }
            Ok(SelectionSnapshotV2::SdkGateway(SdkSelectionSnapshotV2 {
                connection_id: id,
                connection_revision,
                account_subject,
                protocol,
                endpoint: configured_origin.to_owned(),
                model,
                model_id,
                catalog_revision,
            }))
        }
        ModelSelectionIntentSource::AccountBridge => {
            if !source_access.account_bridge_enabled {
                return Err(Error::InvalidInput {
                    field: "model_selection",
                });
            }
            let (id, expected_model) = validate_account_bridge_model_id_shape(selection)?;
            let actor_generation =
                i64::try_from(request.auth_generation.get()).map_err(|_| Error::NotVisible)?;
            // 1. Lock operable Account Bridge connection FOR SHARE (all operability conditions -> 404).
            let row = tx
                .query_opt(
                    "SELECT c.id,c.revision,c.connector_id,c.account_id
                     FROM public.account_bridge_connections c
                     WHERE c.id=$1 AND c.deployment_id=$2 AND c.tenant_id=$3 AND c.owner_user_id=$4
                       AND c.enabled AND c.deleted_at IS NULL AND c.state='ready'
                       AND c.pending_operation_id IS NULL AND c.auth_generation=$5
                     FOR SHARE OF c",
                    &[
                        &id,
                        &request.deployment.as_str(),
                        &request.tenant.as_str(),
                        &request.actor.as_str(),
                        &actor_generation,
                    ],
                )
                .await
                .map_err(|_| Error::Unavailable)?
                .ok_or(Error::NotVisible)?;
            // 2. Lock active (non-retired) Account Bridge model catalog entry FOR SHARE (-> 404).
            let catalog = tx
                .query_opt(
                    "SELECT cat.model_id,cat.catalog_revision,cat.model
                     FROM public.account_bridge_model_catalogs cat
                     WHERE cat.model_id=$1 AND cat.connection_id=$2
                       AND cat.deployment_id=$3 AND cat.tenant_id=$4 AND cat.owner_user_id=$5
                       AND NOT cat.retired
                     FOR SHARE OF cat",
                    &[
                        &selection.model_id(),
                        &id,
                        &request.deployment.as_str(),
                        &request.tenant.as_str(),
                        &request.actor.as_str(),
                    ],
                )
                .await
                .map_err(|_| Error::Unavailable)?
                .ok_or(Error::NotVisible)?;
            // 3. Compare expected revisions only after connection & catalog operability pass (-> 409).
            let connection_revision: i64 = value(&row, "revision")?;
            let catalog_revision: i64 = value(&catalog, "catalog_revision")?;
            if connection_revision != selection.expected_connection_revision()
                || catalog_revision != selection.expected_catalog_revision()
            {
                return Err(Error::RequestConflict);
            }
            let connector_id: String = value(&row, "connector_id")?;
            let connector =
                openmybot_contracts::account_bridge::AccountBridgeConnector::parse(&connector_id)
                    .ok_or_else(corrupt)?;
            let account_subject: String = value(&row, "account_id")?;
            let model_id: String = value(&catalog, "model_id")?;
            let model: String = value(&catalog, "model")?;
            if !valid_account_bridge_account_subject(&account_subject)
                || model != expected_model
                || !valid_account_bridge_model_name(&model)
                || model_id != selection.model_id()
                || model_id != format!("account_bridge:{id}:{model}")
            {
                return Err(corrupt());
            }
            if request.command.thinking_effort.is_some() {
                return Err(Error::InvalidInput {
                    field: "thinking_effort",
                });
            }
            Ok(SelectionSnapshotV2::AccountBridge(
                AccountBridgeSelectionSnapshotV2 {
                    connection_id: id,
                    connection_revision,
                    account_subject,
                    connector,
                    model,
                    model_id,
                    catalog_revision,
                },
            ))
        }
    }
}

// Recheck the current conjunction in one RC statement after the original dataset
// verifier has locked its tuple and Local canary. These are observations only: all
// positive authority locks were acquired earlier in the canonical order. In
// particular, an inserted revoked_access row is not protected by an absence lock.
struct FinalV2Authority<'a> {
    deployment: &'a str,
    tenant: &'a str,
    actor: &'a str,
    auth_generation: i64,
    thread: &'a str,
    bot: &'a str,
    anchor_kind: &'a str,
    anchor_id: &'a str,
    fencing: i64,
    run: Option<&'a str>,
    connection_id: &'a Uuid,
    connection_revision: i64,
    secret_id: &'a Uuid,
    protocol: &'a str,
    endpoint: &'a str,
    model: &'a str,
    model_id: &'a str,
    catalog_revision: i64,
    dataset: &'a crate::model_dataset::ModelDatasetFacts,
}

async fn verify_final_v2_authority(
    tx: &Transaction<'_>,
    current: FinalV2Authority<'_>,
) -> Result<bool, tokio_postgres::Error> {
    let c = current;
    tx.query_one("SELECT EXISTS(
        SELECT 1 FROM public.users u
        JOIN public.threads t ON t.thread_id=$5
        JOIN public.thread_leases l ON l.thread_id=t.thread_id AND l.fencing_token=$9
        JOIN public.agents a ON a.id=$6
        JOIN public.agent_profiles p ON p.agent_id=a.id
        LEFT JOIN public.deployment_packages dp ON dp.id=a.package_id
        JOIN public.model_connections mc ON mc.id=$11
        JOIN public.custom_model_catalogs cc ON cc.connection_id=mc.id
        JOIN public.model_connection_secrets ms ON ms.id=$13 AND ms.connection_id=mc.id
        JOIN openbot_internal.artifact_dataset_bindings d ON d.deployment_id=$1 AND d.tenant_id=$2
        WHERE u.id=$3 AND coalesce(u.auth_generation,0)=$4
          AND EXISTS(SELECT 1 FROM public.user_roles ur WHERE ur.user_id=u.id AND ur.role IN ('user','admin'))
          AND NOT EXISTS(SELECT 1 FROM public.revoked_access ra WHERE ra.email=lower(u.email))
          AND t.deployment_id=$1 AND t.tenant_id=$2 AND t.status='active'
          AND t.anchor_kind=$7 AND t.anchor_id=$8 AND l.expires_at>clock_timestamp()
          AND a.type='built_in' AND p.deleted_at IS NULL
          AND (a.package_id IS NULL OR dp.tenant_id=$2)
          AND (p.visibility='public' OR p.owner_user_id=$3 OR EXISTS(
            SELECT 1 FROM public.user_roles ur WHERE ur.user_id=$3 AND ur.role='admin'))
          AND ((t.anchor_kind='direct_bot' AND t.anchor_id=a.id AND EXISTS(
            SELECT 1 FROM public.thread_memberships tm WHERE tm.thread_id=t.thread_id AND tm.user_id=$3))
            OR (t.anchor_kind='channel' AND EXISTS(
            SELECT 1 FROM public.channels ch JOIN public.channel_memberships cm ON cm.channel_id=ch.id AND cm.user_id=$3
            JOIN public.channel_agents ca ON ca.channel_id=ch.id AND ca.agent_id=a.id
            LEFT JOIN public.deployment_packages cp ON cp.id=ch.package_id
            WHERE ch.id=t.anchor_id AND (ch.package_id IS NULL OR cp.tenant_id=$2))))
          AND ($10::text IS NULL OR EXISTS(SELECT 1 FROM public.runs r
            WHERE r.run_id=$10 AND r.thread_id=t.thread_id AND r.bot_id=a.id AND r.actor_id=u.id
              AND r.fencing_token=l.fencing_token AND r.status='running'))
          AND mc.deployment_id=$1 AND mc.tenant_id=$2 AND mc.owner_user_id=$3 AND mc.revision=$12
          AND mc.current_secret_id=ms.id AND mc.protocol=$14 AND mc.endpoint=$15 AND mc.model=$16
          AND mc.enabled AND mc.deleted_at IS NULL
          AND cc.deployment_id=$1 AND cc.tenant_id=$2 AND cc.owner_user_id=$3
          AND cc.model_id=$17 AND cc.catalog_revision=$18 AND cc.protocol=mc.protocol
          AND cc.endpoint=mc.endpoint AND cc.model=mc.model AND cc.enabled AND NOT cc.retired
          AND ms.deployment_id=$1 AND ms.tenant_id=$2 AND ms.owner_user_id=$3 AND ms.retired_at IS NULL
          AND d.dataset_id=$19 AND d.binding_schema=$20 AND d.initial_origin=$21 AND d.created_at=$22
        ) AS current", &[
            &c.deployment,&c.tenant,&c.actor,&c.auth_generation,&c.thread,&c.bot,
            &c.anchor_kind,&c.anchor_id,&c.fencing,&c.run,&c.connection_id,&c.connection_revision,
            &c.secret_id,&c.protocol,&c.endpoint,&c.model,&c.model_id,&c.catalog_revision,
            &c.dataset.dataset_id(),&c.dataset.binding_schema(),&c.dataset.initial_origin().as_str(),
            &c.dataset.created_at(),
        ]).await.map(|row| row.get("current"))
}

struct FinalV2AuthoritySdk<'a> {
    deployment: &'a str,
    tenant: &'a str,
    actor: &'a str,
    user_auth_generation: i64,
    thread: &'a str,
    bot: &'a str,
    anchor_kind: &'a str,
    anchor_id: &'a str,
    fencing: i64,
    run: Option<&'a str>,
    connection_id: &'a Uuid,
    connection_revision: i64,
    account_subject: &'a str,
    protocol: &'a str,
    endpoint: &'a str,
    model: &'a str,
    model_id: &'a str,
    catalog_revision: i64,
    dataset: &'a crate::model_dataset::ModelDatasetFacts,
}

async fn verify_final_v2_authority_sdk(
    tx: &Transaction<'_>,
    current: FinalV2AuthoritySdk<'_>,
) -> Result<bool, tokio_postgres::Error> {
    let c = current;
    tx.query_one(
        "SELECT EXISTS(
        SELECT 1 FROM public.users u
        JOIN public.threads t ON t.thread_id=$5
        JOIN public.thread_leases l ON l.thread_id=t.thread_id AND l.fencing_token=$9
        JOIN public.agents a ON a.id=$6
        JOIN public.agent_profiles p ON p.agent_id=a.id
        LEFT JOIN public.deployment_packages dp ON dp.id=a.package_id
        JOIN public.sdk_gateway_connections sc ON sc.id=$11
        JOIN public.sdk_gateway_model_catalogs sgc ON sgc.connection_id=sc.id AND sgc.model_id=$17
        JOIN openbot_internal.artifact_dataset_bindings d ON d.deployment_id=$1 AND d.tenant_id=$2
        WHERE u.id=$3 AND coalesce(u.auth_generation,0)=$4
          AND EXISTS(SELECT 1 FROM public.user_roles ur WHERE ur.user_id=u.id AND ur.role IN ('user','admin'))
          AND NOT EXISTS(SELECT 1 FROM public.revoked_access ra WHERE ra.email=lower(u.email))
          AND t.deployment_id=$1 AND t.tenant_id=$2 AND t.status='active'
          AND t.anchor_kind=$7 AND t.anchor_id=$8 AND l.expires_at>clock_timestamp()
          AND a.type='built_in' AND p.deleted_at IS NULL
          AND (a.package_id IS NULL OR dp.tenant_id=$2)
          AND (p.visibility='public' OR p.owner_user_id=$3 OR EXISTS(
            SELECT 1 FROM public.user_roles ur WHERE ur.user_id=$3 AND ur.role='admin'))
          AND ((t.anchor_kind='direct_bot' AND t.anchor_id=a.id AND EXISTS(
            SELECT 1 FROM public.thread_memberships tm WHERE tm.thread_id=t.thread_id AND tm.user_id=$3))
            OR (t.anchor_kind='channel' AND EXISTS(
            SELECT 1 FROM public.channels ch JOIN public.channel_memberships cm ON cm.channel_id=ch.id AND cm.user_id=$3
            JOIN public.channel_agents ca ON ca.channel_id=ch.id AND ca.agent_id=a.id
            LEFT JOIN public.deployment_packages cp ON cp.id=ch.package_id
            WHERE ch.id=t.anchor_id AND (ch.package_id IS NULL OR cp.tenant_id=$2))))
          AND ($10::text IS NULL OR EXISTS(
            SELECT 1 FROM public.runs r
            JOIN openbot_internal.run_model_selection_v2_snapshots rs ON rs.run_id=r.run_id
            WHERE r.run_id=$10 AND r.thread_id=t.thread_id AND r.bot_id=a.id AND r.actor_id=u.id
              AND r.fencing_token=l.fencing_token AND r.status='running'
              AND rs.deployment_id=$1 AND rs.tenant_id=$2 AND rs.owner_user_id=$3
              AND rs.source='sdk_gateway' AND rs.auth_generation=coalesce(u.auth_generation,0)
              AND rs.connection_id=$11 AND rs.connection_revision=$12 AND rs.account_subject=$13
              AND rs.protocol=$14 AND rs.endpoint=$15 AND rs.model=$16 AND rs.model_id=$17
              AND rs.catalog_revision=$18 AND rs.secret_id IS NULL AND rs.created_at=r.created_at
              AND rs.credential_policy='sdk_gateway_strict_token_v1'))
          AND sc.deployment_id=$1 AND sc.tenant_id=$2 AND sc.owner_user_id=$3 AND sc.revision=$12
          AND sc.account_id=$13 AND sc.issuer=$15 AND sc.enabled AND sc.deleted_at IS NULL
          AND sc.state='ready' AND sc.auth_generation=coalesce(u.auth_generation,0)
          AND sgc.deployment_id=$1 AND sgc.tenant_id=$2 AND sgc.owner_user_id=$3
          AND sgc.catalog_revision=$18 AND sgc.protocol=$14 AND sgc.model=$16 AND NOT sgc.retired
          AND d.dataset_id=$19 AND d.binding_schema=$20 AND d.initial_origin=$21 AND d.created_at=$22
        ) AS current",
        &[
            &c.deployment,
            &c.tenant,
            &c.actor,
            &c.user_auth_generation,
            &c.thread,
            &c.bot,
            &c.anchor_kind,
            &c.anchor_id,
            &c.fencing,
            &c.run,
            &c.connection_id,
            &c.connection_revision,
            &c.account_subject,
            &c.protocol,
            &c.endpoint,
            &c.model,
            &c.model_id,
            &c.catalog_revision,
            &c.dataset.dataset_id(),
            &c.dataset.binding_schema(),
            &c.dataset.initial_origin().as_str(),
            &c.dataset.created_at(),
        ],
    )
    .await
    .map(|row| row.get("current"))
}

struct FinalV2AuthorityAccountBridge<'a> {
    deployment: &'a str,
    tenant: &'a str,
    actor: &'a str,
    user_auth_generation: i64,
    thread: &'a str,
    bot: &'a str,
    anchor_kind: &'a str,
    anchor_id: &'a str,
    fencing: i64,
    run: Option<&'a str>,
    connection_id: &'a Uuid,
    connection_revision: i64,
    account_subject: &'a str,
    connector: &'a str,
    model: &'a str,
    model_id: &'a str,
    catalog_revision: i64,
    dataset: &'a crate::model_dataset::ModelDatasetFacts,
}

async fn verify_final_v2_authority_account_bridge(
    tx: &Transaction<'_>,
    current: FinalV2AuthorityAccountBridge<'_>,
) -> Result<bool, tokio_postgres::Error> {
    let c = current;
    tx.query_one(
        "SELECT EXISTS(
        SELECT 1 FROM public.users u
        JOIN public.threads t ON t.thread_id=$5
        JOIN public.thread_leases l ON l.thread_id=t.thread_id AND l.fencing_token=$9
        JOIN public.agents a ON a.id=$6
        JOIN public.agent_profiles p ON p.agent_id=a.id
        LEFT JOIN public.deployment_packages dp ON dp.id=a.package_id
        JOIN public.account_bridge_connections ac ON ac.id=$11
        JOIN public.account_bridge_model_catalogs abc ON abc.connection_id=ac.id AND abc.model_id=$16
        JOIN openbot_internal.artifact_dataset_bindings d ON d.deployment_id=$1 AND d.tenant_id=$2
        WHERE u.id=$3 AND coalesce(u.auth_generation,0)=$4
          AND EXISTS(SELECT 1 FROM public.user_roles ur WHERE ur.user_id=u.id AND ur.role IN ('user','admin'))
          AND NOT EXISTS(SELECT 1 FROM public.revoked_access ra WHERE ra.email=lower(u.email))
          AND t.deployment_id=$1 AND t.tenant_id=$2 AND t.status='active'
          AND t.anchor_kind=$7 AND t.anchor_id=$8 AND l.expires_at>clock_timestamp()
          AND a.type='built_in' AND p.deleted_at IS NULL
          AND (a.package_id IS NULL OR dp.tenant_id=$2)
          AND (p.visibility='public' OR p.owner_user_id=$3 OR EXISTS(
            SELECT 1 FROM public.user_roles ur WHERE ur.user_id=$3 AND ur.role='admin'))
          AND ((t.anchor_kind='direct_bot' AND t.anchor_id=a.id AND EXISTS(
            SELECT 1 FROM public.thread_memberships tm WHERE tm.thread_id=t.thread_id AND tm.user_id=$3))
            OR (t.anchor_kind='channel' AND EXISTS(
            SELECT 1 FROM public.channels ch JOIN public.channel_memberships cm ON cm.channel_id=ch.id AND cm.user_id=$3
            JOIN public.channel_agents ca ON ca.channel_id=ch.id AND ca.agent_id=a.id
            LEFT JOIN public.deployment_packages cp ON cp.id=ch.package_id
            WHERE ch.id=t.anchor_id AND (ch.package_id IS NULL OR cp.tenant_id=$2))))
          AND ($10::text IS NULL OR EXISTS(
            SELECT 1 FROM public.runs r
            JOIN openbot_internal.run_model_selection_v2_snapshots rs ON rs.run_id=r.run_id
            WHERE r.run_id=$10 AND r.thread_id=t.thread_id AND r.bot_id=a.id AND r.actor_id=u.id
              AND r.fencing_token=l.fencing_token AND r.status='running'
              AND rs.deployment_id=$1 AND rs.tenant_id=$2 AND rs.owner_user_id=$3
              AND rs.source='account_bridge' AND rs.auth_generation=coalesce(u.auth_generation,0)
              AND rs.connection_id=$11 AND rs.connection_revision=$12 AND rs.account_subject=$13
              AND rs.protocol='anthropic_messages' AND rs.endpoint=$14 AND rs.model=$15 AND rs.model_id=$16
              AND rs.catalog_revision=$17 AND rs.secret_id IS NULL AND rs.created_at=r.created_at
              AND rs.credential_policy='account_bridge_strict_token_v1'))
          AND ac.deployment_id=$1 AND ac.tenant_id=$2 AND ac.owner_user_id=$3 AND ac.revision=$12
          AND ac.account_id=$13 AND ac.connector_id=$14 AND ac.enabled AND ac.deleted_at IS NULL
          AND ac.state='ready' AND ac.pending_operation_id IS NULL
          AND ac.auth_generation=coalesce(u.auth_generation,0)
          AND abc.deployment_id=$1 AND abc.tenant_id=$2 AND abc.owner_user_id=$3
          AND abc.catalog_revision=$17 AND abc.model=$15 AND NOT abc.retired
          AND d.dataset_id=$18 AND d.binding_schema=$19 AND d.initial_origin=$20 AND d.created_at=$21
        ) AS current",
        &[
            &c.deployment,
            &c.tenant,
            &c.actor,
            &c.user_auth_generation,
            &c.thread,
            &c.bot,
            &c.anchor_kind,
            &c.anchor_id,
            &c.fencing,
            &c.run,
            &c.connection_id,
            &c.connection_revision,
            &c.account_subject,
            &c.connector,
            &c.model,
            &c.model_id,
            &c.catalog_revision,
            &c.dataset.dataset_id(),
            &c.dataset.binding_schema(),
            &c.dataset.initial_origin().as_str(),
            &c.dataset.created_at(),
        ],
    )
    .await
    .map(|row| row.get("current"))
}

pub(crate) async fn verify_accept_v2_current(
    tx: &Transaction<'_>,
    request: &openmybot_application::BeginThreadRunV2Request,
    snapshot: &SelectionSnapshotV2,
    dataset: &crate::model_dataset::ModelDatasetFacts,
    fencing: i64,
) -> Result<(), Error> {
    let (anchor_kind, anchor_id) = match &request.command.anchor {
        ThreadRunAnchor::DirectBot => ("direct_bot", request.command.bot_id.as_str()),
        ThreadRunAnchor::Channel { channel_id } => ("channel", channel_id.as_str()),
    };
    let auth_generation =
        i64::try_from(request.auth_generation.get()).map_err(|_| Error::NotVisible)?;
    let current = match snapshot {
        SelectionSnapshotV2::Custom(snapshot) => {
            let c = &snapshot.common;
            verify_final_v2_authority(
                tx,
                FinalV2Authority {
                    deployment: request.deployment.as_str(),
                    tenant: request.tenant.as_str(),
                    actor: request.actor.as_str(),
                    auth_generation,
                    thread: request.command.thread_id.as_str(),
                    bot: request.command.bot_id.as_str(),
                    anchor_kind,
                    anchor_id,
                    fencing,
                    run: None,
                    connection_id: &c.connection_id,
                    connection_revision: c.connection_revision,
                    secret_id: &c.secret_id,
                    protocol: c.protocol.as_str(),
                    endpoint: &c.endpoint,
                    model: &c.model,
                    model_id: &snapshot.model_id,
                    catalog_revision: snapshot.catalog_revision,
                    dataset,
                },
            )
            .await
            .map_err(|_| Error::Unavailable)?
        }
        SelectionSnapshotV2::SdkGateway(s) => verify_final_v2_authority_sdk(
            tx,
            FinalV2AuthoritySdk {
                deployment: request.deployment.as_str(),
                tenant: request.tenant.as_str(),
                actor: request.actor.as_str(),
                user_auth_generation: auth_generation,
                thread: request.command.thread_id.as_str(),
                bot: request.command.bot_id.as_str(),
                anchor_kind,
                anchor_id,
                fencing,
                run: None,
                connection_id: &s.connection_id,
                connection_revision: s.connection_revision,
                account_subject: &s.account_subject,
                protocol: s.protocol.as_str(),
                endpoint: &s.endpoint,
                model: &s.model,
                model_id: &s.model_id,
                catalog_revision: s.catalog_revision,
                dataset,
            },
        )
        .await
        .map_err(|_| Error::Unavailable)?,
        SelectionSnapshotV2::AccountBridge(s) => verify_final_v2_authority_account_bridge(
            tx,
            FinalV2AuthorityAccountBridge {
                deployment: request.deployment.as_str(),
                tenant: request.tenant.as_str(),
                actor: request.actor.as_str(),
                user_auth_generation: auth_generation,
                thread: request.command.thread_id.as_str(),
                bot: request.command.bot_id.as_str(),
                anchor_kind,
                anchor_id,
                fencing,
                run: None,
                connection_id: &s.connection_id,
                connection_revision: s.connection_revision,
                account_subject: &s.account_subject,
                connector: s.connector.as_str(),
                model: &s.model,
                model_id: &s.model_id,
                catalog_revision: s.catalog_revision,
                dataset,
            },
        )
        .await
        .map_err(|_| Error::Unavailable)?,
    };
    if !current {
        return Err(Error::NotVisible);
    }
    Ok(())
}

pub(crate) async fn insert_v2(
    tx: &Transaction<'_>,
    request: &openmybot_application::BeginThreadRunV2Request,
    snapshot: &SelectionSnapshotV2,
    dataset: &crate::model_dataset::ModelDatasetFacts,
    now: OffsetDateTime,
) -> Result<(), Error> {
    let generation = i64::try_from(request.auth_generation.get()).map_err(|_| Error::NotVisible)?;
    let affected = match snapshot {
        SelectionSnapshotV2::Custom(snapshot) => {
            let s = &snapshot.common;
            tx.execute(
                "INSERT INTO openbot_internal.run_model_selection_v2_snapshots(
                run_id,deployment_id,tenant_id,owner_user_id,auth_generation,connection_id,connection_revision,
                secret_id,protocol,endpoint,model,created_at,snapshot_schema,source,model_id,catalog_revision,
                dataset_id,dataset_binding_schema,dataset_initial_origin,dataset_binding_created_at,credential_policy)
                VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,2,'custom',$13,$14,$15,$16,$17,$18,'custom_fixed_secret_revision_v1')",
                &[
                    &request.command.run_id.as_str(),
                    &request.deployment.as_str(),
                    &request.tenant.as_str(),
                    &request.actor.as_str(),
                    &generation,
                    &s.connection_id,
                    &s.connection_revision,
                    &s.secret_id,
                    &s.protocol.as_str(),
                    &s.endpoint,
                    &s.model,
                    &now,
                    &snapshot.model_id,
                    &snapshot.catalog_revision,
                    &dataset.dataset_id(),
                    &dataset.binding_schema(),
                    &dataset.initial_origin().as_str(),
                    &dataset.created_at(),
                ],
            )
            .await
            .map_err(|_| Error::Unavailable)?
        }
        SelectionSnapshotV2::SdkGateway(s) => tx
            .execute(
                "INSERT INTO openbot_internal.run_model_selection_v2_snapshots(
                run_id,deployment_id,tenant_id,owner_user_id,auth_generation,connection_id,connection_revision,
                secret_id,account_subject,protocol,endpoint,model,created_at,snapshot_schema,source,model_id,catalog_revision,
                dataset_id,dataset_binding_schema,dataset_initial_origin,dataset_binding_created_at,credential_policy)
                VALUES($1,$2,$3,$4,$5,$6,$7,NULL,$8,$9,$10,$11,$12,2,'sdk_gateway',$13,$14,$15,$16,$17,$18,'sdk_gateway_strict_token_v1')",
                &[
                    &request.command.run_id.as_str(),
                    &request.deployment.as_str(),
                    &request.tenant.as_str(),
                    &request.actor.as_str(),
                    &generation,
                    &s.connection_id,
                    &s.connection_revision,
                    &s.account_subject,
                    &s.protocol.as_str(),
                    &s.endpoint,
                    &s.model,
                    &now,
                    &s.model_id,
                    &s.catalog_revision,
                    &dataset.dataset_id(),
                    &dataset.binding_schema(),
                    &dataset.initial_origin().as_str(),
                    &dataset.created_at(),
                ],
            )
            .await
            .map_err(|_| Error::Unavailable)?,
        SelectionSnapshotV2::AccountBridge(s) => tx
            .execute(
                "INSERT INTO openbot_internal.run_model_selection_v2_snapshots(
                run_id,deployment_id,tenant_id,owner_user_id,auth_generation,connection_id,connection_revision,
                secret_id,account_subject,protocol,endpoint,model,created_at,snapshot_schema,source,model_id,catalog_revision,
                dataset_id,dataset_binding_schema,dataset_initial_origin,dataset_binding_created_at,credential_policy)
                VALUES($1,$2,$3,$4,$5,$6,$7,NULL,$8,'anthropic_messages',$9,$10,$11,2,'account_bridge',$12,$13,$14,$15,$16,$17,'account_bridge_strict_token_v1')",
                &[
                    &request.command.run_id.as_str(),
                    &request.deployment.as_str(),
                    &request.tenant.as_str(),
                    &request.actor.as_str(),
                    &generation,
                    &s.connection_id,
                    &s.connection_revision,
                    &s.account_subject,
                    &s.connector.as_str(),
                    &s.model,
                    &now,
                    &s.model_id,
                    &s.catalog_revision,
                    &dataset.dataset_id(),
                    &dataset.binding_schema(),
                    &dataset.initial_origin().as_str(),
                    &dataset.created_at(),
                ],
            )
            .await
            .map_err(|_| Error::Unavailable)?,
    };
    if affected != 1 {
        return Err(corrupt());
    }
    Ok(())
}

pub(crate) async fn verify_v2_replay_snapshot(
    tx: &Transaction<'_>,
    request: &openmybot_application::BeginThreadRunV2Request,
    dataset: &crate::model_dataset::ModelDatasetFacts,
    created_at: OffsetDateTime,
) -> Result<(), Error> {
    use openmybot_contracts::versioned_model_selection::ModelSelectionIntentSource;
    let old: bool = tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM public.run_model_selections WHERE run_id=$1)",
            &[&request.command.run_id.as_str()],
        )
        .await
        .map_err(|_| Error::Unavailable)?
        .try_get(0)
        .map_err(|_| corrupt())?;
    if old {
        return Err(Error::RequestConflict);
    }
    let row = tx
        .query_opt(
            "SELECT * FROM openbot_internal.run_model_selection_v2_snapshots WHERE run_id=$1",
            &[&request.command.run_id.as_str()],
        )
        .await
        .map_err(|_| Error::Unavailable)?
        .ok_or_else(corrupt)?;
    let stored = crate::db::tables::run_model_selection_v2_snapshots::Row::try_from(&row)
        .map_err(|_| corrupt())?;
    let intent = &request.command.model_selection;
    if stored.run_id != request.command.run_id.as_str()
        || stored.deployment_id != request.deployment.as_str()
        || stored.tenant_id != request.tenant.as_str()
        || stored.owner_user_id != request.actor.as_str()
        || stored.auth_generation < 0
        || stored.connection_id != Uuid::parse_str(intent.connection_id()).map_err(|_| corrupt())?
        || stored.connection_revision != intent.expected_connection_revision()
        || stored.snapshot_schema != 2
        || stored.model_id != intent.model_id()
        || stored.catalog_revision != intent.expected_catalog_revision()
        || stored.created_at != created_at
        || stored.dataset_id != dataset.dataset_id()
        || stored.dataset_binding_schema != dataset.binding_schema()
        || stored.dataset_initial_origin != dataset.initial_origin().as_str()
        || stored.dataset_binding_created_at != dataset.created_at()
    {
        return Err(corrupt());
    }
    match intent.source() {
        ModelSelectionIntentSource::Custom => {
            if stored.source != "custom"
                || stored.secret_id.is_none()
                || stored.account_subject.is_some()
                || stored.model_id != format!("custom:{}", stored.connection_id)
                || stored.credential_policy != "custom_fixed_secret_revision_v1"
            {
                return Err(corrupt());
            }
        }
        ModelSelectionIntentSource::SdkGateway => {
            if stored.source != "sdk_gateway"
                || stored.secret_id.is_some()
                || !stored
                    .account_subject
                    .as_deref()
                    .is_some_and(valid_sdk_account_subject)
                || sdk_protocol_from_text(&stored.protocol).is_err()
                || !is_canonical_https_origin(&stored.endpoint)
                || !valid_sdk_model_name(&stored.model)
                || stored.model_id
                    != format!("sdk_gateway:{}:{}", stored.connection_id, stored.model)
                || stored.credential_policy != "sdk_gateway_strict_token_v1"
            {
                return Err(corrupt());
            }
        }
        ModelSelectionIntentSource::AccountBridge => {
            if stored.source != "account_bridge"
                || stored.secret_id.is_some()
                || !stored
                    .account_subject
                    .as_deref()
                    .is_some_and(valid_account_bridge_account_subject)
                || stored.protocol != "anthropic_messages"
                || openmybot_contracts::account_bridge::AccountBridgeConnector::parse(
                    &stored.endpoint,
                )
                .is_none()
                || !valid_account_bridge_model_name(&stored.model)
                || stored.model_id
                    != format!("account_bridge:{}:{}", stored.connection_id, stored.model)
                || stored.credential_policy != "account_bridge_strict_token_v1"
            {
                return Err(corrupt());
            }
        }
    }
    Ok(())
}

fn protocol_from_text(
    value: &str,
) -> Result<CustomModelProtocol, openmybot_application::AgentContextError> {
    match value {
        "openai_chat_completions" => Ok(CustomModelProtocol::OpenaiChatCompletions),
        "openai_responses" => Ok(CustomModelProtocol::OpenaiResponses),
        "anthropic_messages" => Ok(CustomModelProtocol::AnthropicMessages),
        _ => Err(openmybot_application::AgentContextError::Corrupt {
            field: "model_selection",
        }),
    }
}

fn sdk_protocol_from_text(
    value: &str,
) -> Result<
    openmybot_contracts::sdk_gateway_model_catalog::SdkGatewayModelProtocol,
    openmybot_application::AgentContextError,
> {
    use openmybot_contracts::sdk_gateway_model_catalog::SdkGatewayModelProtocol;
    match value {
        "openai_chat_completions" => Ok(SdkGatewayModelProtocol::OpenaiChatCompletions),
        "anthropic_messages" => Ok(SdkGatewayModelProtocol::AnthropicMessages),
        _ => Err(openmybot_application::AgentContextError::Corrupt {
            field: "model_selection",
        }),
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum ContextModelRoute {
    Custom(openmybot_application::RunModelBinding),
    SdkGateway(openmybot_application::SdkGatewayRunBinding),
    AccountBridge(openmybot_application::AccountBridgeRunBinding),
}

#[cfg_attr(not(test), allow(dead_code))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LoadedAccountBridgeSelection {
    pub(crate) binding: openmybot_application::AccountBridgeRunBinding,
    pub(crate) connection_id: Uuid,
    pub(crate) connection_revision: i64,
    pub(crate) current_user_auth_generation: openmybot_contracts::auth::AuthGeneration,
    pub(crate) actor_roles: Vec<openmybot_contracts::auth::Role>,
}

#[cfg_attr(not(test), allow(dead_code))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LoadedSdkSelection {
    pub(crate) binding: openmybot_application::SdkGatewayRunBinding,
    pub(crate) connection_id: Uuid,
    pub(crate) connection_revision: i64,
    pub(crate) current_user_auth_generation: openmybot_contracts::auth::AuthGeneration,
    pub(crate) actor_roles: Vec<openmybot_contracts::auth::Role>,
    pub(crate) request_betas: String,
}

pub(crate) async fn load_v2_for_context(
    transaction: &crate::model_dataset::ModelDatasetTransaction<'_>,
    deployment: &openmybot_contracts::ids::DeploymentId,
    tenant: &openmybot_contracts::ids::TenantId,
    lease: &openmybot_application::RunExecutionLease,
) -> Result<ContextModelRoute, openmybot_application::AgentContextError> {
    use openmybot_application::AgentContextError as E;
    use openmybot_contracts::versioned_model_selection::ModelSelectionIntentSource;
    let bad = || E::Corrupt {
        field: "model_selection_v2",
    };
    let tx = transaction.as_transaction();
    if classify_selection_storage(tx, deployment, tenant, lease).await? != StoredSelectionKind::V2 {
        return Err(bad());
    }
    let source_row = tx
        .query_opt(
            "SELECT m.content->'modelSelection' AS intent
             FROM public.runs r
             JOIN public.threads t ON t.thread_id=r.thread_id
             JOIN public.messages m ON m.message_id=r.run_id||':input'
             WHERE r.run_id=$1 AND r.thread_id=$2 AND r.bot_id=$3 AND r.actor_id=$4
               AND r.fencing_token=$5 AND r.status='running' AND t.status='active'
               AND t.deployment_id=$6 AND t.tenant_id=$7
               AND m.role='user' AND m.run_id=r.run_id AND m.thread_id=t.thread_id AND m.actor_id=r.actor_id",
            &[
                &lease.run_id().as_str(),
                &lease.thread_id().as_str(),
                &lease.bot_id().as_str(),
                &lease.actor_id().as_str(),
                &lease.fencing().get(),
                &deployment.as_str(),
                &tenant.as_str(),
            ],
        )
        .await
        .map_err(|_| E::Unavailable)?
        .ok_or(E::Stale)?;
    let intent_value: Option<serde_json::Value> =
        source_row.try_get("intent").map_err(|_| bad())?;
    let selection: openmybot_contracts::versioned_model_selection::RunModelSelectionV2 =
        serde_json::from_value(intent_value.ok_or_else(bad)?).map_err(|_| bad())?;
    match selection.source() {
        ModelSelectionIntentSource::Custom => load_current_v2(
            transaction,
            deployment,
            tenant,
            lease,
            SelectionPurpose::ContextCheck,
        )
        .await
        .map(|loaded| ContextModelRoute::Custom(loaded.binding)),
        ModelSelectionIntentSource::SdkGateway => {
            load_sdk_v2_for_context(transaction, deployment, tenant, lease)
                .await
                .map(ContextModelRoute::SdkGateway)
        }
        ModelSelectionIntentSource::AccountBridge => {
            load_account_bridge_v2_for_context(transaction, deployment, tenant, lease)
                .await
                .map(ContextModelRoute::AccountBridge)
        }
    }
}

async fn load_sdk_v2_for_context(
    transaction: &crate::model_dataset::ModelDatasetTransaction<'_>,
    deployment: &openmybot_contracts::ids::DeploymentId,
    tenant: &openmybot_contracts::ids::TenantId,
    lease: &openmybot_application::RunExecutionLease,
) -> Result<openmybot_application::SdkGatewayRunBinding, openmybot_application::AgentContextError> {
    use openmybot_application::{
        AgentContextError as E, RunModelCredentialPolicy, RunModelDatasetSnapshot,
        RunModelV2Snapshot, SdkGatewayRunBinding,
    };
    use openmybot_contracts::versioned_model_selection::{
        ModelSelectionIntentSource, RunModelSelectionV2,
    };
    let bad = || E::Corrupt {
        field: "model_selection_v2",
    };
    let tx = transaction.as_transaction();
    let row = tx
        .query_opt(
            "SELECT s.*,r.created_at AS run_created_at,m.content AS input_content,
                t.anchor_kind,t.anchor_id
             FROM public.runs r JOIN public.threads t ON t.thread_id=r.thread_id
             JOIN openbot_internal.run_model_selection_v2_snapshots s ON s.run_id=r.run_id
             JOIN public.messages m ON m.message_id=r.run_id||':input'
             WHERE r.run_id=$1 AND r.thread_id=$2 AND r.bot_id=$3 AND r.actor_id=$4 AND r.fencing_token=$5
               AND r.status='running' AND t.status='active' AND t.deployment_id=$6 AND t.tenant_id=$7
               AND m.role='user' AND m.run_id=r.run_id AND m.thread_id=t.thread_id AND m.actor_id=r.actor_id",
            &[
                &lease.run_id().as_str(),
                &lease.thread_id().as_str(),
                &lease.bot_id().as_str(),
                &lease.actor_id().as_str(),
                &lease.fencing().get(),
                &deployment.as_str(),
                &tenant.as_str(),
            ],
        )
        .await
        .map_err(|_| E::Unavailable)?
        .ok_or(E::Stale)?;
    let s = crate::db::tables::run_model_selection_v2_snapshots::Row::try_from(&row)
        .map_err(|_| bad())?;
    let input: serde_json::Value = row.try_get("input_content").map_err(|_| bad())?;
    let object = input.as_object().ok_or_else(bad)?;
    if object.keys().any(|key| {
        !matches!(
            key.as_str(),
            "text" | "modelSelection" | "runAnchor" | "selectedSkillSlugs" | "artifactRefs"
        )
    }) || object
        .get("text")
        .and_then(serde_json::Value::as_str)
        .is_none()
    {
        return Err(bad());
    }
    if let Some(value) = object.get("selectedSkillSlugs") {
        let skills: Vec<String> = serde_json::from_value(value.clone()).map_err(|_| bad())?;
        if !openmybot_contracts::command::valid_selected_skill_slugs(&skills) {
            return Err(bad());
        }
    }
    if let Some(value) = object.get("artifactRefs") {
        let refs: Vec<String> = serde_json::from_value(value.clone()).map_err(|_| bad())?;
        crate::thread_directory::artifact_refs::validate_ids(&refs).map_err(|_| bad())?;
    }
    let intent_value = input.get("modelSelection").cloned().ok_or_else(bad)?;
    let selection: RunModelSelectionV2 = serde_json::from_value(intent_value).map_err(|_| bad())?;
    let anchor: ThreadRunAnchor =
        serde_json::from_value(input.get("runAnchor").cloned().ok_or_else(bad)?)
            .map_err(|_| bad())?;
    let anchor_kind: String = row.try_get("anchor_kind").map_err(|_| bad())?;
    let anchor_id: String = row.try_get("anchor_id").map_err(|_| bad())?;
    let anchor_matches = match anchor {
        ThreadRunAnchor::DirectBot => {
            anchor_kind == "direct_bot" && anchor_id == lease.bot_id().as_str()
        }
        ThreadRunAnchor::Channel { channel_id } => {
            anchor_kind == "channel" && anchor_id == channel_id.as_str()
        }
    };
    let generation = u64::try_from(s.auth_generation).map_err(|_| bad())?;
    let account_subject = s
        .account_subject
        .filter(|value| s.secret_id.is_none() && valid_sdk_account_subject(value))
        .ok_or_else(bad)?;
    let protocol = sdk_protocol_from_text(&s.protocol).map_err(|_| bad())?;
    if !anchor_matches
        || selection.source() != ModelSelectionIntentSource::SdkGateway
        || s.snapshot_schema != 2
        || s.source != "sdk_gateway"
        || s.run_id != lease.run_id().as_str()
        || s.deployment_id != deployment.as_str()
        || s.tenant_id != tenant.as_str()
        || s.owner_user_id != lease.actor_id().as_str()
        || selection.connection_id() != s.connection_id.to_string()
        || selection.expected_connection_revision() != s.connection_revision
        || selection.model_id() != s.model_id
        || selection.expected_catalog_revision() != s.catalog_revision
        || !is_canonical_https_origin(&s.endpoint)
        || !valid_sdk_model_name(&s.model)
        || s.model_id != format!("sdk_gateway:{}:{}", s.connection_id, s.model)
        || s.created_at
            != row
                .try_get::<_, OffsetDateTime>("run_created_at")
                .map_err(|_| bad())?
        || s.credential_policy != "sdk_gateway_strict_token_v1"
    {
        return Err(bad());
    }
    // Context projection verifies current actor presence/roles, active thread/lease/target and
    // dataset without gating on mutable connection/catalog state or user auth_generation drift.
    tx.query_opt(
        "SELECT u.id FROM public.users u WHERE u.id=$1
         AND EXISTS(SELECT 1 FROM public.user_roles ur WHERE ur.user_id=u.id AND ur.role IN ('user','admin'))
         AND NOT EXISTS(SELECT 1 FROM public.revoked_access ra WHERE ra.email=lower(u.email))",
        &[&lease.actor_id().as_str()],
    )
    .await
    .map_err(|_| E::Unavailable)?
    .ok_or(E::Stale)?;
    if !lock_v2_roles(
        tx,
        lease.actor_id().as_str(),
        SelectionPurpose::ContextCheck,
    )
    .await
    .map_err(|_| E::Unavailable)?
    {
        return Err(E::Stale);
    }
    let target = tx
        .query_opt(
            "SELECT t.thread_id,a.package_id IS NOT NULL AS packaged
             FROM public.threads t JOIN public.runs r ON r.thread_id=t.thread_id
             JOIN public.thread_leases l ON l.thread_id=t.thread_id AND l.fencing_token=r.fencing_token
             JOIN public.agents a ON a.id=r.bot_id JOIN public.agent_profiles p ON p.agent_id=a.id
             LEFT JOIN public.deployment_packages dp ON dp.id=a.package_id
             WHERE r.run_id=$1 AND t.thread_id=$2 AND r.bot_id=$3 AND r.actor_id=$4 AND r.fencing_token=$5
               AND r.status='running' AND t.status='active' AND t.deployment_id=$6 AND t.tenant_id=$7
               AND l.expires_at>clock_timestamp() AND a.type='built_in' AND p.deleted_at IS NULL
               AND (a.package_id IS NULL OR dp.tenant_id=$7)
               AND (p.visibility='public' OR p.owner_user_id=$4 OR EXISTS(SELECT 1 FROM public.user_roles ur WHERE ur.user_id=$4 AND ur.role='admin'))
               AND ((t.anchor_kind='direct_bot' AND t.anchor_id=a.id AND EXISTS(SELECT 1 FROM public.thread_memberships tm
                 WHERE tm.thread_id=t.thread_id AND tm.user_id=$4)) OR (t.anchor_kind='channel' AND EXISTS(
                 SELECT 1 FROM public.channels ch JOIN public.channel_memberships cm ON cm.channel_id=ch.id AND cm.user_id=$4
                 JOIN public.channel_agents ca ON ca.channel_id=ch.id AND ca.agent_id=a.id
                 LEFT JOIN public.deployment_packages cp ON cp.id=ch.package_id
                 WHERE ch.id=t.anchor_id AND (ch.package_id IS NULL OR cp.tenant_id=$7))))",
            &[
                &lease.run_id().as_str(),
                &lease.thread_id().as_str(),
                &lease.bot_id().as_str(),
                &lease.actor_id().as_str(),
                &lease.fencing().get(),
                &deployment.as_str(),
                &tenant.as_str(),
            ],
        )
        .await
        .map_err(|_| E::Unavailable)?
        .ok_or(E::Stale)?;
    let channel = (anchor_kind == "channel").then_some(anchor_id.as_str());
    if !lock_v2_agent_package(
        tx,
        lease.bot_id().as_str(),
        tenant.as_str(),
        target.try_get("packaged").map_err(|_| bad())?,
        SelectionPurpose::ContextCheck,
    )
    .await
    .map_err(|_| E::Unavailable)?
        || !lock_v2_anchor_membership(
            tx,
            lease.bot_id().as_str(),
            lease.actor_id().as_str(),
            tenant.as_str(),
            Some(lease.thread_id().as_str()),
            channel,
            SelectionPurpose::ContextCheck,
        )
        .await
        .map_err(|_| E::Unavailable)?
    {
        return Err(E::Stale);
    }
    let dataset = transaction
        .verify_current_dataset()
        .await
        .map_err(|error| match error {
            crate::model_dataset::ModelDatasetError::InvalidBinding => bad(),
            crate::model_dataset::ModelDatasetError::Unavailable => E::Unavailable,
        })?;
    if dataset.deployment() != deployment
        || dataset.tenant() != tenant
        || s.dataset_id != dataset.dataset_id()
        || s.dataset_binding_schema != dataset.binding_schema()
        || s.dataset_initial_origin != dataset.initial_origin().as_str()
        || s.dataset_binding_created_at != dataset.created_at()
    {
        return Err(bad());
    }
    let pure_dataset = RunModelDatasetSnapshot::new(
        s.dataset_id,
        s.dataset_binding_schema,
        dataset.initial_origin(),
        s.dataset_binding_created_at,
    )?;
    let snapshot = RunModelV2Snapshot::new(
        selection,
        pure_dataset,
        RunModelCredentialPolicy::SdkGatewayStrictTokenV1,
    )?;
    SdkGatewayRunBinding::from_verified_v2_snapshot(
        lease,
        deployment.clone(),
        tenant.clone(),
        openmybot_contracts::auth::AuthGeneration::new(generation),
        snapshot,
        account_subject,
        protocol,
        s.endpoint,
        s.model,
    )
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn load_sdk_v2_for_start(
    transaction: &crate::model_dataset::ModelDatasetTransaction<'_>,
    deployment: &openmybot_contracts::ids::DeploymentId,
    tenant: &openmybot_contracts::ids::TenantId,
    configured_origin: &str,
    expected: &openmybot_application::SdkGatewayRunBinding,
    admission: &crate::recovery_control::RecoveryWorkerLease<'_>,
) -> Result<LoadedSdkSelection, openmybot_application::ProviderPortError> {
    use openmybot_application::{
        AgentContextError, ProviderPortError, RunModelCredentialPolicy, RunModelDatasetSnapshot,
        RunModelV2Snapshot, SdkGatewayRunBinding,
    };
    use openmybot_contracts::auth::{AuthGeneration, Role};
    use openmybot_contracts::versioned_model_selection::{
        ModelSelectionIntentSource, RunModelSelectionV2,
    };
    let invalid = |field: &'static str| ProviderPortError::InvalidRequest { field };
    if expected.deployment() != deployment || expected.tenant() != tenant {
        return Err(invalid("sdk_gateway_scope"));
    }
    let configured_origin = crate::gateway_authority::normalize_gateway_origin(configured_origin)
        .map_err(|_| invalid("sdk_gateway_binding"))?;
    let lease = expected
        .identity_lease()
        .map_err(|_| invalid("sdk_gateway_binding"))?;
    let tx = transaction.as_transaction();
    match classify_selection_storage(tx, deployment, tenant, &lease).await {
        Ok(StoredSelectionKind::V2) => {}
        Err(AgentContextError::Unavailable) => return Err(ProviderPortError::Unavailable),
        _ => return Err(invalid("sdk_gateway_binding")),
    }
    let row = tx
        .query_opt(
            "SELECT s.*,r.created_at AS run_created_at,m.content AS input_content,
                t.anchor_kind,t.anchor_id,
                (r.budget_cost_currency IS NOT NULL OR r.budget_max_cost_micro_units IS NOT NULL) AS has_cost_cap
             FROM public.runs r JOIN public.threads t ON t.thread_id=r.thread_id
             JOIN openbot_internal.run_model_selection_v2_snapshots s ON s.run_id=r.run_id
             JOIN public.messages m ON m.message_id=r.run_id||':input'
             WHERE r.run_id=$1 AND r.thread_id=$2 AND r.bot_id=$3 AND r.actor_id=$4 AND r.fencing_token=$5
               AND r.status='running' AND t.status='active' AND t.deployment_id=$6 AND t.tenant_id=$7
               AND m.role='user' AND m.run_id=r.run_id AND m.thread_id=t.thread_id AND m.actor_id=r.actor_id",
            &[
                &lease.run_id().as_str(),
                &lease.thread_id().as_str(),
                &lease.bot_id().as_str(),
                &lease.actor_id().as_str(),
                &lease.fencing().get(),
                &deployment.as_str(),
                &tenant.as_str(),
            ],
        )
        .await
        .map_err(|_| ProviderPortError::Unavailable)?
        .ok_or_else(|| invalid("sdk_gateway_binding"))?;
    // (i) Cost cap check precedes binding and credential checks.
    if row
        .try_get::<_, bool>("has_cost_cap")
        .map_err(|_| invalid("sdk_gateway_binding"))?
    {
        return Err(invalid("sdk_gateway_unpriced"));
    }
    let s = crate::db::tables::run_model_selection_v2_snapshots::Row::try_from(&row)
        .map_err(|_| invalid("sdk_gateway_binding"))?;
    let input: serde_json::Value = row
        .try_get("input_content")
        .map_err(|_| invalid("sdk_gateway_binding"))?;
    let object = input
        .as_object()
        .ok_or_else(|| invalid("sdk_gateway_binding"))?;
    if object.keys().any(|key| {
        !matches!(
            key.as_str(),
            "text" | "modelSelection" | "runAnchor" | "selectedSkillSlugs" | "artifactRefs"
        )
    }) || object
        .get("text")
        .and_then(serde_json::Value::as_str)
        .is_none()
    {
        return Err(invalid("sdk_gateway_binding"));
    }
    if let Some(value) = object.get("selectedSkillSlugs") {
        let skills: Vec<String> =
            serde_json::from_value(value.clone()).map_err(|_| invalid("sdk_gateway_binding"))?;
        if !openmybot_contracts::command::valid_selected_skill_slugs(&skills) {
            return Err(invalid("sdk_gateway_binding"));
        }
    }
    if let Some(value) = object.get("artifactRefs") {
        let refs: Vec<String> =
            serde_json::from_value(value.clone()).map_err(|_| invalid("sdk_gateway_binding"))?;
        crate::thread_directory::artifact_refs::validate_ids(&refs)
            .map_err(|_| invalid("sdk_gateway_binding"))?;
    }
    let intent_value = input
        .get("modelSelection")
        .cloned()
        .ok_or_else(|| invalid("sdk_gateway_binding"))?;
    let selection: RunModelSelectionV2 =
        serde_json::from_value(intent_value).map_err(|_| invalid("sdk_gateway_binding"))?;
    let anchor: ThreadRunAnchor = serde_json::from_value(
        input
            .get("runAnchor")
            .cloned()
            .ok_or_else(|| invalid("sdk_gateway_binding"))?,
    )
    .map_err(|_| invalid("sdk_gateway_binding"))?;
    let anchor_kind: String = row
        .try_get("anchor_kind")
        .map_err(|_| invalid("sdk_gateway_binding"))?;
    let anchor_id: String = row
        .try_get("anchor_id")
        .map_err(|_| invalid("sdk_gateway_binding"))?;
    let anchor_matches = match anchor {
        ThreadRunAnchor::DirectBot => {
            anchor_kind == "direct_bot" && anchor_id == lease.bot_id().as_str()
        }
        ThreadRunAnchor::Channel { channel_id } => {
            anchor_kind == "channel" && anchor_id == channel_id.as_str()
        }
    };
    let snapshot_generation =
        u64::try_from(s.auth_generation).map_err(|_| invalid("sdk_gateway_binding"))?;
    let account_subject = s
        .account_subject
        .filter(|value| s.secret_id.is_none() && valid_sdk_account_subject(value))
        .ok_or_else(|| invalid("sdk_gateway_binding"))?;
    let protocol =
        sdk_protocol_from_text(&s.protocol).map_err(|_| invalid("sdk_gateway_binding"))?;
    if !anchor_matches
        || selection.source() != ModelSelectionIntentSource::SdkGateway
        || s.snapshot_schema != 2
        || s.source != "sdk_gateway"
        || s.run_id != lease.run_id().as_str()
        || s.deployment_id != deployment.as_str()
        || s.tenant_id != tenant.as_str()
        || s.owner_user_id != lease.actor_id().as_str()
        || selection.connection_id() != s.connection_id.to_string()
        || selection.expected_connection_revision() != s.connection_revision
        || selection.model_id() != s.model_id
        || selection.expected_catalog_revision() != s.catalog_revision
        || s.endpoint != configured_origin
        || !valid_sdk_model_name(&s.model)
        || s.model_id != format!("sdk_gateway:{}:{}", s.connection_id, s.model)
        || s.created_at
            != row
                .try_get::<_, OffsetDateTime>("run_created_at")
                .map_err(|_| invalid("sdk_gateway_binding"))?
        || s.credential_policy != "sdk_gateway_strict_token_v1"
    {
        return Err(invalid("sdk_gateway_binding"));
    }

    // (ii) FOR SHARE re-read of user, roles, thread/run/lease/target, connection, catalog, dataset, and binding equality.
    let user_row = tx
        .query_opt(
            "SELECT coalesce(u.auth_generation,0) AS current_auth_generation
             FROM public.users u
             WHERE u.id=$1
               AND EXISTS(SELECT 1 FROM public.user_roles ur WHERE ur.user_id=u.id AND ur.role IN ('user','admin'))
               AND NOT EXISTS(SELECT 1 FROM public.revoked_access ra WHERE ra.email=lower(u.email))
             FOR SHARE OF u",
            &[&lease.actor_id().as_str()],
        )
        .await
        .map_err(|_| ProviderPortError::Unavailable)?
        .ok_or_else(|| invalid("sdk_gateway_binding"))?;
    let current_user_auth_generation_i64: i64 = user_row
        .try_get("current_auth_generation")
        .map_err(|_| invalid("sdk_gateway_binding"))?;
    let current_user_auth_generation = AuthGeneration::new(
        u64::try_from(current_user_auth_generation_i64)
            .map_err(|_| invalid("sdk_gateway_credential"))?,
    );
    let role_rows = tx
        .query(
            "SELECT ur.role::text AS role FROM public.user_roles ur
             WHERE ur.user_id=$1 AND ur.role IN ('user','admin')
             ORDER BY ur.role
             FOR SHARE OF ur",
            &[&lease.actor_id().as_str()],
        )
        .await
        .map_err(|_| ProviderPortError::Unavailable)?;
    if role_rows.is_empty() {
        return Err(invalid("sdk_gateway_binding"));
    }
    let mut actor_roles = Vec::with_capacity(role_rows.len());
    for role_row in role_rows {
        let role_name: String = role_row
            .try_get("role")
            .map_err(|_| invalid("sdk_gateway_binding"))?;
        match role_name.as_str() {
            "user" => actor_roles.push(Role::User),
            "admin" => actor_roles.push(Role::Admin),
            _ => return Err(invalid("sdk_gateway_binding")),
        }
    }
    let target = tx
        .query_opt(
            "SELECT t.thread_id,a.package_id IS NOT NULL AS packaged
             FROM public.threads t JOIN public.runs r ON r.thread_id=t.thread_id
             JOIN public.thread_leases l ON l.thread_id=t.thread_id AND l.fencing_token=r.fencing_token
             JOIN public.agents a ON a.id=r.bot_id JOIN public.agent_profiles p ON p.agent_id=a.id
             LEFT JOIN public.deployment_packages dp ON dp.id=a.package_id
             WHERE r.run_id=$1 AND t.thread_id=$2 AND r.bot_id=$3 AND r.actor_id=$4 AND r.fencing_token=$5
               AND r.status='running' AND t.status='active' AND t.deployment_id=$6 AND t.tenant_id=$7
               AND l.expires_at>clock_timestamp() AND a.type='built_in' AND p.deleted_at IS NULL
               AND (a.package_id IS NULL OR dp.tenant_id=$7)
               AND (p.visibility='public' OR p.owner_user_id=$4 OR EXISTS(SELECT 1 FROM public.user_roles ur WHERE ur.user_id=$4 AND ur.role='admin'))
               AND ((t.anchor_kind='direct_bot' AND t.anchor_id=a.id AND EXISTS(SELECT 1 FROM public.thread_memberships tm
                 WHERE tm.thread_id=t.thread_id AND tm.user_id=$4)) OR (t.anchor_kind='channel' AND EXISTS(
                 SELECT 1 FROM public.channels ch JOIN public.channel_memberships cm ON cm.channel_id=ch.id AND cm.user_id=$4
                 JOIN public.channel_agents ca ON ca.channel_id=ch.id AND ca.agent_id=a.id
                 LEFT JOIN public.deployment_packages cp ON cp.id=ch.package_id
                 WHERE ch.id=t.anchor_id AND (ch.package_id IS NULL OR cp.tenant_id=$7))))
             FOR SHARE OF t,r,l,a,p",
            &[
                &lease.run_id().as_str(),
                &lease.thread_id().as_str(),
                &lease.bot_id().as_str(),
                &lease.actor_id().as_str(),
                &lease.fencing().get(),
                &deployment.as_str(),
                &tenant.as_str(),
            ],
        )
        .await
        .map_err(|_| ProviderPortError::Unavailable)?
        .ok_or_else(|| invalid("sdk_gateway_binding"))?;
    let channel = (anchor_kind == "channel").then_some(anchor_id.as_str());
    if !lock_v2_agent_package(
        tx,
        lease.bot_id().as_str(),
        tenant.as_str(),
        target
            .try_get("packaged")
            .map_err(|_| invalid("sdk_gateway_binding"))?,
        SelectionPurpose::AuthorizedStart,
    )
    .await
    .map_err(|_| ProviderPortError::Unavailable)?
        || !lock_v2_anchor_membership(
            tx,
            lease.bot_id().as_str(),
            lease.actor_id().as_str(),
            tenant.as_str(),
            Some(lease.thread_id().as_str()),
            channel,
            SelectionPurpose::AuthorizedStart,
        )
        .await
        .map_err(|_| ProviderPortError::Unavailable)?
    {
        return Err(invalid("sdk_gateway_binding"));
    }

    // Lock connection FOR SHARE without filtering state or auth_generation so (iii)/(iv) errors are not masked.
    let conn = tx
        .query_opt(
            "SELECT c.revision,c.account_id,c.issuer,c.enabled,c.deleted_at,c.state,c.auth_generation
             FROM public.sdk_gateway_connections c
             WHERE c.id=$1 AND c.deployment_id=$2 AND c.tenant_id=$3 AND c.owner_user_id=$4
             FOR SHARE OF c",
            &[
                &s.connection_id,
                &deployment.as_str(),
                &tenant.as_str(),
                &lease.actor_id().as_str(),
            ],
        )
        .await
        .map_err(|_| ProviderPortError::Unavailable)?
        .ok_or_else(|| invalid("sdk_gateway_binding"))?;
    let conn_deleted: Option<OffsetDateTime> = conn
        .try_get("deleted_at")
        .map_err(|_| invalid("sdk_gateway_binding"))?;
    let conn_enabled: bool = conn
        .try_get("enabled")
        .map_err(|_| invalid("sdk_gateway_binding"))?;
    let conn_revision: i64 = conn
        .try_get("revision")
        .map_err(|_| invalid("sdk_gateway_binding"))?;
    let conn_account_id: String = conn
        .try_get("account_id")
        .map_err(|_| invalid("sdk_gateway_binding"))?;
    let conn_issuer: String = conn
        .try_get("issuer")
        .map_err(|_| invalid("sdk_gateway_binding"))?;
    let conn_state: String = conn
        .try_get("state")
        .map_err(|_| invalid("sdk_gateway_binding"))?;
    let conn_auth_generation: i64 = conn
        .try_get("auth_generation")
        .map_err(|_| invalid("sdk_gateway_binding"))?;
    if conn_deleted.is_some()
        || !conn_enabled
        || conn_revision != s.connection_revision
        || conn_account_id != account_subject
        || conn_issuer != configured_origin
    {
        return Err(invalid("sdk_gateway_binding"));
    }

    let catalog = tx
        .query_opt(
            "SELECT cat.catalog_revision,cat.protocol,cat.model,cat.retired,cat.request_betas
             FROM public.sdk_gateway_model_catalogs cat
             WHERE cat.model_id=$1 AND cat.connection_id=$2
               AND cat.deployment_id=$3 AND cat.tenant_id=$4 AND cat.owner_user_id=$5
             FOR SHARE OF cat",
            &[
                &s.model_id,
                &s.connection_id,
                &deployment.as_str(),
                &tenant.as_str(),
                &lease.actor_id().as_str(),
            ],
        )
        .await
        .map_err(|_| ProviderPortError::Unavailable)?
        .ok_or_else(|| invalid("sdk_gateway_binding"))?;
    let cat_retired: bool = catalog
        .try_get("retired")
        .map_err(|_| invalid("sdk_gateway_binding"))?;
    let cat_revision: i64 = catalog
        .try_get("catalog_revision")
        .map_err(|_| invalid("sdk_gateway_binding"))?;
    let cat_protocol: String = catalog
        .try_get("protocol")
        .map_err(|_| invalid("sdk_gateway_binding"))?;
    let cat_model: String = catalog
        .try_get("model")
        .map_err(|_| invalid("sdk_gateway_binding"))?;
    let request_betas: String = catalog
        .try_get("request_betas")
        .map_err(|_| invalid("sdk_gateway_binding"))?;
    if cat_retired
        || cat_revision != s.catalog_revision
        || cat_protocol != s.protocol
        || cat_model != s.model
        || request_betas.len() > 1024
        || request_betas.chars().any(char::is_control)
    {
        return Err(invalid("sdk_gateway_binding"));
    }

    let dataset = transaction
        .verify_current_dataset()
        .await
        .map_err(|error| match error {
            crate::model_dataset::ModelDatasetError::InvalidBinding => {
                invalid("sdk_gateway_binding")
            }
            crate::model_dataset::ModelDatasetError::Unavailable => ProviderPortError::Unavailable,
        })?;
    if dataset.deployment() != deployment
        || dataset.tenant() != tenant
        || s.dataset_id != dataset.dataset_id()
        || s.dataset_binding_schema != dataset.binding_schema()
        || s.dataset_initial_origin != dataset.initial_origin().as_str()
        || s.dataset_binding_created_at != dataset.created_at()
    {
        return Err(invalid("sdk_gateway_binding"));
    }
    let pure_dataset = RunModelDatasetSnapshot::new(
        s.dataset_id.clone(),
        s.dataset_binding_schema,
        dataset.initial_origin(),
        s.dataset_binding_created_at,
    )
    .map_err(|_| invalid("sdk_gateway_binding"))?;
    let snapshot = RunModelV2Snapshot::new(
        selection,
        pure_dataset,
        RunModelCredentialPolicy::SdkGatewayStrictTokenV1,
    )
    .map_err(|_| invalid("sdk_gateway_binding"))?;
    let binding = SdkGatewayRunBinding::from_verified_v2_snapshot(
        &lease,
        deployment.clone(),
        tenant.clone(),
        AuthGeneration::new(snapshot_generation),
        snapshot,
        account_subject.clone(),
        protocol,
        s.endpoint.clone(),
        s.model.clone(),
    )
    .map_err(|_| invalid("sdk_gateway_binding"))?;
    if &binding != expected {
        return Err(invalid("sdk_gateway_binding"));
    }

    // (iii) Credential checks precede rotation_pending (stale generation in rotation_pending is credential error, non-retryable).
    if matches!(conn_state.as_str(), "missing" | "auth_required")
        || conn_auth_generation != current_user_auth_generation_i64
        || s.auth_generation != current_user_auth_generation_i64
    {
        return Err(invalid("sdk_gateway_credential"));
    }
    crate::restore_reconfirmation::require_confirmed_before(
        tx,
        crate::restore_reconfirmation::RequirementSource {
            cohort: admission.restore_cohort(),
            kind: crate::restore_reconfirmation::RequirementKind::SdkSecret,
            source_ref: &s.connection_id.to_string(),
        },
        admission.deadline(),
    )
    .await
    .map_err(|error| match error {
        crate::restore_reconfirmation::RestoreReconfirmationError::NotConfirmed => {
            invalid("sdk_gateway_credential")
        }
        _ => ProviderPortError::Unavailable,
    })?;
    admission
        .verify_current_before(admission.deadline())
        .map_err(|_| ProviderPortError::Unavailable)?;

    // (iv) Active concurrent rotation within current generation returns retryable Unavailable.
    if conn_state == "rotation_pending" {
        return Err(ProviderPortError::Unavailable);
    }
    if conn_state != "ready" {
        return Err(invalid("sdk_gateway_credential"));
    }

    // (v) Single-statement RC final check on ready state.
    if !verify_final_v2_authority_sdk(
        tx,
        FinalV2AuthoritySdk {
            deployment: deployment.as_str(),
            tenant: tenant.as_str(),
            actor: lease.actor_id().as_str(),
            user_auth_generation: s.auth_generation,
            thread: lease.thread_id().as_str(),
            bot: lease.bot_id().as_str(),
            anchor_kind: &anchor_kind,
            anchor_id: &anchor_id,
            fencing: lease.fencing().get(),
            run: Some(lease.run_id().as_str()),
            connection_id: &s.connection_id,
            connection_revision: s.connection_revision,
            account_subject: &account_subject,
            protocol: &s.protocol,
            endpoint: &s.endpoint,
            model: &s.model,
            model_id: &s.model_id,
            catalog_revision: s.catalog_revision,
            dataset: &dataset,
        },
    )
    .await
    .map_err(|_| ProviderPortError::Unavailable)?
    {
        return Err(invalid("sdk_gateway_binding"));
    }
    Ok(LoadedSdkSelection {
        binding,
        connection_id: s.connection_id,
        connection_revision: s.connection_revision,
        current_user_auth_generation,
        actor_roles,
        request_betas,
    })
}

async fn load_account_bridge_v2_for_context(
    transaction: &crate::model_dataset::ModelDatasetTransaction<'_>,
    deployment: &openmybot_contracts::ids::DeploymentId,
    tenant: &openmybot_contracts::ids::TenantId,
    lease: &openmybot_application::RunExecutionLease,
) -> Result<openmybot_application::AccountBridgeRunBinding, openmybot_application::AgentContextError>
{
    use openmybot_application::{
        AccountBridgeRunBinding, AgentContextError as E, RunModelCredentialPolicy,
        RunModelDatasetSnapshot, RunModelV2Snapshot,
    };
    use openmybot_contracts::account_bridge::AccountBridgeConnector;
    use openmybot_contracts::versioned_model_selection::{
        ModelSelectionIntentSource, RunModelSelectionV2,
    };
    let bad = || E::Corrupt {
        field: "model_selection_v2",
    };
    let tx = transaction.as_transaction();
    let row = tx
        .query_opt(
            "SELECT s.*,r.created_at AS run_created_at,m.content AS input_content,
                t.anchor_kind,t.anchor_id
             FROM public.runs r JOIN public.threads t ON t.thread_id=r.thread_id
             JOIN openbot_internal.run_model_selection_v2_snapshots s ON s.run_id=r.run_id
             JOIN public.messages m ON m.message_id=r.run_id||':input'
             WHERE r.run_id=$1 AND r.thread_id=$2 AND r.bot_id=$3 AND r.actor_id=$4 AND r.fencing_token=$5
               AND r.status='running' AND t.status='active' AND t.deployment_id=$6 AND t.tenant_id=$7
               AND m.role='user' AND m.run_id=r.run_id AND m.thread_id=t.thread_id AND m.actor_id=r.actor_id",
            &[
                &lease.run_id().as_str(),
                &lease.thread_id().as_str(),
                &lease.bot_id().as_str(),
                &lease.actor_id().as_str(),
                &lease.fencing().get(),
                &deployment.as_str(),
                &tenant.as_str(),
            ],
        )
        .await
        .map_err(|_| E::Unavailable)?
        .ok_or(E::Stale)?;
    let s = crate::db::tables::run_model_selection_v2_snapshots::Row::try_from(&row)
        .map_err(|_| bad())?;
    let input: serde_json::Value = row.try_get("input_content").map_err(|_| bad())?;
    let object = input.as_object().ok_or_else(bad)?;
    if object.keys().any(|key| {
        !matches!(
            key.as_str(),
            "text" | "modelSelection" | "runAnchor" | "selectedSkillSlugs" | "artifactRefs"
        )
    }) || object
        .get("text")
        .and_then(serde_json::Value::as_str)
        .is_none()
    {
        return Err(bad());
    }
    if let Some(value) = object.get("selectedSkillSlugs") {
        let skills: Vec<String> = serde_json::from_value(value.clone()).map_err(|_| bad())?;
        if !openmybot_contracts::command::valid_selected_skill_slugs(&skills) {
            return Err(bad());
        }
    }
    if let Some(value) = object.get("artifactRefs") {
        let refs: Vec<String> = serde_json::from_value(value.clone()).map_err(|_| bad())?;
        crate::thread_directory::artifact_refs::validate_ids(&refs).map_err(|_| bad())?;
    }
    let intent_value = input.get("modelSelection").cloned().ok_or_else(bad)?;
    let selection: RunModelSelectionV2 = serde_json::from_value(intent_value).map_err(|_| bad())?;
    let anchor: ThreadRunAnchor =
        serde_json::from_value(input.get("runAnchor").cloned().ok_or_else(bad)?)
            .map_err(|_| bad())?;
    let anchor_kind: String = row.try_get("anchor_kind").map_err(|_| bad())?;
    let anchor_id: String = row.try_get("anchor_id").map_err(|_| bad())?;
    let anchor_matches = match anchor {
        ThreadRunAnchor::DirectBot => {
            anchor_kind == "direct_bot" && anchor_id == lease.bot_id().as_str()
        }
        ThreadRunAnchor::Channel { channel_id } => {
            anchor_kind == "channel" && anchor_id == channel_id.as_str()
        }
    };
    let generation = u64::try_from(s.auth_generation).map_err(|_| bad())?;
    let account_subject = s
        .account_subject
        .filter(|value| s.secret_id.is_none() && valid_account_bridge_account_subject(value))
        .ok_or_else(bad)?;
    let connector = AccountBridgeConnector::parse(&s.endpoint).ok_or_else(bad)?;
    if !anchor_matches
        || selection.source() != ModelSelectionIntentSource::AccountBridge
        || s.snapshot_schema != 2
        || s.source != "account_bridge"
        || s.run_id != lease.run_id().as_str()
        || s.deployment_id != deployment.as_str()
        || s.tenant_id != tenant.as_str()
        || s.owner_user_id != lease.actor_id().as_str()
        || selection.connection_id() != s.connection_id.to_string()
        || selection.expected_connection_revision() != s.connection_revision
        || selection.model_id() != s.model_id
        || selection.expected_catalog_revision() != s.catalog_revision
        || s.protocol != "anthropic_messages"
        || !valid_account_bridge_model_name(&s.model)
        || s.model_id != format!("account_bridge:{}:{}", s.connection_id, s.model)
        || s.created_at
            != row
                .try_get::<_, OffsetDateTime>("run_created_at")
                .map_err(|_| bad())?
        || s.credential_policy != "account_bridge_strict_token_v1"
    {
        return Err(bad());
    }
    tx.query_opt(
        "SELECT u.id FROM public.users u WHERE u.id=$1
         AND EXISTS(SELECT 1 FROM public.user_roles ur WHERE ur.user_id=u.id AND ur.role IN ('user','admin'))
         AND NOT EXISTS(SELECT 1 FROM public.revoked_access ra WHERE ra.email=lower(u.email))",
        &[&lease.actor_id().as_str()],
    )
    .await
    .map_err(|_| E::Unavailable)?
    .ok_or(E::Stale)?;
    if !lock_v2_roles(
        tx,
        lease.actor_id().as_str(),
        SelectionPurpose::ContextCheck,
    )
    .await
    .map_err(|_| E::Unavailable)?
    {
        return Err(E::Stale);
    }
    let target = tx
        .query_opt(
            "SELECT t.thread_id,a.package_id IS NOT NULL AS packaged
             FROM public.threads t JOIN public.runs r ON r.thread_id=t.thread_id
             JOIN public.thread_leases l ON l.thread_id=t.thread_id AND l.fencing_token=r.fencing_token
             JOIN public.agents a ON a.id=r.bot_id JOIN public.agent_profiles p ON p.agent_id=a.id
             LEFT JOIN public.deployment_packages dp ON dp.id=a.package_id
             WHERE r.run_id=$1 AND t.thread_id=$2 AND r.bot_id=$3 AND r.actor_id=$4 AND r.fencing_token=$5
               AND r.status='running' AND t.status='active' AND t.deployment_id=$6 AND t.tenant_id=$7
               AND l.expires_at>clock_timestamp() AND a.type='built_in' AND p.deleted_at IS NULL
               AND (a.package_id IS NULL OR dp.tenant_id=$7)
               AND (p.visibility='public' OR p.owner_user_id=$4 OR EXISTS(SELECT 1 FROM public.user_roles ur WHERE ur.user_id=$4 AND ur.role='admin'))
               AND ((t.anchor_kind='direct_bot' AND t.anchor_id=a.id AND EXISTS(SELECT 1 FROM public.thread_memberships tm
                 WHERE tm.thread_id=t.thread_id AND tm.user_id=$4)) OR (t.anchor_kind='channel' AND EXISTS(
                 SELECT 1 FROM public.channels ch JOIN public.channel_memberships cm ON cm.channel_id=ch.id AND cm.user_id=$4
                 JOIN public.channel_agents ca ON ca.channel_id=ch.id AND ca.agent_id=a.id
                 LEFT JOIN public.deployment_packages cp ON cp.id=ch.package_id
                 WHERE ch.id=t.anchor_id AND (ch.package_id IS NULL OR cp.tenant_id=$7))))",
            &[
                &lease.run_id().as_str(),
                &lease.thread_id().as_str(),
                &lease.bot_id().as_str(),
                &lease.actor_id().as_str(),
                &lease.fencing().get(),
                &deployment.as_str(),
                &tenant.as_str(),
            ],
        )
        .await
        .map_err(|_| E::Unavailable)?
        .ok_or(E::Stale)?;
    let channel = (anchor_kind == "channel").then_some(anchor_id.as_str());
    if !lock_v2_agent_package(
        tx,
        lease.bot_id().as_str(),
        tenant.as_str(),
        target.try_get("packaged").map_err(|_| bad())?,
        SelectionPurpose::ContextCheck,
    )
    .await
    .map_err(|_| E::Unavailable)?
        || !lock_v2_anchor_membership(
            tx,
            lease.bot_id().as_str(),
            lease.actor_id().as_str(),
            tenant.as_str(),
            Some(lease.thread_id().as_str()),
            channel,
            SelectionPurpose::ContextCheck,
        )
        .await
        .map_err(|_| E::Unavailable)?
    {
        return Err(E::Stale);
    }
    let dataset = transaction
        .verify_current_dataset()
        .await
        .map_err(|error| match error {
            crate::model_dataset::ModelDatasetError::InvalidBinding => bad(),
            crate::model_dataset::ModelDatasetError::Unavailable => E::Unavailable,
        })?;
    if dataset.deployment() != deployment
        || dataset.tenant() != tenant
        || s.dataset_id != dataset.dataset_id()
        || s.dataset_binding_schema != dataset.binding_schema()
        || s.dataset_initial_origin != dataset.initial_origin().as_str()
        || s.dataset_binding_created_at != dataset.created_at()
    {
        return Err(bad());
    }
    let pure_dataset = RunModelDatasetSnapshot::new(
        s.dataset_id,
        s.dataset_binding_schema,
        dataset.initial_origin(),
        s.dataset_binding_created_at,
    )?;
    let snapshot = RunModelV2Snapshot::new(
        selection,
        pure_dataset,
        RunModelCredentialPolicy::AccountBridgeStrictTokenV1,
    )?;
    AccountBridgeRunBinding::from_verified_v2_snapshot(
        lease,
        deployment.clone(),
        tenant.clone(),
        openmybot_contracts::auth::AuthGeneration::new(generation),
        snapshot,
        account_subject,
        connector,
        s.model,
    )
}

pub(crate) async fn load_account_bridge_v2_for_start(
    transaction: &crate::model_dataset::ModelDatasetTransaction<'_>,
    deployment: &openmybot_contracts::ids::DeploymentId,
    tenant: &openmybot_contracts::ids::TenantId,
    expected: &openmybot_application::AccountBridgeRunBinding,
) -> Result<LoadedAccountBridgeSelection, openmybot_application::ProviderPortError> {
    use openmybot_application::{
        AccountBridgeRunBinding, AgentContextError, ProviderPortError, RunModelCredentialPolicy,
        RunModelDatasetSnapshot, RunModelV2Snapshot,
    };
    use openmybot_contracts::account_bridge::AccountBridgeConnector;
    use openmybot_contracts::auth::{AuthGeneration, Role};
    use openmybot_contracts::versioned_model_selection::{
        ModelSelectionIntentSource, RunModelSelectionV2,
    };
    let invalid = |field: &'static str| ProviderPortError::InvalidRequest { field };
    if expected.deployment() != deployment || expected.tenant() != tenant {
        return Err(invalid("account_bridge_scope"));
    }
    let lease = expected
        .identity_lease()
        .map_err(|_| invalid("account_bridge_binding"))?;
    let tx = transaction.as_transaction();
    match classify_selection_storage(tx, deployment, tenant, &lease).await {
        Ok(StoredSelectionKind::V2) => {}
        Err(AgentContextError::Unavailable) => return Err(ProviderPortError::Unavailable),
        _ => return Err(invalid("account_bridge_binding")),
    }
    let row = tx
        .query_opt(
            "SELECT s.*,r.created_at AS run_created_at,m.content AS input_content,
                t.anchor_kind,t.anchor_id,
                (r.budget_cost_currency IS NOT NULL OR r.budget_max_cost_micro_units IS NOT NULL) AS has_cost_cap
             FROM public.runs r JOIN public.threads t ON t.thread_id=r.thread_id
             JOIN openbot_internal.run_model_selection_v2_snapshots s ON s.run_id=r.run_id
             JOIN public.messages m ON m.message_id=r.run_id||':input'
             WHERE r.run_id=$1 AND r.thread_id=$2 AND r.bot_id=$3 AND r.actor_id=$4 AND r.fencing_token=$5
               AND r.status='running' AND t.status='active' AND t.deployment_id=$6 AND t.tenant_id=$7
               AND m.role='user' AND m.run_id=r.run_id AND m.thread_id=t.thread_id AND m.actor_id=r.actor_id",
            &[
                &lease.run_id().as_str(),
                &lease.thread_id().as_str(),
                &lease.bot_id().as_str(),
                &lease.actor_id().as_str(),
                &lease.fencing().get(),
                &deployment.as_str(),
                &tenant.as_str(),
            ],
        )
        .await
        .map_err(|_| ProviderPortError::Unavailable)?
        .ok_or_else(|| invalid("account_bridge_binding"))?;
    // (i) Cost cap check precedes binding and credential checks.
    if row
        .try_get::<_, bool>("has_cost_cap")
        .map_err(|_| invalid("account_bridge_binding"))?
    {
        return Err(invalid("account_bridge_unpriced"));
    }
    let s = crate::db::tables::run_model_selection_v2_snapshots::Row::try_from(&row)
        .map_err(|_| invalid("account_bridge_binding"))?;
    let input: serde_json::Value = row
        .try_get("input_content")
        .map_err(|_| invalid("account_bridge_binding"))?;
    let object = input
        .as_object()
        .ok_or_else(|| invalid("account_bridge_binding"))?;
    if object.keys().any(|key| {
        !matches!(
            key.as_str(),
            "text" | "modelSelection" | "runAnchor" | "selectedSkillSlugs" | "artifactRefs"
        )
    }) || object
        .get("text")
        .and_then(serde_json::Value::as_str)
        .is_none()
    {
        return Err(invalid("account_bridge_binding"));
    }
    if let Some(value) = object.get("selectedSkillSlugs") {
        let skills: Vec<String> =
            serde_json::from_value(value.clone()).map_err(|_| invalid("account_bridge_binding"))?;
        if !openmybot_contracts::command::valid_selected_skill_slugs(&skills) {
            return Err(invalid("account_bridge_binding"));
        }
    }
    if let Some(value) = object.get("artifactRefs") {
        let refs: Vec<String> =
            serde_json::from_value(value.clone()).map_err(|_| invalid("account_bridge_binding"))?;
        crate::thread_directory::artifact_refs::validate_ids(&refs)
            .map_err(|_| invalid("account_bridge_binding"))?;
    }
    let intent_value = input
        .get("modelSelection")
        .cloned()
        .ok_or_else(|| invalid("account_bridge_binding"))?;
    let selection: RunModelSelectionV2 =
        serde_json::from_value(intent_value).map_err(|_| invalid("account_bridge_binding"))?;
    let anchor: ThreadRunAnchor = serde_json::from_value(
        input
            .get("runAnchor")
            .cloned()
            .ok_or_else(|| invalid("account_bridge_binding"))?,
    )
    .map_err(|_| invalid("account_bridge_binding"))?;
    let anchor_kind: String = row
        .try_get("anchor_kind")
        .map_err(|_| invalid("account_bridge_binding"))?;
    let anchor_id: String = row
        .try_get("anchor_id")
        .map_err(|_| invalid("account_bridge_binding"))?;
    let anchor_matches = match anchor {
        ThreadRunAnchor::DirectBot => {
            anchor_kind == "direct_bot" && anchor_id == lease.bot_id().as_str()
        }
        ThreadRunAnchor::Channel { channel_id } => {
            anchor_kind == "channel" && anchor_id == channel_id.as_str()
        }
    };
    let snapshot_generation =
        u64::try_from(s.auth_generation).map_err(|_| invalid("account_bridge_binding"))?;
    let account_subject = s
        .account_subject
        .filter(|value| s.secret_id.is_none() && valid_account_bridge_account_subject(value))
        .ok_or_else(|| invalid("account_bridge_binding"))?;
    let connector = AccountBridgeConnector::parse(&s.endpoint)
        .ok_or_else(|| invalid("account_bridge_binding"))?;
    if !anchor_matches
        || selection.source() != ModelSelectionIntentSource::AccountBridge
        || s.snapshot_schema != 2
        || s.source != "account_bridge"
        || s.run_id != lease.run_id().as_str()
        || s.deployment_id != deployment.as_str()
        || s.tenant_id != tenant.as_str()
        || s.owner_user_id != lease.actor_id().as_str()
        || selection.connection_id() != s.connection_id.to_string()
        || selection.expected_connection_revision() != s.connection_revision
        || selection.model_id() != s.model_id
        || selection.expected_catalog_revision() != s.catalog_revision
        || s.protocol != "anthropic_messages"
        || !valid_account_bridge_model_name(&s.model)
        || s.model_id != format!("account_bridge:{}:{}", s.connection_id, s.model)
        || s.created_at
            != row
                .try_get::<_, OffsetDateTime>("run_created_at")
                .map_err(|_| invalid("account_bridge_binding"))?
        || s.credential_policy != "account_bridge_strict_token_v1"
    {
        return Err(invalid("account_bridge_binding"));
    }

    // (ii) FOR SHARE re-read of user, roles, thread/run/lease/target, connection, catalog, dataset, and binding equality.
    let user_row = tx
        .query_opt(
            "SELECT coalesce(u.auth_generation,0) AS current_auth_generation
             FROM public.users u
             WHERE u.id=$1
               AND EXISTS(SELECT 1 FROM public.user_roles ur WHERE ur.user_id=u.id AND ur.role IN ('user','admin'))
               AND NOT EXISTS(SELECT 1 FROM public.revoked_access ra WHERE ra.email=lower(u.email))
             FOR SHARE OF u",
            &[&lease.actor_id().as_str()],
        )
        .await
        .map_err(|_| ProviderPortError::Unavailable)?
        .ok_or_else(|| invalid("account_bridge_binding"))?;
    let current_user_auth_generation_i64: i64 = user_row
        .try_get("current_auth_generation")
        .map_err(|_| invalid("account_bridge_binding"))?;
    let current_user_auth_generation = AuthGeneration::new(
        u64::try_from(current_user_auth_generation_i64)
            .map_err(|_| invalid("account_bridge_credential"))?,
    );
    let role_rows = tx
        .query(
            "SELECT ur.role::text AS role FROM public.user_roles ur
             WHERE ur.user_id=$1 AND ur.role IN ('user','admin')
             ORDER BY ur.role
             FOR SHARE OF ur",
            &[&lease.actor_id().as_str()],
        )
        .await
        .map_err(|_| ProviderPortError::Unavailable)?;
    if role_rows.is_empty() {
        return Err(invalid("account_bridge_binding"));
    }
    let mut actor_roles = Vec::with_capacity(role_rows.len());
    for role_row in role_rows {
        let role_name: String = role_row
            .try_get("role")
            .map_err(|_| invalid("account_bridge_binding"))?;
        match role_name.as_str() {
            "user" => actor_roles.push(Role::User),
            "admin" => actor_roles.push(Role::Admin),
            _ => return Err(invalid("account_bridge_binding")),
        }
    }
    let target = tx
        .query_opt(
            "SELECT t.thread_id,a.package_id IS NOT NULL AS packaged
             FROM public.threads t JOIN public.runs r ON r.thread_id=t.thread_id
             JOIN public.thread_leases l ON l.thread_id=t.thread_id AND l.fencing_token=r.fencing_token
             JOIN public.agents a ON a.id=r.bot_id JOIN public.agent_profiles p ON p.agent_id=a.id
             LEFT JOIN public.deployment_packages dp ON dp.id=a.package_id
             WHERE r.run_id=$1 AND t.thread_id=$2 AND r.bot_id=$3 AND r.actor_id=$4 AND r.fencing_token=$5
               AND r.status='running' AND t.status='active' AND t.deployment_id=$6 AND t.tenant_id=$7
               AND l.expires_at>clock_timestamp() AND a.type='built_in' AND p.deleted_at IS NULL
               AND (a.package_id IS NULL OR dp.tenant_id=$7)
               AND (p.visibility='public' OR p.owner_user_id=$4 OR EXISTS(SELECT 1 FROM public.user_roles ur WHERE ur.user_id=$4 AND ur.role='admin'))
               AND ((t.anchor_kind='direct_bot' AND t.anchor_id=a.id AND EXISTS(SELECT 1 FROM public.thread_memberships tm
                 WHERE tm.thread_id=t.thread_id AND tm.user_id=$4)) OR (t.anchor_kind='channel' AND EXISTS(
                 SELECT 1 FROM public.channels ch JOIN public.channel_memberships cm ON cm.channel_id=ch.id AND cm.user_id=$4
                 JOIN public.channel_agents ca ON ca.channel_id=ch.id AND ca.agent_id=a.id
                 LEFT JOIN public.deployment_packages cp ON cp.id=ch.package_id
                 WHERE ch.id=t.anchor_id AND (ch.package_id IS NULL OR cp.tenant_id=$7))))
             FOR SHARE OF t,r,l,a,p",
            &[
                &lease.run_id().as_str(),
                &lease.thread_id().as_str(),
                &lease.bot_id().as_str(),
                &lease.actor_id().as_str(),
                &lease.fencing().get(),
                &deployment.as_str(),
                &tenant.as_str(),
            ],
        )
        .await
        .map_err(|_| ProviderPortError::Unavailable)?
        .ok_or_else(|| invalid("account_bridge_binding"))?;
    let channel = (anchor_kind == "channel").then_some(anchor_id.as_str());
    if !lock_v2_agent_package(
        tx,
        lease.bot_id().as_str(),
        tenant.as_str(),
        target
            .try_get("packaged")
            .map_err(|_| invalid("account_bridge_binding"))?,
        SelectionPurpose::AuthorizedStart,
    )
    .await
    .map_err(|_| ProviderPortError::Unavailable)?
        || !lock_v2_anchor_membership(
            tx,
            lease.bot_id().as_str(),
            lease.actor_id().as_str(),
            tenant.as_str(),
            Some(lease.thread_id().as_str()),
            channel,
            SelectionPurpose::AuthorizedStart,
        )
        .await
        .map_err(|_| ProviderPortError::Unavailable)?
    {
        return Err(invalid("account_bridge_binding"));
    }

    // Lock connection FOR SHARE without filtering state or auth_generation so (iii)/(iv) errors are not masked.
    let conn = tx
        .query_opt(
            "SELECT c.revision,c.connector_id,c.account_id,c.enabled,c.deleted_at,c.state,c.auth_generation,c.pending_operation_id
             FROM public.account_bridge_connections c
             WHERE c.id=$1 AND c.deployment_id=$2 AND c.tenant_id=$3 AND c.owner_user_id=$4
             FOR SHARE OF c",
            &[
                &s.connection_id,
                &deployment.as_str(),
                &tenant.as_str(),
                &lease.actor_id().as_str(),
            ],
        )
        .await
        .map_err(|_| ProviderPortError::Unavailable)?
        .ok_or_else(|| invalid("account_bridge_binding"))?;
    let conn_deleted: Option<OffsetDateTime> = conn
        .try_get("deleted_at")
        .map_err(|_| invalid("account_bridge_binding"))?;
    let conn_enabled: bool = conn
        .try_get("enabled")
        .map_err(|_| invalid("account_bridge_binding"))?;
    let conn_revision: i64 = conn
        .try_get("revision")
        .map_err(|_| invalid("account_bridge_binding"))?;
    let conn_connector_id: String = conn
        .try_get("connector_id")
        .map_err(|_| invalid("account_bridge_binding"))?;
    let conn_account_id: String = conn
        .try_get("account_id")
        .map_err(|_| invalid("account_bridge_binding"))?;
    let conn_state: String = conn
        .try_get("state")
        .map_err(|_| invalid("account_bridge_binding"))?;
    let conn_auth_generation: i64 = conn
        .try_get("auth_generation")
        .map_err(|_| invalid("account_bridge_binding"))?;
    let conn_pending_op: Option<Uuid> = conn
        .try_get("pending_operation_id")
        .map_err(|_| invalid("account_bridge_binding"))?;
    if conn_deleted.is_some()
        || !conn_enabled
        || conn_revision != s.connection_revision
        || conn_connector_id != s.endpoint
        || conn_account_id != account_subject
    {
        return Err(invalid("account_bridge_binding"));
    }

    let catalog = tx
        .query_opt(
            "SELECT cat.catalog_revision,cat.model,cat.retired
             FROM public.account_bridge_model_catalogs cat
             WHERE cat.model_id=$1 AND cat.connection_id=$2
               AND cat.deployment_id=$3 AND cat.tenant_id=$4 AND cat.owner_user_id=$5
             FOR SHARE OF cat",
            &[
                &s.model_id,
                &s.connection_id,
                &deployment.as_str(),
                &tenant.as_str(),
                &lease.actor_id().as_str(),
            ],
        )
        .await
        .map_err(|_| ProviderPortError::Unavailable)?
        .ok_or_else(|| invalid("account_bridge_binding"))?;
    let cat_retired: bool = catalog
        .try_get("retired")
        .map_err(|_| invalid("account_bridge_binding"))?;
    let cat_revision: i64 = catalog
        .try_get("catalog_revision")
        .map_err(|_| invalid("account_bridge_binding"))?;
    let cat_model: String = catalog
        .try_get("model")
        .map_err(|_| invalid("account_bridge_binding"))?;
    if cat_retired || cat_revision != s.catalog_revision || cat_model != s.model {
        return Err(invalid("account_bridge_binding"));
    }

    let dataset = transaction
        .verify_current_dataset()
        .await
        .map_err(|error| match error {
            crate::model_dataset::ModelDatasetError::InvalidBinding => {
                invalid("account_bridge_binding")
            }
            crate::model_dataset::ModelDatasetError::Unavailable => ProviderPortError::Unavailable,
        })?;
    if dataset.deployment() != deployment
        || dataset.tenant() != tenant
        || s.dataset_id != dataset.dataset_id()
        || s.dataset_binding_schema != dataset.binding_schema()
        || s.dataset_initial_origin != dataset.initial_origin().as_str()
        || s.dataset_binding_created_at != dataset.created_at()
    {
        return Err(invalid("account_bridge_binding"));
    }
    let pure_dataset = RunModelDatasetSnapshot::new(
        s.dataset_id.clone(),
        s.dataset_binding_schema,
        dataset.initial_origin(),
        s.dataset_binding_created_at,
    )
    .map_err(|_| invalid("account_bridge_binding"))?;
    let snapshot = RunModelV2Snapshot::new(
        selection,
        pure_dataset,
        RunModelCredentialPolicy::AccountBridgeStrictTokenV1,
    )
    .map_err(|_| invalid("account_bridge_binding"))?;
    let binding = AccountBridgeRunBinding::from_verified_v2_snapshot(
        &lease,
        deployment.clone(),
        tenant.clone(),
        AuthGeneration::new(snapshot_generation),
        snapshot,
        account_subject.clone(),
        connector,
        s.model.clone(),
    )
    .map_err(|_| invalid("account_bridge_binding"))?;
    if &binding != expected {
        return Err(invalid("account_bridge_binding"));
    }

    // (iii) Credential checks precede rotation_pending (stale generation in rotation_pending is credential error, non-retryable).
    if matches!(conn_state.as_str(), "missing" | "auth_required")
        || conn_auth_generation != current_user_auth_generation_i64
        || s.auth_generation != current_user_auth_generation_i64
    {
        return Err(invalid("account_bridge_credential"));
    }

    // (iv) Active concurrent rotation within current generation returns retryable Unavailable.
    if conn_state == "rotation_pending" {
        return Err(ProviderPortError::Unavailable);
    }
    if conn_pending_op.is_some() {
        return Err(invalid("account_bridge_binding"));
    }
    if conn_state != "ready" {
        return Err(invalid("account_bridge_credential"));
    }

    // (v) Single-statement RC final check on ready state.
    if !verify_final_v2_authority_account_bridge(
        tx,
        FinalV2AuthorityAccountBridge {
            deployment: deployment.as_str(),
            tenant: tenant.as_str(),
            actor: lease.actor_id().as_str(),
            user_auth_generation: current_user_auth_generation_i64,
            thread: lease.thread_id().as_str(),
            bot: lease.bot_id().as_str(),
            anchor_kind: &anchor_kind,
            anchor_id: &anchor_id,
            fencing: lease.fencing().get(),
            run: Some(lease.run_id().as_str()),
            connection_id: &s.connection_id,
            connection_revision: s.connection_revision,
            account_subject: &account_subject,
            connector: &s.endpoint,
            model: &s.model,
            model_id: &s.model_id,
            catalog_revision: s.catalog_revision,
            dataset: &dataset,
        },
    )
    .await
    .map_err(|_| ProviderPortError::Unavailable)?
    {
        return Err(invalid("account_bridge_binding"));
    }
    Ok(LoadedAccountBridgeSelection {
        binding,
        connection_id: s.connection_id,
        connection_revision: s.connection_revision,
        current_user_auth_generation,
        actor_roles,
    })
}

pub(crate) async fn load_v2_for_start(
    transaction: &crate::model_dataset::ModelDatasetTransaction<'_>,
    deployment: &openmybot_contracts::ids::DeploymentId,
    tenant: &openmybot_contracts::ids::TenantId,
    lease: &openmybot_application::RunExecutionLease,
) -> Result<LoadedSelection, openmybot_application::AgentContextError> {
    load_current_v2(
        transaction,
        deployment,
        tenant,
        lease,
        SelectionPurpose::AuthorizedStart,
    )
    .await
}

async fn load_current_v2(
    transaction: &crate::model_dataset::ModelDatasetTransaction<'_>,
    deployment: &openmybot_contracts::ids::DeploymentId,
    tenant: &openmybot_contracts::ids::TenantId,
    lease: &openmybot_application::RunExecutionLease,
    purpose: SelectionPurpose,
) -> Result<LoadedSelection, openmybot_application::AgentContextError> {
    use openmybot_application::{
        AgentContextError as E, RunModelBinding, RunModelCredentialPolicy, RunModelDatasetSnapshot,
        RunModelV2Snapshot,
    };
    use openmybot_contracts::versioned_model_selection::{
        ModelSelectionIntentSource, RunModelSelectionV2,
    };
    let bad = || E::Corrupt {
        field: "model_selection_v2",
    };
    let tx = transaction.as_transaction();
    if classify_selection_storage(tx, deployment, tenant, lease).await? != StoredSelectionKind::V2 {
        return Err(bad());
    }
    let row=tx.query_opt("SELECT s.*,r.created_at AS run_created_at,m.content AS input_content,
        t.anchor_kind,t.anchor_id,
        (r.budget_cost_currency IS NOT NULL OR r.budget_max_cost_micro_units IS NOT NULL) AS has_cost_cap
        FROM public.runs r JOIN public.threads t ON t.thread_id=r.thread_id
        JOIN openbot_internal.run_model_selection_v2_snapshots s ON s.run_id=r.run_id
        JOIN public.messages m ON m.message_id=r.run_id||':input'
        WHERE r.run_id=$1 AND r.thread_id=$2 AND r.bot_id=$3 AND r.actor_id=$4 AND r.fencing_token=$5
          AND r.status='running' AND t.status='active' AND t.deployment_id=$6 AND t.tenant_id=$7
          AND m.role='user' AND m.run_id=r.run_id AND m.thread_id=t.thread_id AND m.actor_id=r.actor_id",
        &[&lease.run_id().as_str(),&lease.thread_id().as_str(),&lease.bot_id().as_str(),&lease.actor_id().as_str(),
          &lease.fencing().get(),&deployment.as_str(),&tenant.as_str()])
        .await.map_err(|_|E::Unavailable)?.ok_or(E::Stale)?;
    let s = crate::db::tables::run_model_selection_v2_snapshots::Row::try_from(&row)
        .map_err(|_| bad())?;
    let input: serde_json::Value = row.try_get("input_content").map_err(|_| bad())?;
    let object = input.as_object().ok_or_else(bad)?;
    if object.keys().any(|key| {
        !matches!(
            key.as_str(),
            "text" | "modelSelection" | "runAnchor" | "selectedSkillSlugs" | "artifactRefs"
        )
    }) || object
        .get("text")
        .and_then(serde_json::Value::as_str)
        .is_none()
    {
        return Err(bad());
    }
    if let Some(value) = object.get("selectedSkillSlugs") {
        let skills: Vec<String> = serde_json::from_value(value.clone()).map_err(|_| bad())?;
        if !openmybot_contracts::command::valid_selected_skill_slugs(&skills) {
            return Err(bad());
        }
    }
    if let Some(value) = object.get("artifactRefs") {
        let refs: Vec<String> = serde_json::from_value(value.clone()).map_err(|_| bad())?;
        crate::thread_directory::artifact_refs::validate_ids(&refs).map_err(|_| bad())?;
    }
    let intent_value = input.get("modelSelection").cloned().ok_or_else(bad)?;
    let selection: RunModelSelectionV2 = serde_json::from_value(intent_value).map_err(|_| bad())?;
    let anchor: ThreadRunAnchor =
        serde_json::from_value(input.get("runAnchor").cloned().ok_or_else(bad)?)
            .map_err(|_| bad())?;
    let anchor_kind: String = row.try_get("anchor_kind").map_err(|_| bad())?;
    let anchor_id: String = row.try_get("anchor_id").map_err(|_| bad())?;
    let anchor_matches = match anchor {
        ThreadRunAnchor::DirectBot => {
            anchor_kind == "direct_bot" && anchor_id == lease.bot_id().as_str()
        }
        ThreadRunAnchor::Channel { channel_id } => {
            anchor_kind == "channel" && anchor_id == channel_id.as_str()
        }
    };
    let generation = u64::try_from(s.auth_generation).map_err(|_| bad())?;
    let secret_id = s
        .secret_id
        .filter(|_| s.account_subject.is_none())
        .ok_or_else(bad)?;
    if !anchor_matches
        || selection.source() != ModelSelectionIntentSource::Custom
        || s.snapshot_schema != 2
        || s.source != "custom"
        || s.run_id != lease.run_id().as_str()
        || s.deployment_id != deployment.as_str()
        || s.tenant_id != tenant.as_str()
        || s.owner_user_id != lease.actor_id().as_str()
        || Uuid::parse_str(selection.connection_id()).map_err(|_| bad())? != s.connection_id
        || selection.expected_connection_revision() != s.connection_revision
        || selection.model_id() != s.model_id
        || selection.expected_catalog_revision() != s.catalog_revision
        || s.model_id != format!("custom:{}", s.connection_id)
        || s.created_at
            != row
                .try_get::<_, OffsetDateTime>("run_created_at")
                .map_err(|_| bad())?
        || s.credential_policy != "custom_fixed_secret_revision_v1"
    {
        return Err(bad());
    }

    // Both consumers keep the same SQL order. Context omits authority locks and projects
    // immutable values only; start acquires all current authority in its original Tx.
    tx.query_opt(purpose.statement("SELECT u.id FROM public.users u WHERE u.id=$1 AND coalesce(u.auth_generation,0)=$2
        AND EXISTS(SELECT 1 FROM public.user_roles ur WHERE ur.user_id=u.id AND ur.role IN ('user','admin'))
        AND NOT EXISTS(SELECT 1 FROM public.revoked_access ra WHERE ra.email=lower(u.email))", " FOR SHARE OF u").as_ref(),
        &[&lease.actor_id().as_str(),&s.auth_generation]).await.map_err(|_|E::Unavailable)?.ok_or(E::Stale)?;
    if !lock_v2_roles(tx, lease.actor_id().as_str(), purpose)
        .await
        .map_err(|_| E::Unavailable)?
    {
        return Err(E::Stale);
    }
    let target = tx.query_opt(purpose.statement("SELECT t.thread_id,a.package_id IS NOT NULL AS packaged FROM public.threads t JOIN public.runs r ON r.thread_id=t.thread_id
        JOIN public.thread_leases l ON l.thread_id=t.thread_id AND l.fencing_token=r.fencing_token
        JOIN public.agents a ON a.id=r.bot_id JOIN public.agent_profiles p ON p.agent_id=a.id
        LEFT JOIN public.deployment_packages dp ON dp.id=a.package_id
        WHERE r.run_id=$1 AND t.thread_id=$2 AND r.bot_id=$3 AND r.actor_id=$4 AND r.fencing_token=$5
          AND r.status='running' AND t.status='active' AND t.deployment_id=$6 AND t.tenant_id=$7
          AND l.expires_at>clock_timestamp() AND a.type='built_in' AND p.deleted_at IS NULL
          AND (a.package_id IS NULL OR dp.tenant_id=$7)
          AND (p.visibility='public' OR p.owner_user_id=$4 OR EXISTS(SELECT 1 FROM public.user_roles ur WHERE ur.user_id=$4 AND ur.role='admin'))
          AND ((t.anchor_kind='direct_bot' AND t.anchor_id=a.id AND EXISTS(SELECT 1 FROM public.thread_memberships tm
            WHERE tm.thread_id=t.thread_id AND tm.user_id=$4)) OR (t.anchor_kind='channel' AND EXISTS(
            SELECT 1 FROM public.channels ch JOIN public.channel_memberships cm ON cm.channel_id=ch.id AND cm.user_id=$4
            JOIN public.channel_agents ca ON ca.channel_id=ch.id AND ca.agent_id=a.id
            LEFT JOIN public.deployment_packages cp ON cp.id=ch.package_id
            WHERE ch.id=t.anchor_id AND (ch.package_id IS NULL OR cp.tenant_id=$7))))", " FOR SHARE OF t,r,l,a,p").as_ref(),
        &[&lease.run_id().as_str(),&lease.thread_id().as_str(),&lease.bot_id().as_str(),&lease.actor_id().as_str(),
          &lease.fencing().get(),&deployment.as_str(),&tenant.as_str()])
        .await.map_err(|_|E::Unavailable)?.ok_or(E::Stale)?;
    let channel = (anchor_kind == "channel").then_some(anchor_id.as_str());
    if !lock_v2_agent_package(
        tx,
        lease.bot_id().as_str(),
        tenant.as_str(),
        target.try_get("packaged").map_err(|_| bad())?,
        purpose,
    )
    .await
    .map_err(|_| E::Unavailable)?
        || !lock_v2_anchor_membership(
            tx,
            lease.bot_id().as_str(),
            lease.actor_id().as_str(),
            tenant.as_str(),
            Some(lease.thread_id().as_str()),
            channel,
            purpose,
        )
        .await
        .map_err(|_| E::Unavailable)?
    {
        return Err(E::Stale);
    }
    let connection=tx.query_opt(purpose.statement("SELECT c.name,c.protocol,c.endpoint,c.model FROM public.model_connections c
        WHERE c.id=$1 AND c.deployment_id=$2 AND c.tenant_id=$3 AND c.owner_user_id=$4 AND c.revision=$5
          AND c.current_secret_id=$6 AND c.protocol=$7 AND c.endpoint=$8 AND c.model=$9
          AND c.enabled AND c.deleted_at IS NULL", " FOR SHARE OF c").as_ref(),
        &[&s.connection_id,&deployment.as_str(),&tenant.as_str(),&lease.actor_id().as_str(),&s.connection_revision,
          &secret_id,&s.protocol,&s.endpoint,&s.model]).await.map_err(|_|E::Unavailable)?.ok_or(E::Stale)?;
    tx.query_opt(purpose.statement("SELECT c.connection_id FROM public.custom_model_catalogs c
        WHERE c.connection_id=$1 AND c.deployment_id=$2 AND c.tenant_id=$3 AND c.owner_user_id=$4
          AND c.model_id=$5 AND c.catalog_revision=$6 AND c.protocol=$7 AND c.endpoint=$8 AND c.model=$9
          AND c.enabled AND NOT c.retired", " FOR SHARE OF c").as_ref(),
        &[&s.connection_id,&deployment.as_str(),&tenant.as_str(),&lease.actor_id().as_str(),&s.model_id,
          &s.catalog_revision,&s.protocol,&s.endpoint,&s.model]).await.map_err(|_|E::Unavailable)?.ok_or(E::Stale)?;
    let secret = tx
        .query_opt(
            purpose
                .statement(
                    "SELECT s.encrypted_value FROM public.model_connection_secrets s
        WHERE s.id=$1 AND s.connection_id=$2 AND s.deployment_id=$3 AND s.tenant_id=$4
          AND s.owner_user_id=$5 AND s.retired_at IS NULL",
                    " FOR SHARE OF s",
                )
                .as_ref(),
            &[
                &secret_id,
                &s.connection_id,
                &deployment.as_str(),
                &tenant.as_str(),
                &lease.actor_id().as_str(),
            ],
        )
        .await
        .map_err(|_| E::Unavailable)?
        .ok_or(E::Stale)?;
    let dataset = transaction
        .verify_current_dataset()
        .await
        .map_err(|error| match error {
            crate::model_dataset::ModelDatasetError::InvalidBinding => bad(),
            crate::model_dataset::ModelDatasetError::Unavailable => E::Unavailable,
        })?;
    if dataset.deployment() != deployment
        || dataset.tenant() != tenant
        || s.dataset_id != dataset.dataset_id()
        || s.dataset_binding_schema != dataset.binding_schema()
        || s.dataset_initial_origin != dataset.initial_origin().as_str()
        || s.dataset_binding_created_at != dataset.created_at()
    {
        return Err(bad());
    }
    if !verify_final_v2_authority(
        tx,
        FinalV2Authority {
            deployment: deployment.as_str(),
            tenant: tenant.as_str(),
            actor: lease.actor_id().as_str(),
            auth_generation: s.auth_generation,
            thread: lease.thread_id().as_str(),
            bot: lease.bot_id().as_str(),
            anchor_kind: &anchor_kind,
            anchor_id: &anchor_id,
            fencing: lease.fencing().get(),
            run: Some(lease.run_id().as_str()),
            connection_id: &s.connection_id,
            connection_revision: s.connection_revision,
            secret_id: &secret_id,
            protocol: &s.protocol,
            endpoint: &s.endpoint,
            model: &s.model,
            model_id: &s.model_id,
            catalog_revision: s.catalog_revision,
            dataset: &dataset,
        },
    )
    .await
    .map_err(|_| E::Unavailable)?
    {
        return Err(E::Stale);
    }
    let protocol = protocol_from_text(&s.protocol)?;
    let name: String = connection.try_get("name").map_err(|_| bad())?;
    let normalized = normalize_model_configuration(&name, protocol, &s.endpoint, &s.model, true)
        .map_err(|_| bad())?;
    if normalized.endpoint != s.endpoint || normalized.model != s.model {
        return Err(bad());
    }
    let pure_dataset = RunModelDatasetSnapshot::new(
        s.dataset_id,
        s.dataset_binding_schema,
        dataset.initial_origin(),
        s.dataset_binding_created_at,
    )?;
    let snapshot = RunModelV2Snapshot::new(
        selection,
        pure_dataset,
        RunModelCredentialPolicy::CustomFixedSecretRevisionV1,
    )?;
    let binding = RunModelBinding::from_verified_v2_snapshot(
        lease,
        deployment.clone(),
        tenant.clone(),
        openmybot_contracts::auth::AuthGeneration::new(generation),
        snapshot,
        secret_id.to_string(),
        normalized,
    )?;
    Ok(LoadedSelection {
        binding,
        has_cost_cap: row.try_get("has_cost_cap").map_err(|_| bad())?,
        encrypted_value: zeroize::Zeroizing::new(
            secret.try_get("encrypted_value").map_err(|_| bad())?,
        ),
    })
}

#[cfg(test)]
mod sdk_v2_tests {
    use super::*;
    use crate::artifact_registry::ArtifactDatasetRegistry;
    use crate::db::{
        fresh,
        pool::{self, DatabaseConfig},
    };
    use crate::gateway_authority::{DEFAULT_SDK_GATEWAY_ORIGIN, PostgresGatewayAccounts};
    use crate::net::safe_http::{
        CidrAllowlist, DnsResolver, DnsUnavailable, EgressPolicy, SafeDialer,
    };
    use crate::provider::context::PostgresAgentContextSource;
    use crate::recovery_admission;
    use crate::recovery_control::RecoveryReadGate;
    use crate::thread_directory::PostgresThreadDirectory;
    use crate::vault::CredentialRecordVault;
    use async_trait::async_trait;
    use openmybot_application::{
        AgentContextSource, BeginThreadRunV2Request, ProviderPortError, ProviderRoute,
        RunExecutionLease, ThreadDirectory, ThreadDirectoryError,
    };
    use openmybot_contracts::auth::{AuthContextBuilder, AuthGeneration, Role};
    use openmybot_contracts::command::{BeginThreadRunV2, ThreadRunAnchor};
    use openmybot_contracts::ids::thread::ThreadIdentity;
    use openmybot_contracts::ids::{ActorId, BotId, DeploymentId, RunId, TenantId};
    use openmybot_contracts::sdk_gateway_model_catalog::SdkGatewayModelProtocol;
    use openmybot_contracts::versioned_model_selection::{
        ModelSelectionIntentSource, RunModelSelectionV2,
    };
    use openmybot_domain::thread::FencingToken;
    use openmybot_domain::vault::{
        KeyVersion, SecretBytes, SecretKind, SecretPrincipal, ServiceId, WrappingKey,
    };
    use std::net::SocketAddr;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::time::{Duration, Instant};

    mod harness {
        use crate as openmybot_infra;
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-support/postgres_harness.rs"
        ));
    }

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

    #[test]
    fn sdk_gateway_model_id_shape_rejects_non_canonical_inputs_before_database_lookup() {
        let id = Uuid::now_v7();
        let canonical = id.to_string();
        let valid = RunModelSelectionV2::new(
            ModelSelectionIntentSource::SdkGateway,
            canonical.clone(),
            1,
            format!("sdk_gateway:{canonical}:claude-sonnet-4"),
            2,
        )
        .unwrap();
        let (parsed_id, parsed_model) = validate_sdk_gateway_model_id_shape(&valid).unwrap();
        assert_eq!(parsed_id, id);
        assert_eq!(parsed_model, "claude-sonnet-4");

        // Uppercase connectionId rejected even though RunModelSelectionV2::new allows hex digits.
        let upper = canonical.to_ascii_uppercase();
        let upper_intent = RunModelSelectionV2::new(
            ModelSelectionIntentSource::SdkGateway,
            upper.clone(),
            1,
            format!("sdk_gateway:{canonical}:claude-sonnet-4"),
            1,
        )
        .unwrap();
        assert_eq!(
            validate_sdk_gateway_model_id_shape(&upper_intent),
            Err(Error::InvalidInput {
                field: "model_selection"
            })
        );

        // Mismatched UUID, custom prefix, empty model, and padded model all rejected before DB lookup.
        let other = Uuid::now_v7();
        for bad_model_id in [
            format!("custom:{canonical}"),
            format!("sdk_gateway:{other}:claude-sonnet-4"),
            format!("sdk_gateway:{canonical}:"),
            format!("sdk_gateway:{canonical}: padded"),
        ] {
            let intent = RunModelSelectionV2::new(
                ModelSelectionIntentSource::SdkGateway,
                canonical.clone(),
                1,
                bad_model_id,
                1,
            )
            .unwrap();
            assert_eq!(
                validate_sdk_gateway_model_id_shape(&intent),
                Err(Error::InvalidInput {
                    field: "model_selection"
                })
            );
        }
        assert!(
            RunModelSelectionV2::new(
                ModelSelectionIntentSource::SdkGateway,
                canonical.clone(),
                1,
                format!("sdk_gateway:{canonical}:trailing "),
                1,
            )
            .is_err()
        );
        assert!(
            RunModelSelectionV2::new(
                ModelSelectionIntentSource::SdkGateway,
                canonical.clone(),
                1,
                format!("sdk_gateway:{canonical}:{}", "m".repeat(464)),
                1,
            )
            .is_err()
        );
        assert!(is_canonical_https_origin(
            "https://gateway.example.test:8443"
        ));
        assert!(!is_canonical_https_origin("http://gateway.example.test"));
        assert!(!is_canonical_https_origin(
            "https://gateway.example.test/api/v4"
        ));
        assert!(sdk_protocol_from_text("openai_responses").is_err());
    }

    async fn seed_sdk_connection_and_catalog(
        pool: &pool::DatabasePool,
        vault: &CredentialRecordVault,
        dep: &str,
        tenant: &str,
        owner: &str,
        origin: &str,
    ) -> (Uuid, String) {
        let conn_id = Uuid::now_v7();
        let secret_id = Uuid::now_v7();
        let sealed = vault
            .seal(
                &secret_id,
                SecretKind::Model,
                SecretPrincipal::Actor(ActorId::new(owner)),
                SecretPrincipal::Service(ServiceId::new(conn_id.to_string())),
                &SecretBytes::new(br#"{"schemaVersion":1}"#.to_vec()),
            )
            .unwrap();
        let model = "claude-sonnet-4";
        let model_id = format!("sdk_gateway:{conn_id}:{model}");
        let mut client = pool.get().await.unwrap();
        let tx = client.transaction().await.unwrap();
        tx.execute(
            "INSERT INTO public.sdk_gateway_connections(
                id,deployment_id,tenant_id,owner_user_id,name,issuer,client_id,account_id,
                organization_id,auth_contract_version,error_contract_version,enabled,revision,
                credential_generation,auth_generation,state,current_secret_id,pending_operation_id,
                created_at,updated_at
             ) VALUES($1,$2,$3,$4,'SDK Account',$5,'owned-client','acct-subject-1','org-1',
                      2,1,true,1,1,7,'ready',$6,NULL,clock_timestamp(),clock_timestamp())",
            &[&conn_id, &dep, &tenant, &owner, &origin, &secret_id],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO public.sdk_gateway_secrets(
                id,connection_id,deployment_id,tenant_id,owner_user_id,credential_generation,
                encrypted_value,created_at
             ) VALUES($1,$2,$3,$4,$5,1,$6,clock_timestamp())",
            &[&secret_id, &conn_id, &dep, &tenant, &owner, &sealed],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO public.sdk_gateway_model_catalogs(
                model_id,connection_id,deployment_id,tenant_id,owner_user_id,model,protocol,
                name,image_input,request_betas,catalog_revision,retired,refreshed_at,
                created_at,updated_at
             ) VALUES($1,$2,$3,$4,$5,$6,'anthropic_messages','Claude Sonnet 4',true,
                      'interleaved-thinking-2025-05-14',1,false,
                      clock_timestamp() - interval '36 hours',clock_timestamp(),clock_timestamp())",
            &[&model_id, &conn_id, &dep, &tenant, &owner, &model],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        (conn_id, model_id)
    }

    #[tokio::test]
    #[ignore = "requires isolated PostgreSQL 17.11; explicit include-ignored only"]
    async fn sdk_v2_accept_context_and_start_recheck_enforce_zero_vault_zero_network_and_error_precedence()
     {
        const DEP: &str = "sdk-v2-unit-dep";
        const TEN: &str = "sdk-v2-unit-ten";
        let origin =
            crate::gateway_authority::normalize_gateway_origin(DEFAULT_SDK_GATEWAY_ORIGIN).unwrap();
        let admin = harness::admin_config("sdk_v2_start_matrix");
        harness::with_temp_database(&admin, "sdkv2startmatrix", |config: DatabaseConfig| async move {
            let config = config.with_max_pool_size(8);
            let pool = pool::connect(&config).await.unwrap();
            let mut c = pool.get().await.unwrap();
            fresh::apply(&mut c).await.unwrap();
            c.batch_execute(
                "INSERT INTO public.users(id,email,auth_generation) VALUES('alice','alice@example.test',7);
                 INSERT INTO public.user_roles(user_id,role) VALUES('alice','user');
                 INSERT INTO public.agents(id,name,type,configuration)
                   VALUES('bot','Bot','built_in','{\"systemPrompt\":\"Standing.\",\"providerSource\":\"managed\"}');
                 INSERT INTO public.agent_profiles(agent_id,owner_user_id,title,role_description,avatar_seed,visibility)
                   VALUES('bot','alice','Bot','','seed','public');",
            )
            .await
            .unwrap();
            drop(c);

            let vault = CredentialRecordVault::single_key(
                TenantId::new(TEN),
                KeyVersion::new(1),
                WrappingKey::from_bytes(vec![0x51; 32]).unwrap(),
            );
            let dns = Arc::new(CountingDns(AtomicUsize::new(0)));
            let dialer = SafeDialer::with_resolver(
                EgressPolicy::new(CidrAllowlist::parse_exact(["127.0.0.1/32"]).unwrap()),
                dns.clone(),
            );
            let gate = RecoveryReadGate::outside_recovery_domain(
                &pool,
                &DeploymentId::new(DEP),
                &TenantId::new(TEN),
            );
            let accounts = Arc::new(
                PostgresGatewayAccounts::new(
                    pool.clone(),
                    vault.clone(),
                    DeploymentId::new(DEP),
                    TenantId::new(TEN),
                    SecretBytes::new(vec![0x52; 32]),
                    dialer,
                    &origin,
                    gate.clone(),
                )
                .unwrap(),
            );
            let registry = Arc::new(
                ArtifactDatasetRegistry::from_server(
                    pool.clone(),
                    &DeploymentId::new(DEP),
                    &TenantId::new(TEN),
                )
                .await
                .unwrap(),
            );
            let binding = Arc::new(
                crate::model_dataset::PostgresModelDatasetBinding::unbound(
                    pool.clone(),
                    DeploymentId::new(DEP),
                    TenantId::new(TEN),
                )
                .unwrap(),
            );
            binding.enroll_original_registry(&registry).unwrap();

            let directory = PostgresThreadDirectory::with_runtime(
                pool.clone(),
                config.clone(),
                "sdk-v2-owner".into(),
                time::Duration::seconds(30),
                gate.clone(),
            )
            .unwrap()
            .with_model_dataset_binding(binding.clone())
            .unwrap()
            .with_sdk_gateway_accounts(accounts.clone(), &origin)
            .unwrap();
            // Duplicate with_sdk_gateway_accounts is rejected.
            assert!(matches!(
                directory
                    .clone()
                    .with_sdk_gateway_accounts(accounts.clone(), &origin),
                Err(ThreadDirectoryError::Corrupt {
                    field: "sdk_gateway_accounts"
                })
            ));

            let context = PostgresAgentContextSource::new(
                pool.clone(),
                DeploymentId::new(DEP),
                TenantId::new(TEN),
                Some(64),
            )
            .unwrap()
            .with_model_dataset_binding(binding.clone())
            .unwrap();

            let (conn_id, model_id) =
                seed_sdk_connection_and_catalog(&pool, &vault, DEP, TEN, "alice", &origin).await;
            assert_eq!(vault.open_calls(), 0);

            let req = BeginThreadRunV2Request {
                deployment: DeploymentId::new(DEP),
                tenant: TenantId::new(TEN),
                actor: ActorId::new("alice"),
                auth_generation: AuthGeneration::new(7),
                command: BeginThreadRunV2 {
                    artifact_refs: Vec::new(),
                    thread_id: ThreadIdentity::new(&DeploymentId::new(DEP))
                        .mint_from_entropy([1; 16]),
                    run_id: RunId::new("sdk-start-run-1"),
                    bot_id: BotId::new("bot"),
                    anchor: ThreadRunAnchor::DirectBot,
                    message: "Hello SDK Gateway".into(),
                    selected_skill_slugs: Vec::new(),
                    model_selection: RunModelSelectionV2::new(
                        ModelSelectionIntentSource::SdkGateway,
                        conn_id.to_string(),
                        1,
                        model_id.clone(),
                        1,
                    )
                    .unwrap(),
                    thinking_effort: None,
                },
            };
            let started = directory.begin_thread_run_v2(req.clone()).await.unwrap();
            assert!(!started.replayed);
            assert_eq!(vault.open_calls(), 0, "accept must open zero Vault secrets");
            assert_eq!(dns.0.load(Ordering::SeqCst), 0, "accept must perform zero network/DNS");

            let lease = RunExecutionLease::new(
                req.command.run_id.clone(),
                req.command.thread_id.clone(),
                req.command.bot_id.clone(),
                req.actor.clone(),
                FencingToken::new(1).unwrap(),
                0,
            )
            .unwrap();
            let projected = context.load(&lease).await.unwrap();
            assert!(projected.rate_card.is_none());
            assert!(projected.cost_cap.is_none());
            let ProviderRoute::SdkGatewayModel(expected_binding) = projected.route else {
                panic!("expected ProviderRoute::SdkGatewayModel");
            };
            assert_eq!(expected_binding.account_subject(), "acct-subject-1");
            assert_eq!(
                expected_binding.protocol(),
                SdkGatewayModelProtocol::AnthropicMessages
            );
            assert_eq!(expected_binding.endpoint(), origin);
            assert_eq!(expected_binding.model(), "claude-sonnet-4");
            assert_eq!(vault.open_calls(), 0);

            let check_start = |expected: openmybot_application::SdkGatewayRunBinding,
                               check_origin: String| {
                let binding = binding.clone();
                let gate = gate.clone();
                async move {
                    let deadline = Instant::now() + Duration::from_secs(5);
                    let admission = gate.borrow_worker_before(deadline).await.unwrap();
                    let mut checkout = binding.checkout(deadline).await.unwrap();
                    let tx = checkout.begin_read_committed().await.unwrap();
                    let res = load_sdk_v2_for_start(
                        &tx,
                        &DeploymentId::new(DEP),
                        &TenantId::new(TEN),
                        &check_origin,
                        &expected,
                        &admission,
                    )
                    .await;
                    tx.rollback().await.unwrap();
                    res
                }
            };

            // 1. Happy path FOR SHARE start recheck.
            let loaded = check_start(expected_binding.clone(), origin.clone())
                .await
                .unwrap();
            assert_eq!(loaded.binding, expected_binding);
            assert_eq!(loaded.connection_id, conn_id);
            assert_eq!(loaded.connection_revision, 1);
            assert_eq!(loaded.current_user_auth_generation, AuthGeneration::new(7));
            assert_eq!(loaded.actor_roles, vec![Role::User]);
            assert_eq!(loaded.request_betas, "interleaved-thinking-2025-05-14");
            assert_eq!(vault.open_calls(), 0);
            assert_eq!(dns.0.load(Ordering::SeqCst), 0);

            // 2. Scope mismatch -> sdk_gateway_scope.
            let deadline = Instant::now() + Duration::from_secs(5);
            let admission = gate.borrow_worker_before(deadline).await.unwrap();
            let mut checkout = binding.checkout(deadline).await.unwrap();
            let tx = checkout.begin_read_committed().await.unwrap();
            assert_eq!(
                load_sdk_v2_for_start(
                    &tx,
                    &DeploymentId::new("other-dep"),
                    &TenantId::new(TEN),
                    &origin,
                    &expected_binding,
                    &admission,
                )
                .await,
                Err(ProviderPortError::InvalidRequest {
                    field: "sdk_gateway_scope"
                })
            );
            tx.rollback().await.unwrap();
            drop(admission);

            // 3. Frozen cost cap on Run -> sdk_gateway_unpriced.
            let client = pool.get().await.unwrap();
            client
                .execute(
                    "UPDATE public.runs SET budget_cost_currency='USD',budget_max_cost_micro_units=100 WHERE run_id=$1",
                    &[&req.command.run_id.as_str()],
                )
                .await
                .unwrap();
            assert_eq!(
                check_start(expected_binding.clone(), origin.clone()).await,
                Err(ProviderPortError::InvalidRequest {
                    field: "sdk_gateway_unpriced"
                })
            );
            client
                .execute(
                    "UPDATE public.runs SET budget_cost_currency=NULL,budget_max_cost_micro_units=NULL WHERE run_id=$1",
                    &[&req.command.run_id.as_str()],
                )
                .await
                .unwrap();

            // 4. rotation_pending with current auth_generation -> retryable Unavailable (and context.load still passes!).
            let pending_op = Uuid::now_v7();
            client
                .execute(
                    "INSERT INTO public.sdk_gateway_operations(
                        id,connection_id,deployment_id,tenant_id,owner_user_id,expected_revision,
                        auth_generation,from_generation,to_generation,state,candidate_secret_id,
                        token_admitted_at,created_at,updated_at,completed_at
                     ) VALUES($1,$2,$3,$4,'alice',1,7,1,2,'pending',NULL,NULL,clock_timestamp(),clock_timestamp(),NULL)",
                    &[&pending_op, &conn_id, &DEP, &TEN],
                )
                .await
                .unwrap();
            client
                .execute(
                    "UPDATE public.sdk_gateway_connections SET state='rotation_pending',pending_operation_id=$2 WHERE id=$1",
                    &[&conn_id, &pending_op],
                )
                .await
                .unwrap();
            assert!(context.load(&lease).await.is_ok());
            assert_eq!(
                check_start(expected_binding.clone(), origin.clone()).await,
                Err(ProviderPortError::Unavailable)
            );

            // 5. rotation_pending WITH lagging auth_generation -> sdk_gateway_credential (precedes Unavailable!).
            client
                .execute(
                    "UPDATE public.users SET auth_generation=8 WHERE id='alice'",
                    &[],
                )
                .await
                .unwrap();
            assert_eq!(
                check_start(expected_binding.clone(), origin.clone()).await,
                Err(ProviderPortError::InvalidRequest {
                    field: "sdk_gateway_credential"
                })
            );

            // 6. ready WITH lagging auth_generation -> sdk_gateway_credential.
            client
                .execute(
                    "UPDATE public.sdk_gateway_connections SET state='ready',pending_operation_id=NULL WHERE id=$1",
                    &[&conn_id],
                )
                .await
                .unwrap();
            client
                .execute(
                    "DELETE FROM public.sdk_gateway_operations WHERE id=$1",
                    &[&pending_op],
                )
                .await
                .unwrap();
            assert_eq!(
                check_start(expected_binding.clone(), origin.clone()).await,
                Err(ProviderPortError::InvalidRequest {
                    field: "sdk_gateway_credential"
                })
            );

            // 7a. Cross-auth_generation re-login (u=8, conn=8) while snapshot stays at auth_generation=7 ->
            // rejected as sdk_gateway_credential with zero Vault opens and zero DNS/network calls!
            client
                .execute(
                    "UPDATE public.sdk_gateway_connections SET auth_generation=8 WHERE id=$1",
                    &[&conn_id],
                )
                .await
                .unwrap();
            assert!(context.load(&lease).await.is_ok());
            assert_eq!(
                check_start(expected_binding.clone(), origin.clone()).await,
                Err(ProviderPortError::InvalidRequest {
                    field: "sdk_gateway_credential"
                })
            );
            assert_eq!(vault.open_calls(), 0);
            assert_eq!(dns.0.load(Ordering::SeqCst), 0);

            // 7b. Same-actor-generation re-login/refresh (u=7, conn=7, credential_generation 1 -> 2) -> PASSES!
            {
                let new_secret_id = Uuid::now_v7();
                let mut tx_client = pool.get().await.unwrap();
                let tx = tx_client.transaction().await.unwrap();
                tx.execute("UPDATE public.users SET auth_generation=7 WHERE id='alice'", &[])
                    .await
                    .unwrap();
                tx.execute(
                    "UPDATE public.sdk_gateway_secrets SET retired_at=clock_timestamp() \
                     WHERE connection_id=$1 AND retired_at IS NULL",
                    &[&conn_id],
                )
                .await
                .unwrap();
                tx.execute(
                    "INSERT INTO public.sdk_gateway_secrets(
                        id,connection_id,deployment_id,tenant_id,owner_user_id,credential_generation,
                        encrypted_value,created_at,retired_at
                     ) VALUES ($1,$2,$3,$4,'alice',2,'opaque-gen-2',clock_timestamp(),NULL)",
                    &[&new_secret_id, &conn_id, &DEP, &TEN],
                )
                .await
                .unwrap();
                tx.execute(
                    "UPDATE public.sdk_gateway_connections \
                     SET auth_generation=7,credential_generation=2,current_secret_id=$2 \
                     WHERE id=$1",
                    &[&conn_id, &new_secret_id],
                )
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }
            let relogin_loaded = check_start(expected_binding.clone(), origin.clone())
                .await
                .unwrap();
            assert_eq!(
                relogin_loaded.current_user_auth_generation,
                AuthGeneration::new(7)
            );
            assert_eq!(relogin_loaded.binding, expected_binding);

            // 8. auth_required & missing -> sdk_gateway_credential.
            for cred_state in ["auth_required", "missing"] {
                client
                    .execute(
                        "UPDATE public.sdk_gateway_connections SET state=$2,current_secret_id=NULL WHERE id=$1",
                        &[&conn_id, &cred_state],
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    check_start(expected_binding.clone(), origin.clone()).await,
                    Err(ProviderPortError::InvalidRequest {
                        field: "sdk_gateway_credential"
                    }),
                    "state {cred_state}"
                );
            }
            // Restore ready state.
            let secret_id: Uuid = client
                .query_one(
                    "SELECT id FROM public.sdk_gateway_secrets WHERE connection_id=$1 AND retired_at IS NULL",
                    &[&conn_id],
                )
                .await
                .unwrap()
                .get(0);
            client
                .execute(
                    "UPDATE public.sdk_gateway_connections SET state='ready',current_secret_id=$2 WHERE id=$1",
                    &[&conn_id, &secret_id],
                )
                .await
                .unwrap();

            // 9. Binding drift cases (catalog retired, catalog_revision drift, connection revision drift, account_id drift, disabled, deleted, origin drift) -> sdk_gateway_binding.
            assert_eq!(
                check_start(
                    expected_binding.clone(),
                    "https://other-origin.example.test".into()
                )
                .await,
                Err(ProviderPortError::InvalidRequest {
                    field: "sdk_gateway_binding"
                })
            );
            for (mutate_sql, restore_sql, label) in [
                (
                    "UPDATE public.sdk_gateway_model_catalogs SET retired=true WHERE connection_id=$1",
                    "UPDATE public.sdk_gateway_model_catalogs SET retired=false WHERE connection_id=$1",
                    "catalog retired",
                ),
                (
                    "UPDATE public.sdk_gateway_model_catalogs SET catalog_revision=2 WHERE connection_id=$1",
                    "UPDATE public.sdk_gateway_model_catalogs SET catalog_revision=1 WHERE connection_id=$1",
                    "catalog revision drift",
                ),
                (
                    "UPDATE public.sdk_gateway_connections SET revision=2 WHERE id=$1",
                    "UPDATE public.sdk_gateway_connections SET revision=1 WHERE id=$1",
                    "connection revision drift",
                ),
                (
                    "UPDATE public.sdk_gateway_connections SET account_id='other-acct' WHERE id=$1",
                    "UPDATE public.sdk_gateway_connections SET account_id='acct-subject-1' WHERE id=$1",
                    "account subject drift",
                ),
                (
                    "UPDATE public.sdk_gateway_connections SET enabled=false WHERE id=$1",
                    "UPDATE public.sdk_gateway_connections SET enabled=true WHERE id=$1",
                    "connection disabled",
                ),
                (
                    "UPDATE public.sdk_gateway_connections SET deleted_at=clock_timestamp() WHERE id=$1",
                    "UPDATE public.sdk_gateway_connections SET deleted_at=NULL WHERE id=$1",
                    "connection soft deleted",
                ),
            ] {
                client.execute(mutate_sql, &[&conn_id]).await.unwrap();
                assert_eq!(
                    check_start(expected_binding.clone(), origin.clone()).await,
                    Err(ProviderPortError::InvalidRequest {
                        field: "sdk_gateway_binding"
                    }),
                    "{label}"
                );
                client.execute(restore_sql, &[&conn_id]).await.unwrap();
            }

            // Mutated caller binding != DB readback -> sdk_gateway_binding.
            let forged_selection = RunModelSelectionV2::new(
                ModelSelectionIntentSource::SdkGateway,
                conn_id.to_string(),
                1,
                format!("sdk_gateway:{conn_id}:other-model"),
                1,
            )
            .unwrap();
            let forged_snapshot = openmybot_application::RunModelV2Snapshot::new(
                forged_selection,
                expected_binding.v2_snapshot().dataset().clone(),
                openmybot_application::RunModelCredentialPolicy::SdkGatewayStrictTokenV1,
            )
            .unwrap();
            let forged_binding = openmybot_application::SdkGatewayRunBinding::from_verified_v2_snapshot(
                &lease,
                DeploymentId::new(DEP),
                TenantId::new(TEN),
                AuthGeneration::new(7),
                forged_snapshot,
                "acct-subject-1".into(),
                SdkGatewayModelProtocol::AnthropicMessages,
                origin.clone(),
                "other-model".into(),
            )
            .unwrap();
            assert_eq!(
                check_start(forged_binding, origin.clone()).await,
                Err(ProviderPortError::InvalidRequest {
                    field: "sdk_gateway_binding"
                })
            );

            assert_eq!(vault.open_calls(), 0);
            assert_eq!(dns.0.load(Ordering::SeqCst), 0);
            let _ = recovery_admission::outside_domain(
                AuthContextBuilder::from_verified_session(
                    DeploymentId::new(DEP),
                    TenantId::new(TEN),
                    ActorId::new("alice"),
                    AuthGeneration::new(8),
                    false,
                )
                .with_roles([Role::User])
                .build(),
            );
            drop((context, directory, accounts, registry, binding));
            pool.close();
            Ok(())
        })
        .await;
    }

    #[cfg(all(feature = "desktop-local", target_os = "macos"))]
    #[tokio::test]
    #[ignore = "requires OPENBOT_TEST_PG_BIN PostgreSQL 17.11 for an owned RestoreCurrentFixture"]
    async fn t046_32_unconfirmed_sdk_secret_refuses_v2_accept_as_not_visible_and_start_as_credential()
     {
        use crate::recovery_control::tests::restore_current::RestoreCurrentFixture;

        let restored = RestoreCurrentFixture::publish(
            "ALTER DATABASE openmybot SET TimeZone = 'UTC';",
            async |_| {},
        )
        .await;
        let (p, dep, ten) = (
            restored.pool.clone(),
            DeploymentId::new("dep"),
            TenantId::new("ten"),
        );
        p.get()
            .await
            .unwrap()
            .batch_execute(
                "DELETE FROM openbot_internal.desktop_vault_canaries WHERE deployment_id='dep' AND tenant_id='ten';
                 INSERT INTO public.users(id,email,auth_generation) VALUES('alice','restored-alice@example.test',7);
                 INSERT INTO public.user_roles(user_id,role) VALUES('alice','user');
                 INSERT INTO public.agents(id,name,type,configuration)
                   VALUES('bot','Restored bot','built_in','{\"systemPrompt\":\"Restored\",\"providerSource\":\"managed\"}');
                 INSERT INTO public.agent_profiles(agent_id,owner_user_id,title,role_description,avatar_seed,visibility)
                   VALUES('bot','alice','Restored bot','','restored','public');",
            )
            .await
            .unwrap();
        let origin = "https://restored.example.test";
        let vault = CredentialRecordVault::single_key(
            ten.clone(),
            KeyVersion::new(1),
            WrappingKey::from_bytes(vec![0x77; 32]).unwrap(),
        );
        let (conn_id, model_id) =
            seed_sdk_connection_and_catalog(&p, &vault, "dep", "ten", "alice", origin).await;

        let dns = Arc::new(CountingDns(AtomicUsize::new(0)));
        let dialer = SafeDialer::with_resolver(EgressPolicy::default(), dns.clone());
        let accounts = Arc::new(
            PostgresGatewayAccounts::new(
                p.clone(),
                vault.clone(),
                dep.clone(),
                ten.clone(),
                SecretBytes::new(vec![0x78; 32]),
                dialer,
                origin,
                restored.read_gate(),
            )
            .unwrap(),
        );
        let registry = Arc::new(
            ArtifactDatasetRegistry::from_server(p.clone(), &dep, &ten)
                .await
                .unwrap(),
        );
        let binding = Arc::new(
            crate::model_dataset::PostgresModelDatasetBinding::unbound(
                p.clone(),
                dep.clone(),
                ten.clone(),
            )
            .unwrap(),
        );
        binding.enroll_original_registry(&registry).unwrap();
        let listener =
            crate::thread_listener::ThreadListenerDatabase::desktop_local(5432, &[b'a'; 64])
                .unwrap();
        let directory = PostgresThreadDirectory::with_runtime(
            p.clone(),
            listener,
            "restored-sdk-v2".into(),
            time::Duration::seconds(30),
            restored.read_gate(),
        )
        .unwrap()
        .with_model_dataset_binding(binding.clone())
        .unwrap()
        .with_sdk_gateway_accounts(accounts.clone(), origin)
        .unwrap();
        let context =
            PostgresAgentContextSource::new(p.clone(), dep.clone(), ten.clone(), Some(32))
                .unwrap()
                .with_model_dataset_binding(binding.clone())
                .unwrap();

        // Accept one Run before binding the restore requirement so we can also test start refusal.
        let pre_req = BeginThreadRunV2Request {
            deployment: dep.clone(),
            tenant: ten.clone(),
            actor: ActorId::new("alice"),
            auth_generation: AuthGeneration::new(7),
            command: BeginThreadRunV2 {
                artifact_refs: Vec::new(),
                thread_id: ThreadIdentity::new(&dep).mint_from_entropy([2; 16]),
                run_id: RunId::new("restored-sdk-pre-run"),
                bot_id: BotId::new("bot"),
                anchor: ThreadRunAnchor::DirectBot,
                message: "Pre-restore run".into(),
                selected_skill_slugs: Vec::new(),
                model_selection: RunModelSelectionV2::new(
                    ModelSelectionIntentSource::SdkGateway,
                    conn_id.to_string(),
                    1,
                    model_id.clone(),
                    1,
                )
                .unwrap(),
                thinking_effort: None,
            },
        };
        directory
            .begin_thread_run_v2(pre_req.clone())
            .await
            .unwrap();
        let pre_lease = RunExecutionLease::new(
            pre_req.command.run_id.clone(),
            pre_req.command.thread_id.clone(),
            pre_req.command.bot_id.clone(),
            pre_req.actor.clone(),
            FencingToken::new(1).unwrap(),
            0,
        )
        .unwrap();
        let ProviderRoute::SdkGatewayModel(pre_binding) =
            context.load(&pre_lease).await.unwrap().route
        else {
            panic!("expected SdkGatewayModel");
        };

        // Bind unconfirmed sdk_secret requirement in the restored cohort.
        let requirement = crate::restore_reconfirmation::tests::bound_requirement(
            &restored,
            "sdk_secret",
            &conn_id.to_string(),
        )
        .await;

        // 1. Accept with unconfirmed sdk_secret -> 404 NotVisible (even if expectedCatalogRevision also mismatches -> 404 precedes 409!).
        let post_req = BeginThreadRunV2Request {
            deployment: dep.clone(),
            tenant: ten.clone(),
            actor: ActorId::new("alice"),
            auth_generation: AuthGeneration::new(7),
            command: BeginThreadRunV2 {
                artifact_refs: Vec::new(),
                thread_id: ThreadIdentity::new(&dep).mint_from_entropy([3; 16]),
                run_id: RunId::new("restored-sdk-post-run"),
                bot_id: BotId::new("bot"),
                anchor: ThreadRunAnchor::DirectBot,
                message: "Post-restore run".into(),
                selected_skill_slugs: Vec::new(),
                model_selection: RunModelSelectionV2::new(
                    ModelSelectionIntentSource::SdkGateway,
                    conn_id.to_string(),
                    1,
                    model_id.clone(),
                    99,
                )
                .unwrap(),
                thinking_effort: None,
            },
        };
        assert!(matches!(
            directory.begin_thread_run_v2(post_req.clone()).await,
            Err(ThreadDirectoryError::NotVisible)
        ));

        // 2. Start recheck with unconfirmed sdk_secret -> InvalidRequest { field: "sdk_gateway_credential" }.
        {
            let deadline = Instant::now() + Duration::from_secs(5);
            let admission = restored
                .read_gate()
                .borrow_worker_before(deadline)
                .await
                .unwrap();
            let mut checkout = binding.checkout(deadline).await.unwrap();
            let tx = checkout.begin_read_committed().await.unwrap();
            assert_eq!(
                load_sdk_v2_for_start(&tx, &dep, &ten, origin, &pre_binding, &admission).await,
                Err(ProviderPortError::InvalidRequest {
                    field: "sdk_gateway_credential"
                })
            );
            tx.rollback().await.unwrap();
        }
        assert_eq!(vault.open_calls(), 0);
        assert_eq!(dns.0.load(Ordering::SeqCst), 0);

        // 3. Positive control: confirming sdk_secret unlocks both start recheck and new v2 accept.
        restored.confirm(requirement, "alice", "fresh_actor").await;
        {
            let deadline = Instant::now() + Duration::from_secs(5);
            let admission = restored
                .read_gate()
                .borrow_worker_before(deadline)
                .await
                .unwrap();
            let mut checkout = binding.checkout(deadline).await.unwrap();
            let tx = checkout.begin_read_committed().await.unwrap();
            assert!(
                load_sdk_v2_for_start(&tx, &dep, &ten, origin, &pre_binding, &admission)
                    .await
                    .is_ok()
            );
            tx.rollback().await.unwrap();
        }
        let mut valid_post = post_req;
        valid_post.command.model_selection = RunModelSelectionV2::new(
            ModelSelectionIntentSource::SdkGateway,
            conn_id.to_string(),
            1,
            model_id,
            1,
        )
        .unwrap();
        assert!(directory.begin_thread_run_v2(valid_post).await.is_ok());
        assert_eq!(vault.open_calls(), 0);
        assert_eq!(dns.0.load(Ordering::SeqCst), 0);
        drop((context, directory, accounts, registry, binding));
    }
}
