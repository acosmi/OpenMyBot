//! SDK Gateway v2 streaming provider adapter (`spec revision R489`).
//!
//! Every `start` re-verifies the immutable v2 snapshot, connection, catalog entry, and dataset
//! binding in PostgreSQL before releasing all database locks, mints a fresh per-sampling SDK
//! [`acosmi::Client`] on a single-model [`PostgresGatewayAccounts::model_operation`], pre-checks
//! the live gateway catalog (`ensure_model_cached`) and Anthropic `request_betas` parity before
//! any model POST, and decodes both wires through the shared [`AnthropicDecoder`].

use std::collections::{BTreeSet, VecDeque};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures_util::{Stream, StreamExt};
use openmybot_application::{
    ProviderAdapter, ProviderEvent, ProviderFailure, ProviderPortError, ProviderReasoningProtocol,
    ProviderReasoningSource, ProviderRequest, ProviderRoute, ProviderSession, SdkGatewayRunBinding,
    StopOutcome,
};
use openmybot_contracts::auth::AuthContextBuilder;
use openmybot_contracts::ids::{ActorId, DeploymentId, TenantId};
use openmybot_contracts::sdk_gateway_model_catalog::SdkGatewayModelProtocol;
use openmybot_contracts::thinking_effort::ThinkingEffort;
use serde_json::Value;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::anthropic::{self, AnthropicDecoder};
use super::common::{ImmediateSession, validate_request};
use super::openai::{self, OpenAiProtocol};
use crate::db::{InfraError, pool::DatabasePool};
use crate::gateway_authority::{
    GatewayAuthorityError, PostgresGatewayAccounts, normalize_gateway_origin,
};
use crate::gateway_transport::{
    GatewayAttempt, GatewayAttemptSnapshot, GatewayHttpOutcomes, GatewayModelWire,
};
use crate::model_dataset::{ModelDatasetError, PostgresModelDatasetBinding};
use crate::model_runtime::{self, LoadedSdkSelection};
use crate::recovery_control::RecoveryReadGate;
use crate::thread_history_writer::history_closed_for_read;

const DB_RECHECK_MAX_BUDGET: Duration = Duration::from_secs(10);
const ERROR_STATE_QUERY_BUDGET: Duration = Duration::from_secs(5);

type SdkEventStream = Pin<Box<dyn Stream<Item = Result<String, acosmi::Error>> + Send>>;

#[derive(Default)]
struct SdkProviderOutcomes(Mutex<Vec<GatewayAttempt>>);

impl GatewayHttpOutcomes for SdkProviderOutcomes {
    fn started(&self, attempt: GatewayAttempt) {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() < 32 {
            guard.push(attempt);
        }
    }
}

impl SdkProviderOutcomes {
    fn snapshots(&self) -> Vec<GatewayAttemptSnapshot> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(GatewayAttempt::snapshot)
            .collect()
    }

    fn any_stream_stalled(&self) -> bool {
        self.snapshots()
            .into_iter()
            .any(GatewayAttemptSnapshot::stream_stalled)
    }

    fn all_unsent(&self) -> bool {
        let snapshots = self.snapshots();
        !snapshots.is_empty() && snapshots.into_iter().all(|snap| !snap.may_have_sent())
    }
}

struct CancelOnDrop(Option<CancellationToken>);

impl CancelOnDrop {
    fn take(&mut self) -> CancellationToken {
        self.0.take().unwrap_or_default()
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if let Some(cancel) = self.0.take() {
            cancel.cancel();
        }
    }
}

/// PostgreSQL/Vault-backed SDK Gateway v2 provider adapter.
pub struct PostgresSdkGatewayProvider {
    pool: DatabasePool,
    deployment: DeploymentId,
    tenant: TenantId,
    accounts: Arc<PostgresGatewayAccounts>,
    origin: String,
    run_deadline: Duration,
    stall_timeout: Duration,
    model_dataset_binding: Option<Arc<PostgresModelDatasetBinding>>,
    recovery_gate: RecoveryReadGate,
}

impl PostgresSdkGatewayProvider {
    /// Construct the Desktop Local SDK Gateway provider with mandatory `run_deadline` and `stall_timeout` budgets.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        pool: DatabasePool,
        deployment: DeploymentId,
        tenant: TenantId,
        accounts: Arc<PostgresGatewayAccounts>,
        origin: &str,
        run_deadline: Duration,
        stall_timeout: Duration,
        recovery_gate: RecoveryReadGate,
    ) -> Result<Self, ProviderPortError> {
        if deployment.as_str().is_empty()
            || tenant.as_str().is_empty()
            || run_deadline.is_zero()
            || stall_timeout.is_zero()
            || !recovery_gate.matches_server_scope(&pool, deployment.as_str(), tenant.as_str())
        {
            return Err(invalid("sdk_gateway_configuration"));
        }
        let origin =
            normalize_gateway_origin(origin).map_err(|_| invalid("sdk_gateway_configuration"))?;
        Ok(Self {
            pool,
            deployment,
            tenant,
            accounts,
            origin,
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
        expected: &SdkGatewayRunBinding,
        db_deadline: Instant,
    ) -> Result<LoadedSdkSelection, ProviderPortError> {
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
                .map_err(|_| invalid("sdk_gateway_binding"))?;
            let loaded = model_runtime::load_sdk_v2_for_start(
                &transaction,
                &self.deployment,
                &self.tenant,
                &self.origin,
                expected,
                &admission,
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
                Ok(true) => return Err(invalid("sdk_gateway_binding")),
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
}

impl core::fmt::Debug for PostgresSdkGatewayProvider {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PostgresSdkGatewayProvider([redacted])")
    }
}

#[async_trait]
impl ProviderAdapter for PostgresSdkGatewayProvider {
    async fn start(
        &self,
        request: ProviderRequest,
    ) -> Result<Box<dyn ProviderSession>, ProviderPortError> {
        let ProviderRoute::SdkGatewayModel(expected) = &request.route else {
            return Err(invalid("sdk_gateway_route"));
        };
        if expected.deployment() != &self.deployment || expected.tenant() != &self.tenant {
            return Err(invalid("sdk_gateway_scope"));
        }
        if request.rate_card.is_some() || request.cost_cap.is_some() {
            return Err(invalid("sdk_gateway_unpriced"));
        }
        validate_request(&request)?;
        if openmybot_domain::content_governance::contains_known_secret(expected.model()) {
            return Err(invalid("content_secret"));
        }

        let started_std = Instant::now();
        let started_tokio = tokio::time::Instant::now();
        let op_deadline = started_tokio
            .checked_add(self.run_deadline)
            .ok_or_else(|| invalid("sdk_gateway_configuration"))?;
        let db_deadline = started_std + DB_RECHECK_MAX_BUDGET.min(self.run_deadline);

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
        let wire = match loaded.binding.protocol() {
            SdkGatewayModelProtocol::AnthropicMessages => GatewayModelWire::Anthropic,
            SdkGatewayModelProtocol::OpenaiChatCompletions => GatewayModelWire::OpenAi,
        };

        let cancel = CancellationToken::new();
        let mut cancel_guard = CancelOnDrop(Some(cancel.clone()));
        let outcomes = Arc::new(SdkProviderOutcomes::default());

        let operation = self
            .accounts
            .model_operation(
                auth,
                loaded.connection_id,
                loaded.connection_revision,
                loaded.binding.model(),
                wire,
                cancel.clone(),
                op_deadline,
                self.stall_timeout,
                outcomes.clone(),
            )
            .await
            .map_err(map_authority_open_error)?;

        let client = match acosmi::Client::create_with_authority(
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
        {
            Ok(client) => client,
            Err(_) => {
                return if observe_connection_not_ready(
                    &self.pool,
                    &self.deployment,
                    &self.tenant,
                    loaded.connection_id,
                    loaded.binding.actor(),
                )
                .await
                    == Some(true)
                {
                    Err(invalid("sdk_gateway_credential"))
                } else {
                    Err(ProviderPortError::Unavailable)
                };
            }
        };

        let model_name = loaded.binding.model().to_owned();
        let live_model = match client
            .ensure_model_cached(&model_name, Some(cancel.clone()))
            .await
        {
            Ok(model) => model,
            Err(acosmi::Error::ModelNotFound { .. }) => {
                return Err(invalid("sdk_gateway_binding"));
            }
            Err(sdk_err) => {
                if outcomes.all_unsent()
                    && observe_connection_not_ready(
                        &self.pool,
                        &self.deployment,
                        &self.tenant,
                        loaded.connection_id,
                        loaded.binding.actor(),
                    )
                    .await
                        == Some(false)
                {
                    return Err(ProviderPortError::Unavailable);
                }
                let failure = map_sdk_error(
                    &self.pool,
                    &self.deployment,
                    &self.tenant,
                    loaded.connection_id,
                    loaded.binding.actor(),
                    &outcomes,
                    sdk_err,
                )
                .await;
                return Ok(Box::new(ImmediateSession::new(ProviderEvent::Failed(
                    failure,
                ))));
            }
        };

        let expected_adapter = match loaded.binding.protocol() {
            SdkGatewayModelProtocol::AnthropicMessages => acosmi::Adapter::Anthropic,
            SdkGatewayModelProtocol::OpenaiChatCompletions => acosmi::Adapter::OpenAI,
        };
        if acosmi::get_adapter_for_model(&live_model) != expected_adapter {
            return Err(invalid("sdk_gateway_binding"));
        }
        validate_live_thinking_levels(
            live_model.thinking_levels.as_deref(),
            request.thinking_effort,
        )?;
        let sdk_req = build_sdk_chat_request(
            loaded.binding.protocol(),
            &model_name,
            &live_model.capabilities,
            &request,
        )?;

        if loaded.binding.protocol() == SdkGatewayModelProtocol::AnthropicMessages {
            validate_anthropic_betas(&live_model.capabilities, &sdk_req, &loaded.request_betas)?;
        }

        let decoder = match loaded.binding.protocol() {
            SdkGatewayModelProtocol::AnthropicMessages => {
                let source = ProviderReasoningSource::new(
                    ProviderReasoningProtocol::AnthropicMessages,
                    model_name.clone(),
                )
                .ok_or_else(|| invalid("sdk_gateway_binding"))?;
                AnthropicDecoder::with_reasoning_source(source)
            }
            SdkGatewayModelProtocol::OpenaiChatCompletions => AnthropicDecoder::default(),
        };

        let stream: SdkEventStream = match loaded.binding.protocol() {
            SdkGatewayModelProtocol::AnthropicMessages => {
                let raw = client.chat_stream_with_usage_with_options(
                    &model_name,
                    &sdk_req,
                    Some(cancel.clone()),
                    acosmi::ChatOptions::default(),
                );
                Box::pin(raw.filter_map(|item| async move {
                    match item {
                        Ok(acosmi::ChatUsageEvent::Content(ev)) => Some(Ok(ev.data)),
                        Ok(
                            acosmi::ChatUsageEvent::Sources(_) | acosmi::ChatUsageEvent::Settle(_),
                        ) => None,
                        Err(err) => Some(Err(err)),
                    }
                }))
            }
            SdkGatewayModelProtocol::OpenaiChatCompletions => {
                let raw = client.chat_messages_stream_with_options(
                    &model_name,
                    &sdk_req,
                    Some(cancel.clone()),
                    acosmi::ChatOptions::default(),
                );
                Box::pin(raw.map(|item| item.map(|ev| ev.data)))
            }
        };

        Ok(Box::new(SdkGatewaySession {
            pool: self.pool.clone(),
            deployment: self.deployment.clone(),
            tenant: self.tenant.clone(),
            connection_id: loaded.connection_id,
            actor: loaded.binding.actor().clone(),
            outcomes,
            cancel: cancel_guard.take(),
            stream: Some(stream),
            decoder,
            pending: VecDeque::new(),
            ended: false,
        }))
    }
}

struct SdkGatewaySession {
    pool: DatabasePool,
    deployment: DeploymentId,
    tenant: TenantId,
    connection_id: Uuid,
    actor: ActorId,
    outcomes: Arc<SdkProviderOutcomes>,
    cancel: CancellationToken,
    stream: Option<SdkEventStream>,
    decoder: AnthropicDecoder,
    pending: VecDeque<ProviderEvent>,
    ended: bool,
}

impl SdkGatewaySession {
    fn fail(&mut self, failure: ProviderFailure) {
        self.cancel.cancel();
        self.stream = None;
        self.pending.clear();
        self.pending.push_back(ProviderEvent::Failed(failure));
        self.ended = true;
    }
}

impl Drop for SdkGatewaySession {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.stream = None;
    }
}

#[async_trait]
impl ProviderSession for SdkGatewaySession {
    async fn request_stop(&mut self) -> Result<StopOutcome, ProviderPortError> {
        self.ended = true;
        self.cancel.cancel();
        self.stream = None;
        Ok(StopOutcome::Unsupported)
    }

    async fn next_event(&mut self) -> Result<Option<ProviderEvent>, ProviderPortError> {
        loop {
            if let Some(event) = self.pending.pop_front() {
                return Ok(Some(event));
            }
            if self.ended {
                return Ok(None);
            }
            let Some(stream) = self.stream.as_mut() else {
                self.ended = true;
                return Ok(None);
            };
            match stream.next().await {
                Some(Ok(data)) => match self.decoder.ingest(&data) {
                    Ok(events) => {
                        let mut saw_failed = false;
                        let mut saw_terminal = false;
                        for event in events {
                            if matches!(event, ProviderEvent::Failed(_)) {
                                saw_failed = true;
                                saw_terminal = true;
                            } else if matches!(event, ProviderEvent::Completed) {
                                saw_terminal = true;
                            }
                            self.pending.push_back(event);
                        }
                        if saw_terminal {
                            if saw_failed {
                                self.cancel.cancel();
                            }
                            self.stream = None;
                            self.ended = true;
                        }
                    }
                    Err(failure) => self.fail(failure),
                },
                Some(Err(sdk_err)) => {
                    let failure = map_sdk_error(
                        &self.pool,
                        &self.deployment,
                        &self.tenant,
                        self.connection_id,
                        &self.actor,
                        &self.outcomes,
                        sdk_err,
                    )
                    .await;
                    self.fail(failure);
                }
                None => match self.decoder.finish() {
                    Ok(events) => {
                        self.pending.extend(events);
                        self.stream = None;
                        self.ended = true;
                    }
                    Err(failure) => self.fail(failure),
                },
            }
        }
    }
}

fn build_sdk_chat_request(
    protocol: SdkGatewayModelProtocol,
    model: &str,
    caps: &acosmi::ModelCapabilities,
    request: &ProviderRequest,
) -> Result<acosmi::ChatRequest, ProviderPortError> {
    let parsed: Value = match protocol {
        SdkGatewayModelProtocol::AnthropicMessages => Value::Object(
            anthropic::build_request_body_object_with_thinking(model, request, false)?,
        ),
        SdkGatewayModelProtocol::OpenaiChatCompletions => {
            // Strip thinking_effort before calling openai::build_request_body so max_tokens stays
            // intact (gateway prepaid budget rejects max_completion_tokens) and thinking/effort
            // are populated directly on acosmi::ChatRequest below.
            let mut wire_request = request.clone();
            wire_request.thinking_effort = None;
            let raw =
                openai::build_request_body(OpenAiProtocol::ChatCompletions, model, &wire_request)?;
            serde_json::from_slice(&raw).map_err(|_| invalid("provider_request"))?
        }
    };
    let (thinking, effort) = match (protocol, request.thinking_effort) {
        (_, None) => (None, None),
        (SdkGatewayModelProtocol::AnthropicMessages, Some(ThinkingEffort::Off)) => (
            Some(acosmi::ThinkingConfig {
                r#type: "disabled".to_owned(),
                level: None,
                ..Default::default()
            }),
            None,
        ),
        (SdkGatewayModelProtocol::AnthropicMessages, Some(eff)) => {
            if eff == ThinkingEffort::Max && !caps.supports_max_effort {
                return Err(invalid("sdk_gateway_binding"));
            }
            let effort_cfg = caps.supports_effort.then(|| acosmi::EffortConfig {
                level: eff.as_str().to_owned(),
            });
            if caps.supports_adaptive_thinking {
                let Some(effort_cfg) = effort_cfg else {
                    return Err(invalid("sdk_gateway_binding"));
                };
                (
                    Some(acosmi::ThinkingConfig {
                        r#type: "adaptive".to_owned(),
                        level: None,
                        ..Default::default()
                    }),
                    Some(effort_cfg),
                )
            } else if caps.supports_thinking {
                let effective_max = request
                    .max_output_tokens
                    .unwrap_or_else(|| anthropic::default_max_output_tokens(model));
                if effective_max <= 1_024 {
                    return Err(invalid("max_output_tokens"));
                }
                let budget = anthropic::classic_thinking_budget_tokens(eff, effective_max);
                (
                    Some(acosmi::ThinkingConfig {
                        r#type: "enabled".to_owned(),
                        budget_tokens: Some(i64::from(budget)),
                        level: None,
                        ..Default::default()
                    }),
                    effort_cfg,
                )
            } else {
                return Err(invalid("sdk_gateway_binding"));
            }
        }
        (SdkGatewayModelProtocol::OpenaiChatCompletions, Some(ThinkingEffort::Off)) => (
            Some(acosmi::ThinkingConfig {
                r#type: "disabled".to_owned(),
                level: Some("off".to_owned()),
                ..Default::default()
            }),
            None,
        ),
        (SdkGatewayModelProtocol::OpenaiChatCompletions, Some(eff)) => {
            if (!caps.supports_thinking && !caps.supports_effort)
                || (eff == ThinkingEffort::Max && !caps.supports_max_effort)
            {
                return Err(invalid("sdk_gateway_binding"));
            }
            (
                None,
                Some(acosmi::EffortConfig {
                    level: eff.as_str().to_owned(),
                }),
            )
        }
    };
    Ok(acosmi::ChatRequest {
        messages: None,
        stream: Some(true),
        max_tokens: parsed.get("max_tokens").and_then(Value::as_i64),
        raw_messages: parsed.get("messages").cloned(),
        system: parsed.get("system").cloned(),
        tools: parsed.get("tools").cloned(),
        temperature: None,
        thinking,
        metadata: None,
        betas: None,
        server_tools: None,
        speed: None,
        effort,
        output_config: None,
        extra_body: None,
        parallel_tool_calls: None,
        end_user_id: None,
    })
}

fn validate_live_thinking_levels(
    thinking_levels: Option<&[String]>,
    requested: Option<ThinkingEffort>,
) -> Result<(), ProviderPortError> {
    if let Some(requested) = requested {
        let live_allowed =
            crate::sdk_gateway_model_catalog::parse_sdk_thinking_efforts(thinking_levels);
        if !live_allowed.is_some_and(|levels| levels.contains(&requested)) {
            return Err(invalid("sdk_gateway_binding"));
        }
    }
    Ok(())
}

fn validate_anthropic_betas(
    caps: &acosmi::ModelCapabilities,
    sdk_req: &acosmi::ChatRequest,
    loaded_request_betas: &str,
) -> Result<(), ProviderPortError> {
    let base_ordered = acosmi::build_betas(caps, &acosmi::ChatRequest::default());
    if base_ordered.join(",") != loaded_request_betas {
        return Err(invalid("sdk_gateway_binding"));
    }
    let base: BTreeSet<String> = base_ordered.into_iter().collect();
    let actual: BTreeSet<String> = acosmi::build_betas(caps, sdk_req).into_iter().collect();
    for added in actual.difference(&base) {
        let allowed = match added.as_str() {
            "effort-2025-11-24" => caps.supports_effort && sdk_req.effort.is_some(),
            "redact-thinking-2026-02-12" => {
                caps.supports_redact_thinking
                    && sdk_req.thinking.as_ref().and_then(|t| t.display.as_deref())
                        == Some("summary")
            }
            "structured-outputs-2025-11-13" => {
                caps.supports_structured_output && sdk_req.output_config.is_some()
            }
            "fast-mode-2026-02-01" => {
                caps.supports_fast_mode && sdk_req.speed.as_deref() == Some("fast")
            }
            _ => false,
        };
        if !allowed {
            return Err(invalid("sdk_gateway_binding"));
        }
    }
    for removed in base.difference(&actual) {
        let allowed = removed == "token-efficient-tools-2025-02-19"
            && caps.supports_structured_output
            && sdk_req.output_config.is_some();
        if !allowed {
            return Err(invalid("sdk_gateway_binding"));
        }
    }
    Ok(())
}

async fn observe_connection_not_ready(
    pool: &DatabasePool,
    deployment: &DeploymentId,
    tenant: &TenantId,
    connection_id: Uuid,
    actor: &ActorId,
) -> Option<bool> {
    let client = tokio::time::timeout(ERROR_STATE_QUERY_BUDGET, pool.get())
        .await
        .ok()?
        .ok()?;
    let row = tokio::time::timeout(
        ERROR_STATE_QUERY_BUDGET,
        client.query_opt(
            "SELECT state
             FROM public.sdk_gateway_connections
             WHERE id = $1
               AND deployment_id = $2
               AND tenant_id = $3
               AND owner_user_id = $4
               AND deleted_at IS NULL",
            &[
                &connection_id,
                &deployment.as_str(),
                &tenant.as_str(),
                &actor.as_str(),
            ],
        ),
    )
    .await
    .ok()?
    .ok()?;
    match row {
        None => Some(true),
        Some(row) => {
            let state: String = row.try_get("state").ok()?;
            Some(state != "ready")
        }
    }
}

async fn map_sdk_error(
    pool: &DatabasePool,
    deployment: &DeploymentId,
    tenant: &TenantId,
    connection_id: Uuid,
    actor: &ActorId,
    outcomes: &SdkProviderOutcomes,
    error: acosmi::Error,
) -> ProviderFailure {
    if outcomes.any_stream_stalled() {
        return ProviderFailure::StreamStalled;
    }
    if observe_connection_not_ready(pool, deployment, tenant, connection_id, actor).await
        == Some(true)
    {
        return ProviderFailure::Authentication;
    }
    match error {
        acosmi::Error::Http(http) => match http.status_code {
            401 | 403 => ProviderFailure::Authentication,
            429 => ProviderFailure::RateLimited {
                retry_after: positive_seconds(http.retry_after),
            },
            code if code >= 500 => ProviderFailure::ServerUnavailable {
                retry_after: positive_seconds(http.retry_after),
            },
            _ => ProviderFailure::InvalidResponse,
        },
        acosmi::Error::RateLimit { retry_after, .. } => ProviderFailure::RateLimited {
            retry_after: retry_after
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|&secs| secs > 0)
                .map(Duration::from_secs),
        },
        acosmi::Error::Network(_) => ProviderFailure::Transport,
        acosmi::Error::Stream(_) => ProviderFailure::GenerationFailed,
        acosmi::Error::Business { .. }
        | acosmi::Error::OrderTerminal { .. }
        | acosmi::Error::ModelNotFound { .. }
        | acosmi::Error::AgentRunStream { .. }
        | acosmi::Error::OAuthTokenEndpoint(_)
        | acosmi::Error::Json(_)
        | acosmi::Error::Io(_)
        | acosmi::Error::Other(_) => ProviderFailure::InvalidResponse,
    }
}

fn positive_seconds(raw: i64) -> Option<Duration> {
    u64::try_from(raw)
        .ok()
        .filter(|&secs| secs > 0)
        .map(Duration::from_secs)
}

const fn invalid(field: &'static str) -> ProviderPortError {
    ProviderPortError::InvalidRequest { field }
}

fn map_start_dataset(error: ModelDatasetError) -> ProviderPortError {
    match error {
        ModelDatasetError::InvalidBinding => invalid("model_dataset_binding"),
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

const fn map_authority_open_error(error: GatewayAuthorityError) -> ProviderPortError {
    match error {
        GatewayAuthorityError::InvalidInput | GatewayAuthorityError::Corrupt => {
            invalid("sdk_gateway_binding")
        }
        GatewayAuthorityError::NotVisible
        | GatewayAuthorityError::Conflict
        | GatewayAuthorityError::ReconciliationRequired => invalid("sdk_gateway_credential"),
        GatewayAuthorityError::Unavailable
        | GatewayAuthorityError::Cancelled
        | GatewayAuthorityError::Timeout
        | GatewayAuthorityError::CommitUnknown
        | GatewayAuthorityError::AccountProtocol => ProviderPortError::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmybot_application::{ProviderMessage, ProviderMessageRole, ProviderReasoningBlock};
    use serde_json::json;

    fn sample_req(
        max_output_tokens: Option<u32>,
        thinking_effort: Option<ThinkingEffort>,
    ) -> ProviderRequest {
        ProviderRequest {
            route: ProviderRoute::Managed,
            messages: vec![ProviderMessage {
                role: ProviderMessageRole::User,
                content: "hi".to_owned(),
                tool_call_id: None,
                tool_name: None,
                tool_calls: Vec::new(),
                reasoning_blocks: Vec::new(),
            }],
            tools: Vec::new(),
            max_output_tokens,
            rate_card: None,
            cost_cap: None,
            thinking_effort,
        }
    }

    #[test]
    fn sdk_gateway_anthropic_compat_mode_and_two_stage_betas() {
        let caps = acosmi::ModelCapabilities {
            supports_adaptive_thinking: true,
            supports_effort: true,
            supports_max_effort: true,
            supports_prompt_cache: true,
            ..Default::default()
        };
        let base_betas = acosmi::build_betas(&caps, &acosmi::ChatRequest::default()).join(",");
        let mut req = sample_req(Some(4096), Some(ThinkingEffort::Max));
        let source = ProviderReasoningSource::new(
            ProviderReasoningProtocol::AnthropicMessages,
            "claude-opus".to_owned(),
        )
        .unwrap();
        req.messages.push(ProviderMessage {
            role: ProviderMessageRole::Assistant,
            content: "ok".to_owned(),
            tool_call_id: None,
            tool_name: None,
            tool_calls: Vec::new(),
            reasoning_blocks: vec![(
                source,
                ProviderReasoningBlock::thinking("plan".to_owned(), "sig-1".to_owned()).unwrap(),
            )],
        });
        let sdk_req = build_sdk_chat_request(
            SdkGatewayModelProtocol::AnthropicMessages,
            "claude-opus",
            &caps,
            &req,
        )
        .unwrap();
        assert_eq!(sdk_req.max_tokens, Some(4096));
        assert_eq!(sdk_req.thinking.as_ref().unwrap().r#type, "adaptive");
        assert_eq!(sdk_req.thinking.as_ref().unwrap().level, None);
        assert_eq!(sdk_req.effort.as_ref().unwrap().level, "max");
        assert_eq!(
            sdk_req.raw_messages.as_ref().unwrap()[1]["content"][0]["type"],
            "thinking"
        );
        validate_anthropic_betas(&caps, &sdk_req, &base_betas).unwrap();
        assert!(validate_anthropic_betas(&caps, &sdk_req, "").is_err());

        // Max without supports_max_effort fails closed instead of downgrading to high.
        let no_max = acosmi::ModelCapabilities {
            supports_max_effort: false,
            ..caps.clone()
        };
        assert_eq!(
            build_sdk_chat_request(
                SdkGatewayModelProtocol::AnthropicMessages,
                "claude-opus",
                &no_max,
                &sample_req(Some(4096), Some(ThinkingEffort::Max)),
            )
            .unwrap_err(),
            invalid("sdk_gateway_binding")
        );

        // Adaptive without supports_effort fails closed instead of dropping effort.
        let adaptive_no_effort = acosmi::ModelCapabilities {
            supports_adaptive_thinking: true,
            supports_effort: false,
            ..Default::default()
        };
        assert_eq!(
            build_sdk_chat_request(
                SdkGatewayModelProtocol::AnthropicMessages,
                "claude-opus",
                &adaptive_no_effort,
                &sample_req(Some(4096), Some(ThinkingEffort::High)),
            )
            .unwrap_err(),
            invalid("sdk_gateway_binding")
        );

        // Live thinking_levels snapshot rejects efforts outside the live whitelist.
        let live = vec!["low".to_owned(), "medium".to_owned()];
        assert!(validate_live_thinking_levels(Some(&live), Some(ThinkingEffort::Low)).is_ok());
        assert_eq!(
            validate_live_thinking_levels(Some(&live), Some(ThinkingEffort::High)).unwrap_err(),
            invalid("sdk_gateway_binding")
        );
        assert_eq!(
            validate_live_thinking_levels(None, Some(ThinkingEffort::Low)).unwrap_err(),
            invalid("sdk_gateway_binding")
        );
        assert!(validate_live_thinking_levels(None, None).is_ok());

        // Classic thinking refuses effective_max <= 1024 and clamps otherwise.
        let classic = acosmi::ModelCapabilities {
            supports_thinking: true,
            ..Default::default()
        };
        assert_eq!(
            build_sdk_chat_request(
                SdkGatewayModelProtocol::AnthropicMessages,
                "claude-classic",
                &classic,
                &sample_req(Some(1024), Some(ThinkingEffort::Low)),
            )
            .unwrap_err(),
            invalid("max_output_tokens")
        );
        let classic_req = build_sdk_chat_request(
            SdkGatewayModelProtocol::AnthropicMessages,
            "claude-classic",
            &classic,
            &sample_req(Some(2048), Some(ThinkingEffort::High)),
        )
        .unwrap();
        assert_eq!(classic_req.max_tokens, Some(2048));
        assert_eq!(classic_req.thinking.as_ref().unwrap().r#type, "enabled");
        assert_eq!(
            classic_req.thinking.as_ref().unwrap().budget_tokens,
            Some(1024)
        );
        assert_eq!(classic_req.thinking.as_ref().unwrap().level, None);

        // Model without thinking support rejects non-Off thinking_effort fail-closed.
        assert_eq!(
            build_sdk_chat_request(
                SdkGatewayModelProtocol::AnthropicMessages,
                "claude-plain",
                &acosmi::ModelCapabilities::default(),
                &sample_req(Some(4096), Some(ThinkingEffort::Low)),
            )
            .unwrap_err(),
            invalid("sdk_gateway_binding")
        );
    }

    #[test]
    fn sdk_gateway_openai_preserves_max_tokens_and_maps_thinking_and_effort() {
        let caps = acosmi::ModelCapabilities {
            supports_thinking: true,
            supports_max_effort: true,
            ..Default::default()
        };
        let off = build_sdk_chat_request(
            SdkGatewayModelProtocol::OpenaiChatCompletions,
            "gpt-r",
            &caps,
            &sample_req(Some(2048), Some(ThinkingEffort::Off)),
        )
        .unwrap();
        assert_eq!(off.max_tokens, Some(2048));
        assert_eq!(off.thinking.as_ref().unwrap().r#type, "disabled");
        assert_eq!(off.thinking.as_ref().unwrap().level.as_deref(), Some("off"));
        assert!(off.effort.is_none());

        let max_req = build_sdk_chat_request(
            SdkGatewayModelProtocol::OpenaiChatCompletions,
            "gpt-r",
            &caps,
            &sample_req(Some(2048), Some(ThinkingEffort::Max)),
        )
        .unwrap();
        assert_eq!(max_req.max_tokens, Some(2048));
        assert!(max_req.thinking.is_none());
        assert_eq!(max_req.effort.as_ref().unwrap().level, "max");
        let built = acosmi::models::adapters::openai::build_request_body(&caps, &max_req);
        assert_eq!(built.get("max_tokens"), Some(&json!(2048)));
        assert!(built.get("max_completion_tokens").is_none());
        assert_eq!(built.get("reasoning_effort"), Some(&json!("max")));

        // OpenAI without thinking/effort support or without max support fails closed.
        assert_eq!(
            build_sdk_chat_request(
                SdkGatewayModelProtocol::OpenaiChatCompletions,
                "gpt-plain",
                &acosmi::ModelCapabilities::default(),
                &sample_req(Some(2048), Some(ThinkingEffort::High)),
            )
            .unwrap_err(),
            invalid("sdk_gateway_binding")
        );
        assert_eq!(
            build_sdk_chat_request(
                SdkGatewayModelProtocol::OpenaiChatCompletions,
                "gpt-no-max",
                &acosmi::ModelCapabilities {
                    supports_thinking: true,
                    supports_max_effort: false,
                    ..Default::default()
                },
                &sample_req(Some(2048), Some(ThinkingEffort::Max)),
            )
            .unwrap_err(),
            invalid("sdk_gateway_binding")
        );
    }
}
