//! Real PostgreSQL 17.11 + Vault acceptance for Account Bridge v2 run acceptance,
//! `PostgresAgentContextSource` projection, `PostgresAccountBridgeProvider`, and
//! `ProviderRouter::with_account_bridge` (`spec revision R486`).
#![cfg(feature = "server-runtime")]

#[path = "harness/mod.rs"]
mod harness;

use std::collections::VecDeque;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use async_trait::async_trait;
use openmybot_agent::{
    AgentToolInvoker, AuthorizedAgentToolGateway, BuiltInAgentConfig, BuiltInAgentRuntime,
    NoAgentToolInvoker, ProviderRouter, RetryingProvider, RetryingProviderConfig,
};
use openmybot_application::provider::{
    RemoteAguiEventStream, RemoteAguiTransport, RemoteAguiTransportError,
};
use openmybot_application::use_cases::thread::{begin_thread_run_v2, submit_thread_input};
use openmybot_application::{
    AccountBridgeRunBinding, AgentContextSource, ApplicationService, BeginThreadRunV2Request,
    ComponentAdministration, NoArtifactAdministration, OpenMyBotApplication,
    PendingInputDispatcher, PendingInputWake as _, ProviderAdapter, ProviderEvent, ProviderFailure,
    ProviderPortError, ProviderRequest, ProviderRoute, ProviderSession,
    RunCostBudgetAdministration, RunCostCap, RunExecutionLease, StopOutcome, ThreadDirectory,
    ThreadDirectoryError,
};
use openmybot_contracts::account_bridge::AccountBridgeConnector;
use openmybot_contracts::auth::{AuthContext, AuthContextBuilder, AuthGeneration, Role};
use openmybot_contracts::command::{BeginThreadRunV2, ThreadInputOutcome, ThreadRunAnchor};
use openmybot_contracts::components::compiled_component_manifest;
use openmybot_contracts::error::AppError;
use openmybot_contracts::ids::thread::ThreadIdentity;
use openmybot_contracts::ids::{
    ActorId, BotId, ChannelId, DeploymentId, RunId, TenantId, ThreadId,
};
use openmybot_contracts::versioned_model_selection::{
    ModelSelectionIntentSource, RunModelSelectionV2,
};
use openmybot_domain::thread::FencingToken;
use openmybot_domain::vault::{KeyVersion, SecretBytes, WrappingKey};
use openmybot_infra::account_bridge::{
    AccountBridgeCatalogInput, CompleteBridgeLogin, PostgresAccountBridgeStore,
    SensitiveAccountBridgeTokens,
};
use openmybot_infra::agent_audit::PostgresAgentAudit;
use openmybot_infra::agent_tools::{PostgresAgentAuthorizationSource, PostgresAgentToolSequence};
use openmybot_infra::application_assembly::{
    ChannelRoutingProviderInput, PostgresApplicationAssembly, PostgresApplicationAssemblyInput,
    assemble_postgres_application,
};
use openmybot_infra::artifact_registry::ArtifactDatasetRegistry;
use openmybot_infra::auth::single_user::{SINGLE_USER_ACTOR_ID, SINGLE_USER_EMAIL};
use openmybot_infra::component_catalogue::PostgresComponentAdministration;
use openmybot_infra::db::{
    fresh,
    pool::{self, DatabaseConfig},
    tables::run_model_selection_v2_snapshots,
};
use openmybot_infra::model_dataset::PostgresModelDatasetBinding;
use openmybot_infra::policy::PolicyStore;
use openmybot_infra::provider::account_bridge::{
    AccountBridgeErrorCode, AccountBridgeInferFrame, AccountBridgeInferFrameStream,
    AccountBridgeInferUsage, AccountBridgeRefreshReply, AccountBridgeRuntimeTransport,
    AccountBridgeTransportError, PostgresAccountBridgeProvider,
};
use openmybot_infra::provider::context::PostgresAgentContextSource;
use openmybot_infra::recovery_control::RecoveryReadGate;
use openmybot_infra::repo::ChannelRepo;
use openmybot_infra::run_cost_budget::PostgresRunCostBudgetAdministration;
use openmybot_infra::run_runtime::{DEFAULT_DISPATCH_CLAIM_DURATION, PostgresRunRuntime, RunRelay};
use openmybot_infra::thread_directory::PostgresThreadDirectory;
use openmybot_infra::vault::CredentialRecordVault;
use serde_json::{Map, Value, json};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const DEP: &str = "ab-provider-dep";
const TENANT: &str = "ab-provider-tenant";
const ACTOR: &str = SINGLE_USER_ACTOR_ID;
const OTHER_ACTOR: &str = "ab-other-actor";
const OWNER: &str = "ab-provider-runtime";
const AUDIT_KEY: &[u8] = b"ab-provider-audit-key-32-bytes!!";
const FUTURE_EXPIRES_AT: u64 = 4_102_444_800;

fn actor_auth(generation: u64) -> AuthContext {
    AuthContextBuilder::from_verified_session(
        DeploymentId::new(DEP),
        TenantId::new(TENANT),
        ActorId::new(ACTOR),
        AuthGeneration::new(generation),
        false,
    )
    .with_roles([Role::Admin, Role::User])
    .build()
}

fn other_auth(generation: u64) -> AuthContext {
    AuthContextBuilder::from_verified_session(
        DeploymentId::new(DEP),
        TenantId::new(TENANT),
        ActorId::new(OTHER_ACTOR),
        AuthGeneration::new(generation),
        false,
    )
    .with_role(Role::User)
    .build()
}

fn mint_thread(index: u64) -> ThreadId {
    let mut entropy = [0x69u8; 16];
    entropy[8..16].copy_from_slice(&index.to_be_bytes());
    ThreadIdentity::new(&DeploymentId::new(DEP)).mint_from_entropy(entropy)
}

fn lease_of(run_id: &RunId, thread_id: &ThreadId) -> RunExecutionLease {
    RunExecutionLease::new(
        run_id.clone(),
        thread_id.clone(),
        BotId::new("bot"),
        ActorId::new(ACTOR),
        FencingToken::new(1).unwrap(),
        0,
    )
    .unwrap()
}

fn ab_selection(conn_id: Uuid, conn_rev: i64, model: &str, cat_rev: i64) -> RunModelSelectionV2 {
    RunModelSelectionV2::new(
        ModelSelectionIntentSource::AccountBridge,
        conn_id.to_string(),
        conn_rev,
        format!("account_bridge:{conn_id}:{model}"),
        cat_rev,
    )
    .unwrap()
}

fn v2_cmd(
    run_id: &str,
    thread_id: ThreadId,
    anchor: ThreadRunAnchor,
    selection: RunModelSelectionV2,
    message: &str,
) -> BeginThreadRunV2 {
    BeginThreadRunV2 {
        artifact_refs: Vec::new(),
        thread_id,
        run_id: RunId::new(run_id),
        bot_id: BotId::new("bot"),
        anchor,
        message: message.to_owned(),
        selected_skill_slugs: Vec::new(),
        model_selection: selection,
        thinking_effort: None,
    }
}

fn fast_retry(max_retries: u8) -> RetryingProviderConfig {
    RetryingProviderConfig {
        max_retries,
        base_delay: Duration::from_millis(5),
        max_delay: Duration::from_millis(20),
        jitter: false,
    }
}

struct ClosedProbe;

#[async_trait]
impl RemoteAguiTransport for ClosedProbe {
    async fn start(
        &self,
        _: &str,
        _: Option<&openmybot_application::RemoteAguiAuthorization>,
        _: Vec<u8>,
    ) -> Result<Box<dyn RemoteAguiEventStream>, RemoteAguiTransportError> {
        Err(RemoteAguiTransportError::Unavailable)
    }
}

#[derive(Default)]
struct NoFallback(AtomicUsize);

#[async_trait]
impl ProviderAdapter for NoFallback {
    async fn start(
        &self,
        _request: ProviderRequest,
    ) -> Result<Box<dyn ProviderSession>, ProviderPortError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        panic!("legacy fallback provider must never be invoked for account_bridge runs");
    }
}

struct AbFixture {
    config: DatabaseConfig,
    pool: pool::DatabasePool,
    store: Arc<PostgresAccountBridgeStore>,
    binding: Arc<PostgresModelDatasetBinding>,
    components: Arc<PostgresComponentAdministration>,
    gate: RecoveryReadGate,
    registry: Arc<ArtifactDatasetRegistry>,
    _assembly: PostgresApplicationAssembly,
}

impl AbFixture {
    async fn new(config: DatabaseConfig) -> Self {
        let config = config.with_max_pool_size(12);
        let pool = pool::connect(&config).await.unwrap();
        {
            let mut client = pool.get().await.unwrap();
            fresh::apply(&mut client).await.unwrap();
            client
                .batch_execute(&format!(
                    "INSERT INTO public.users(id,email,name,auth_generation) VALUES
                       ('{ACTOR}','{SINGLE_USER_EMAIL}','Owner',7),
                       ('{OTHER_ACTOR}','other@example.test','Other',1);
                     INSERT INTO public.user_roles(user_id,role) VALUES
                       ('{ACTOR}','admin'),('{ACTOR}','user'),('{OTHER_ACTOR}','user');
                     INSERT INTO public.agents(id,name,type,configuration) VALUES
                       ('bot','Bot','built_in','{{\"systemPrompt\":\"Standing prompt.\",\"providerSource\":\"managed\"}}');
                     INSERT INTO public.agent_profiles(agent_id,owner_user_id,title,role_description,avatar_seed,visibility) VALUES
                       ('bot','{ACTOR}','Bot','','seed','public');
                     INSERT INTO public.channels(id,name,description,suggested_prompts,allowed_groups) VALUES
                       ('channel','Channel','',ARRAY[]::text[],ARRAY[]::text[]);
                     INSERT INTO public.channel_memberships(channel_id,user_id) VALUES
                       ('channel','{ACTOR}'),('channel','{OTHER_ACTOR}');
                     INSERT INTO public.channel_agents(channel_id,agent_id) VALUES
                       ('channel','bot');"
                ))
                .await
                .unwrap();
        }
        let vault = CredentialRecordVault::single_key(
            TenantId::new(TENANT),
            KeyVersion::new(1),
            WrappingKey::from_bytes(vec![0x69; 32]).unwrap(),
        );
        let gate = RecoveryReadGate::outside_recovery_domain(
            &pool,
            &DeploymentId::new(DEP),
            &TenantId::new(TENANT),
        );
        let policy_store = PolicyStore::postgres(pool.clone(), None);
        policy_store.load().await.unwrap();
        let assembly = assemble_postgres_application(PostgresApplicationAssemblyInput {
            recovery_gate: gate.clone(),
            pool: pool.clone(),
            listener_database: config.clone().into(),
            deployment: DeploymentId::new(DEP),
            tenant: TenantId::new(TENANT),
            single_user: false,
            admin_floor: None,
            model: "owned-model".into(),
            credential_key_id: "owned-key-ref".into(),
            credential_vault: vault.clone(),
            audit_key: SecretBytes::new(AUDIT_KEY.to_vec()),
            remote_assertions: Arc::new(
                openmybot_domain::remote_callback::RemoteRunAssertionSigner::new(vec![0x63; 32])
                    .unwrap(),
            ),
            mcp_oauth_state_key: SecretBytes::new(vec![0x64; 32]),
            policy_store,
            ui_preferences: Arc::new(openmybot_application::NoUiPreferenceAdministration),
            screen_sessions: Arc::new(openmybot_application::NoScreenSessionAdministration),
            artifacts: None,
            runtime_capabilities: None,
            remote_agent_probe: Arc::new(ClosedProbe),
            managed_slot_available: false,
            channel_routing_provider: ChannelRoutingProviderInput {
                endpoint: url::Url::parse("http://127.0.0.1:9/v1/chat/completions").unwrap(),
                environment_api_key: None,
                egress_allow_cidrs: vec!["127.0.0.1/32".into()],
                allow_http: true,
            },
            stall_timeout: Some(Duration::from_secs(2)),
            oauth_public_url: None,
            app_url: None,
            extra_provider_adapters: Vec::new(),
            run_event_subscriber: None,
            delegation_authority: None,
        })
        .await
        .unwrap();

        let registry = Arc::new(
            ArtifactDatasetRegistry::from_server(
                pool.clone(),
                &DeploymentId::new(DEP),
                &TenantId::new(TENANT),
            )
            .await
            .unwrap(),
        );
        let binding = assembly.model_dataset_binding.clone();
        binding.enroll_original_registry(&registry).unwrap();

        let components =
            Arc::new(PostgresComponentAdministration::new(pool.clone(), vec![0x72; 32]).unwrap());
        components
            .sync_catalogue(&actor_auth(7), &compiled_component_manifest())
            .await
            .unwrap();

        let store = Arc::new(
            PostgresAccountBridgeStore::new(
                pool.clone(),
                vault.clone(),
                DeploymentId::new(DEP),
                TenantId::new(TENANT),
                SecretBytes::new(AUDIT_KEY.to_vec()),
            )
            .unwrap(),
        );

        Self {
            config,
            pool,
            store,
            binding,
            components,
            gate,
            registry,
            _assembly: assembly,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn seed_ready_connection(
        &self,
        auth: &AuthContext,
        connector: AccountBridgeConnector,
        name: &str,
        account_id: &str,
        access_token: &str,
        expires_at: u64,
        models: &[(&str, &str)],
    ) -> (Uuid, i64) {
        let cancel = CancellationToken::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let attempt = self
            .store
            .begin_login_attempt(auth, connector, None, &cancel, deadline)
            .await
            .unwrap();
        let token_bytes = serde_json::to_vec(&json!({
            "accessToken": access_token,
            "refreshToken": format!("refresh-{access_token}")
        }))
        .unwrap();
        let tokens = SensitiveAccountBridgeTokens::from_json_bytes(&token_bytes).unwrap();
        let conn = self
            .store
            .complete_login_attempt(
                auth,
                attempt,
                CompleteBridgeLogin {
                    connection_name: name,
                    account_id,
                    tokens: &tokens,
                    expires_at,
                },
                &cancel,
                deadline,
            )
            .await
            .unwrap();
        let items: Vec<AccountBridgeCatalogInput> = models
            .iter()
            .map(|(m, n)| AccountBridgeCatalogInput {
                model: (*m).to_owned(),
                name: (*n).to_owned(),
            })
            .collect();
        self.store
            .refresh_model_catalog(
                auth,
                conn.id,
                conn.revision,
                Some(conn.credential_generation),
                &items,
                &cancel,
                deadline,
            )
            .await
            .unwrap();
        (conn.id, conn.revision)
    }

    fn directory(&self, account_bridge_enabled: bool) -> PostgresThreadDirectory {
        let dir = PostgresThreadDirectory::with_runtime(
            self.pool.clone(),
            self.config.clone(),
            OWNER.into(),
            time::Duration::seconds(180),
            RecoveryReadGate::outside_recovery_domain(
                &self.pool,
                &DeploymentId::new("outside"),
                &TenantId::new("outside"),
            ),
        )
        .unwrap()
        .with_model_dataset_binding(self.binding.clone())
        .unwrap();
        if account_bridge_enabled {
            dir.with_account_bridge_enabled().unwrap()
        } else {
            dir
        }
    }

    fn context(&self) -> PostgresAgentContextSource {
        PostgresAgentContextSource::new(
            self.pool.clone(),
            DeploymentId::new(DEP),
            TenantId::new(TENANT),
            Some(32),
        )
        .unwrap()
        .with_components(self.components.clone())
        .with_model_dataset_binding(self.binding.clone())
        .unwrap()
    }

    fn provider(
        &self,
        transport: Arc<dyn AccountBridgeRuntimeTransport>,
        run_deadline: Option<Duration>,
        stall_timeout: Option<Duration>,
    ) -> PostgresAccountBridgeProvider {
        PostgresAccountBridgeProvider::new(
            self.pool.clone(),
            DeploymentId::new(DEP),
            TenantId::new(TENANT),
            self.store.clone(),
            transport,
            run_deadline,
            stall_timeout,
            self.gate.clone(),
        )
        .unwrap()
        .with_model_dataset_binding(self.binding.clone())
        .unwrap()
    }

    fn tool_gateway(&self) -> Arc<dyn AgentToolInvoker> {
        let application: Arc<dyn ApplicationService> = Arc::new(
            OpenMyBotApplication::new(ChannelRepo::new(self.pool.clone()))
                .with_component_administration(self.components.clone()),
        );
        Arc::new(AuthorizedAgentToolGateway::with_sequence(
            application,
            Arc::new(PostgresAgentAuthorizationSource::new(
                self.pool.clone(),
                DeploymentId::new(DEP),
                TenantId::new(TENANT),
                false,
            )),
            Arc::new(PostgresAgentToolSequence::new(self.pool.clone())),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    async fn begin_ab_run(
        &self,
        directory: &PostgresThreadDirectory,
        run_id: &str,
        thread_id: ThreadId,
        conn_id: Uuid,
        conn_rev: i64,
        model: &str,
        cat_rev: i64,
        prompt: &str,
    ) -> (BeginThreadRunV2, RunExecutionLease, ProviderRequest) {
        let cmd = v2_cmd(
            run_id,
            thread_id.clone(),
            ThreadRunAnchor::DirectBot,
            ab_selection(conn_id, conn_rev, model, cat_rev),
            prompt,
        );
        begin_thread_run_v2(
            directory,
            &NoArtifactAdministration,
            &actor_auth(7),
            cmd.clone(),
        )
        .await
        .unwrap();
        let lease = lease_of(&cmd.run_id, &thread_id);
        let req = self.context().load(&lease).await.unwrap();
        (cmd, lease, req)
    }
}

struct RunningAbAgent {
    agent: BuiltInAgentRuntime,
    relay: RunRelay,
    legacy: Arc<NoFallback>,
}

impl RunningAbAgent {
    fn start(
        f: &AbFixture,
        ab_provider: Arc<dyn ProviderAdapter>,
        tools: Arc<dyn AgentToolInvoker>,
        retry_config: RetryingProviderConfig,
    ) -> Self {
        let runtime: Arc<dyn openmybot_application::RunRuntime> = Arc::new(
            PostgresRunRuntime::new(
                f.pool.clone(),
                OWNER.into(),
                time::Duration::seconds(180),
                DEFAULT_DISPATCH_CLAIM_DURATION,
                RecoveryReadGate::outside_recovery_domain(
                    &f.pool,
                    &DeploymentId::new("outside"),
                    &TenantId::new("outside"),
                ),
            )
            .unwrap(),
        );
        let legacy = Arc::new(NoFallback::default());
        let router = ProviderRouter::new(legacy.clone(), None).with_account_bridge(ab_provider);
        let retrying = RetryingProvider::new(Arc::new(router), retry_config).unwrap();
        let agent = BuiltInAgentRuntime::start(
            runtime.clone(),
            Arc::new(f.context()),
            Arc::new(retrying),
            tools,
            Arc::new(PostgresAgentAudit::new(f.pool.clone(), vec![0x72; 32]).unwrap()),
            BuiltInAgentConfig {
                queue_capacity: 8,
                max_concurrency: 2,
                max_tool_concurrency: 1,
                lease_renew_interval: Duration::from_secs(60),
                run_deadline: Some(Duration::from_secs(30)),
            },
        )
        .unwrap();
        let relay = RunRelay::start_with_database(runtime, agent.consumer(), f.config.clone());
        Self {
            agent,
            relay,
            legacy,
        }
    }

    async fn stop(self) {
        self.relay.stop().await;
        self.agent.stop().await;
        assert_eq!(self.legacy.0.load(Ordering::SeqCst), 0);
    }
}

async fn wait_run_terminal(pool: &pool::DatabasePool, run_id: &RunId) -> (String, Option<String>) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let c = pool.get().await.unwrap();
        let row = c
            .query_one(
                "SELECT status, error_code FROM public.runs WHERE run_id = $1",
                &[&run_id.as_str()],
            )
            .await
            .unwrap();
        let status: String = row.get(0);
        if status != "running" {
            let count: i64 = c
                .query_one(
                    "SELECT count(*) FROM public.run_events WHERE run_id = $1 AND terminal",
                    &[&run_id.as_str()],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(count, 1);
            return (status, row.get(1));
        }
        assert!(tokio::time::Instant::now() < deadline, "run timed out");
        drop(c);
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

async fn collect_events(mut session: Box<dyn ProviderSession>) -> Vec<ProviderEvent> {
    let mut out = Vec::new();
    while let Some(ev) = session.next_event().await.unwrap() {
        out.push(ev);
    }
    out
}

fn expect_start_err(
    result: Result<Box<dyn ProviderSession>, ProviderPortError>,
) -> ProviderPortError {
    match result {
        Ok(_) => panic!("expected ProviderPortError, got Ok(ProviderSession)"),
        Err(err) => err,
    }
}

// --- Deterministic in-memory AccountBridgeRuntimeTransport ---

enum MockStreamStep {
    Frame(AccountBridgeInferFrame),
    Err(AccountBridgeTransportError),
    Eof,
    Wait(Arc<Notify>),
}

struct MockInferStream {
    steps: VecDeque<MockStreamStep>,
}

#[async_trait]
impl AccountBridgeInferFrameStream for MockInferStream {
    async fn next_frame(
        &mut self,
    ) -> Result<Option<AccountBridgeInferFrame>, AccountBridgeTransportError> {
        loop {
            match self.steps.pop_front() {
                Some(MockStreamStep::Frame(frame)) => return Ok(Some(frame)),
                Some(MockStreamStep::Err(err)) => return Err(err),
                Some(MockStreamStep::Eof) | None => return Ok(None),
                Some(MockStreamStep::Wait(notify)) => {
                    notify.notified().await;
                }
            }
        }
    }
}

enum MockInferPlan {
    Err(AccountBridgeTransportError),
    Stream {
        generation: u64,
        request_id: String,
        steps: Vec<MockStreamStep>,
        on_start: Option<Arc<Notify>>,
    },
}

struct RecordedInferCall {
    connection_id: Uuid,
    connector: AccountBridgeConnector,
    credential_generation: u64,
    token_json: Value,
    body: Map<String, Value>,
}

struct RecordedRefreshCall {
    connection_id: Uuid,
    connector: AccountBridgeConnector,
    credential_generation: u64,
    token_json: Value,
}

#[derive(Default)]
struct MockBridgeTransport {
    refresh_plans:
        Mutex<VecDeque<Result<(u64, AccountBridgeRefreshReply), AccountBridgeTransportError>>>,
    infer_plans: Mutex<VecDeque<MockInferPlan>>,
    refresh_calls: Mutex<Vec<RecordedRefreshCall>>,
    infer_calls: Mutex<Vec<RecordedInferCall>>,
    cancel_calls: Mutex<Vec<String>>,
    cancel_notify: Arc<Notify>,
}

impl MockBridgeTransport {
    fn push_refresh(
        &self,
        plan: Result<(u64, AccountBridgeRefreshReply), AccountBridgeTransportError>,
    ) {
        self.refresh_plans.lock().unwrap().push_back(plan);
    }

    fn push_infer(&self, plan: MockInferPlan) {
        self.infer_plans.lock().unwrap().push_back(plan);
    }

    fn infer_count(&self) -> usize {
        self.infer_calls.lock().unwrap().len()
    }

    fn refresh_count(&self) -> usize {
        self.refresh_calls.lock().unwrap().len()
    }

    fn cancelled_ids(&self) -> Vec<String> {
        self.cancel_calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl AccountBridgeRuntimeTransport for MockBridgeTransport {
    async fn refresh(
        &self,
        connection_id: Uuid,
        connector: AccountBridgeConnector,
        credential_generation: u64,
        current_token_set: &SecretBytes,
    ) -> Result<(u64, AccountBridgeRefreshReply), AccountBridgeTransportError> {
        let token_json: Value = serde_json::from_slice(current_token_set.expose()).unwrap();
        self.refresh_calls
            .lock()
            .unwrap()
            .push(RecordedRefreshCall {
                connection_id,
                connector,
                credential_generation,
                token_json,
            });
        self.refresh_plans
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected refresh call in MockBridgeTransport")
    }

    async fn infer_stream(
        &self,
        connection_id: Uuid,
        connector: AccountBridgeConnector,
        credential_generation: u64,
        token_set: &SecretBytes,
        body: Map<String, Value>,
    ) -> Result<(u64, String, Box<dyn AccountBridgeInferFrameStream>), AccountBridgeTransportError>
    {
        let token_json: Value = serde_json::from_slice(token_set.expose()).unwrap();
        self.infer_calls.lock().unwrap().push(RecordedInferCall {
            connection_id,
            connector,
            credential_generation,
            token_json,
            body,
        });
        let plan = self
            .infer_plans
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected infer_stream call in MockBridgeTransport");
        match plan {
            MockInferPlan::Err(err) => Err(err),
            MockInferPlan::Stream {
                generation,
                request_id,
                steps,
                on_start,
            } => {
                if let Some(notify) = on_start {
                    notify.notify_waiters();
                }
                Ok((
                    generation,
                    request_id,
                    Box::new(MockInferStream {
                        steps: steps.into(),
                    }),
                ))
            }
        }
    }

    async fn send_cancel(
        &self,
        target_request_id: &str,
    ) -> Result<bool, AccountBridgeTransportError> {
        self.cancel_calls
            .lock()
            .unwrap()
            .push(target_request_id.to_owned());
        self.cancel_notify.notify_waiters();
        Ok(true)
    }
}

fn ev_obj(value: Value) -> AccountBridgeInferFrame {
    AccountBridgeInferFrame::Event(value.as_object().unwrap().clone())
}

fn text_stream_steps(
    msg_id: &str,
    text: &str,
    sse_in: u64,
    sse_out: u64,
    end_usage: AccountBridgeInferUsage,
) -> Vec<MockStreamStep> {
    vec![
        MockStreamStep::Frame(ev_obj(json!({
            "type": "message_start",
            "message": {
                "id": msg_id,
                "type": "message",
                "role": "assistant",
                "content": [],
                "usage": { "input_tokens": sse_in, "output_tokens": 1 }
            }
        }))),
        MockStreamStep::Frame(ev_obj(json!({
            "type": "content_block_start",
            "index": 0,
            "content_block": { "type": "text", "text": "" }
        }))),
        MockStreamStep::Frame(ev_obj(json!({
            "type": "content_block_delta",
            "index": 0,
            "delta": { "type": "text_delta", "text": text }
        }))),
        MockStreamStep::Frame(ev_obj(json!({
            "type": "content_block_stop",
            "index": 0
        }))),
        MockStreamStep::Frame(ev_obj(json!({
            "type": "message_delta",
            "delta": { "stop_reason": "end_turn", "stop_sequence": null },
            "usage": { "output_tokens": sse_out }
        }))),
        MockStreamStep::Frame(ev_obj(json!({ "type": "message_stop" }))),
        MockStreamStep::Frame(AccountBridgeInferFrame::Completed(end_usage)),
    ]
}

fn tool_call_stream_steps(msg_id: &str, call_id: &str) -> Vec<MockStreamStep> {
    let args = json!({
        "title": "Bridge Ready",
        "body": "Tool executed through Account Bridge",
        "tone": "positive"
    })
    .to_string();
    vec![
        MockStreamStep::Frame(ev_obj(json!({
            "type": "message_start",
            "message": {
                "id": msg_id,
                "type": "message",
                "role": "assistant",
                "content": [],
                "usage": { "input_tokens": 15, "output_tokens": 1 }
            }
        }))),
        MockStreamStep::Frame(ev_obj(json!({
            "type": "content_block_start",
            "index": 0,
            "content_block": {
                "type": "tool_use",
                "id": call_id,
                "name": "showNotice",
                "input": {}
            }
        }))),
        MockStreamStep::Frame(ev_obj(json!({
            "type": "content_block_delta",
            "index": 0,
            "delta": { "type": "input_json_delta", "partial_json": args }
        }))),
        MockStreamStep::Frame(ev_obj(json!({
            "type": "content_block_stop",
            "index": 0
        }))),
        MockStreamStep::Frame(ev_obj(json!({
            "type": "message_delta",
            "delta": { "stop_reason": "tool_use", "stop_sequence": null },
            "usage": { "output_tokens": 9 }
        }))),
        MockStreamStep::Frame(ev_obj(json!({ "type": "message_stop" }))),
        MockStreamStep::Frame(AccountBridgeInferFrame::Completed(
            AccountBridgeInferUsage {
                input_tokens: 15,
                output_tokens: 9,
                cache_read_input_tokens: 0,
                cache_creation_input_tokens: 0,
            },
        )),
    ]
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17.11; explicit include-ignored only"]
async fn account_bridge_v2_accept_four_entrypoints_isolation_unpriced_and_context_projection() {
    let admin = harness::admin_config("ab_v2_accept");
    harness::with_temp_database(&admin, "abv2accept", |config| async move {
        let f = AbFixture::new(config).await;
        let (codex_id, codex_rev) = f
            .seed_ready_connection(
                &actor_auth(7),
                AccountBridgeConnector::Openai,
                "Codex Bridge",
                "acct-codex-1",
                "tok-codex-1",
                FUTURE_EXPIRES_AT,
                &[("gpt-5-codex", "GPT-5 Codex"), ("gpt-5-mini", "GPT-5 Mini")],
            )
            .await;
        let (claude_id, claude_rev) = f
            .seed_ready_connection(
                &actor_auth(7),
                AccountBridgeConnector::Anthropic,
                "Claude Bridge",
                "acct-claude-1",
                "tok-claude-1",
                FUTURE_EXPIRES_AT,
                &[("claude-opus-4", "Claude Opus 4")],
            )
            .await;

        let server_dir = f.directory(false);
        let desktop_dir = f.directory(true);
        let sel_codex = ab_selection(codex_id, codex_rev, "gpt-5-codex", 1);
        let sel_claude = ab_selection(claude_id, claude_rev, "claude-opus-4", 1);

        // 1) Server/disabled directory rejects all v2 AccountBridge entrypoints with zero residual rows.
        let disabled_cmd = v2_cmd(
            "ab-server-denied",
            mint_thread(1),
            ThreadRunAnchor::DirectBot,
            sel_codex.clone(),
            "Denied on Server",
        );
        assert_eq!(
            begin_thread_run_v2(
                &server_dir,
                &NoArtifactAdministration,
                &actor_auth(7),
                disabled_cmd.clone(),
            )
            .await,
            Err(AppError::MalformedPayload {
                field: "model_selection"
            })
        );
        assert_eq!(
            submit_thread_input(
                &server_dir,
                &NoArtifactAdministration,
                &actor_auth(7),
                disabled_cmd.clone(),
            )
            .await,
            Err(AppError::MalformedPayload {
                field: "model_selection"
            })
        );
        assert!(matches!(
            server_dir
                .observe_begin_replay_v2(BeginThreadRunV2Request {
                    deployment: DeploymentId::new(DEP),
                    tenant: TenantId::new(TENANT),
                    actor: ActorId::new(ACTOR),
                    auth_generation: AuthGeneration::new(7),
                    command: disabled_cmd,
                })
                .await,
            Err(ThreadDirectoryError::InvalidInput {
                field: "model_selection"
            })
        ));
        {
            let c = f.pool.get().await.unwrap();
            let runs: i64 = c
                .query_one("SELECT count(*) FROM public.runs", &[])
                .await
                .unwrap()
                .get(0);
            let snaps: i64 = c
                .query_one(
                    "SELECT count(*) FROM openbot_internal.run_model_selection_v2_snapshots",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            let pending: i64 = c
                .query_one(
                    "SELECT count(*) FROM openbot_internal.thread_pending_inputs",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!((runs, snaps, pending), (0, 0, 0));
        }

        // 2) Entrypoint #1: begin_thread_run_v2 (DirectBot) + 22-column snapshot readback + Context projection.
        let direct_thread = mint_thread(10);
        let direct_cmd = v2_cmd(
            "ab-run-direct",
            direct_thread.clone(),
            ThreadRunAnchor::DirectBot,
            sel_codex.clone(),
            "Run via Codex Account Bridge",
        );
        let started = begin_thread_run_v2(
            &desktop_dir,
            &NoArtifactAdministration,
            &actor_auth(7),
            direct_cmd.clone(),
        )
        .await
        .unwrap();
        assert!(!started.replayed);

        {
            let c = f.pool.get().await.unwrap();
            let row = c
                .query_one(
                    "SELECT * FROM openbot_internal.run_model_selection_v2_snapshots WHERE run_id=$1",
                    &[&"ab-run-direct"],
                )
                .await
                .unwrap();
            let snap = run_model_selection_v2_snapshots::Row::try_from(&row).unwrap();
            assert_eq!(snap.run_id, "ab-run-direct");
            assert_eq!(snap.deployment_id, DEP);
            assert_eq!(snap.tenant_id, TENANT);
            assert_eq!(snap.owner_user_id, ACTOR);
            assert_eq!(snap.auth_generation, 7);
            assert_eq!(snap.connection_id, codex_id);
            assert_eq!(snap.connection_revision, codex_rev);
            assert_eq!(snap.secret_id, None);
            assert_eq!(snap.account_subject.as_deref(), Some("acct-codex-1"));
            assert_eq!(snap.protocol, "anthropic_messages");
            assert_eq!(snap.endpoint, "openai");
            assert_eq!(snap.model, "gpt-5-codex");
            assert_eq!(snap.snapshot_schema, 2);
            assert_eq!(snap.source, "account_bridge");
            assert_eq!(snap.model_id, format!("account_bridge:{codex_id}:gpt-5-codex"));
            assert_eq!(snap.catalog_revision, 1);
            assert_eq!(snap.dataset_id, f.registry.binding().dataset_id());
            assert_eq!(snap.credential_policy, "account_bridge_strict_token_v1");
        }

        let projected = f
            .context()
            .load(&lease_of(&direct_cmd.run_id, &direct_thread))
            .await
            .unwrap();
        assert!(projected.rate_card.is_none());
        assert!(projected.cost_cap.is_none());
        let ProviderRoute::AccountBridgeModel(binding) = projected.route else {
            panic!("expected ProviderRoute::AccountBridgeModel");
        };
        assert_eq!(binding.connection_id(), codex_id.to_string());
        assert_eq!(binding.connection_revision(), codex_rev);
        assert_eq!(binding.connector(), AccountBridgeConnector::Openai);
        assert_eq!(binding.account_subject(), "acct-codex-1");
        assert_eq!(binding.model(), "gpt-5-codex");

        // 3) Entrypoint #2: begin_thread_run_v2 (Channel anchor) + exact idempotent replay + conflict.
        let ch_thread = mint_thread(11);
        let ch_cmd = v2_cmd(
            "ab-run-channel",
            ch_thread.clone(),
            ThreadRunAnchor::Channel {
                channel_id: ChannelId::new("channel"),
            },
            sel_claude.clone(),
            "Run via Claude Account Bridge on channel",
        );
        let ch_started = begin_thread_run_v2(
            &desktop_dir,
            &NoArtifactAdministration,
            &actor_auth(7),
            ch_cmd.clone(),
        )
        .await
        .unwrap();
        assert!(!ch_started.replayed);

        let replayed = begin_thread_run_v2(
            &desktop_dir,
            &NoArtifactAdministration,
            &actor_auth(7),
            ch_cmd.clone(),
        )
        .await
        .unwrap();
        assert!(replayed.replayed);
        assert_eq!(replayed.run_id, ch_started.run_id);

        let mut differing = ch_cmd.clone();
        differing.model_selection = sel_codex.clone();
        let conflict = begin_thread_run_v2(
            &desktop_dir,
            &NoArtifactAdministration,
            &actor_auth(7),
            differing,
        )
        .await
        .unwrap_err();
        assert_eq!(conflict.http_status(), 409);

        // 4) Entrypoint #3: begin_thread_run_with_artifacts_v2 direct port call + replay.
        let art_thread = mint_thread(12);
        let art_cmd = v2_cmd(
            "ab-run-artifacts-v2",
            art_thread.clone(),
            ThreadRunAnchor::DirectBot,
            sel_codex.clone(),
            "Artifacts v2 path",
        );
        let art_req = BeginThreadRunV2Request {
            deployment: DeploymentId::new(DEP),
            tenant: TenantId::new(TENANT),
            actor: ActorId::new(ACTOR),
            auth_generation: AuthGeneration::new(7),
            command: art_cmd.clone(),
        };
        let art_started = desktop_dir
            .begin_thread_run_with_artifacts_v2(art_req.clone(), Vec::new())
            .await
            .unwrap();
        assert!(!art_started.replayed);
        let art_replayed = desktop_dir
            .begin_thread_run_with_artifacts_v2(art_req, Vec::new())
            .await
            .unwrap();
        assert!(art_replayed.replayed);

        // 5) Entrypoint #4: submit_thread_input (enqueue_pending_input_v2) onto busy direct_thread
        //    switching connector from Codex -> Claude, then promote on completion (same-thread isolation!).
        let queued_cmd = v2_cmd(
            "ab-run-queued-claude",
            direct_thread.clone(),
            ThreadRunAnchor::DirectBot,
            sel_claude.clone(),
            "Queued follow-up switching to Claude Bridge",
        );
        let queued_outcome = submit_thread_input(
            &desktop_dir,
            &NoArtifactAdministration,
            &actor_auth(7),
            queued_cmd.clone(),
        )
        .await
        .unwrap();
        assert!(matches!(queued_outcome, ThreadInputOutcome::Queued { .. }));

        // Execute direct_thread's first run + promoted queued run (plus the channel & artifacts runs)
        // end-to-end via BuiltInAgentRuntime to prove pending-input auto-promotion creates an
        // independent Claude snapshot while switching connector from OpenAI -> Anthropic!
        let transport = Arc::new(MockBridgeTransport::default());
        for (req_id, msg_id, reply_text) in [
            ("req-e2e-1", "msg-e2e-1", "reply 1"),
            ("req-e2e-2", "msg-e2e-2", "reply 2"),
            ("req-e2e-3", "msg-e2e-3", "reply 3"),
            ("req-e2e-4", "msg-e2e-4", "reply 4"),
        ] {
            transport.push_infer(MockInferPlan::Stream {
                generation: 1,
                request_id: req_id.into(),
                steps: text_stream_steps(
                    msg_id,
                    reply_text,
                    10,
                    4,
                    AccountBridgeInferUsage {
                        input_tokens: 10,
                        output_tokens: 4,
                        cache_read_input_tokens: 0,
                        cache_creation_input_tokens: 0,
                    },
                ),
                on_start: None,
            });
        }
        let provider = Arc::new(f.provider(
            transport.clone(),
            Some(Duration::from_secs(30)),
            Some(Duration::from_secs(5)),
        ));
        let running = RunningAbAgent::start(
            &f,
            provider,
            Arc::new(NoAgentToolInvoker),
            fast_retry(0),
        );
        for run_id in [&direct_cmd.run_id, &ch_cmd.run_id, &art_cmd.run_id] {
            assert_eq!(wait_run_terminal(&f.pool, run_id).await.0, "completed");
        }
        // Wake pending-input dispatcher after direct_thread becomes idle to promote queued Claude run!
        let dispatcher = PendingInputDispatcher::new(
            Arc::new(f.directory(true)),
            Arc::new(NoArtifactAdministration),
        );
        dispatcher.wake(&direct_thread).await.unwrap();
        assert_eq!(
            wait_run_terminal(&f.pool, &queued_cmd.run_id).await.0,
            "completed"
        );
        running.stop().await;

        {
            let calls = transport.infer_calls.lock().unwrap();
            assert_eq!(calls.len(), 4);
            let codex_calls = calls
                .iter()
                .filter(|c| {
                    c.connector == AccountBridgeConnector::Openai
                        && c.body["model"] == "gpt-5-codex"
                })
                .count();
            let claude_calls = calls
                .iter()
                .filter(|c| {
                    c.connector == AccountBridgeConnector::Anthropic
                        && c.body["model"] == "claude-opus-4"
                })
                .count();
            assert_eq!((codex_calls, claude_calls), (2, 2));
        }
        // Verify promoted queued run persisted an independent Anthropic snapshot on the same thread!
        {
            let c = f.pool.get().await.unwrap();
            let qrow = c
                .query_one(
                    "SELECT endpoint, model, connection_id FROM openbot_internal.run_model_selection_v2_snapshots WHERE run_id=$1",
                    &[&"ab-run-queued-claude"],
                )
                .await
                .unwrap();
            assert_eq!(qrow.get::<_, String>("endpoint"), "anthropic");
            assert_eq!(qrow.get::<_, String>("model"), "claude-opus-4");
            assert_eq!(qrow.get::<_, Uuid>("connection_id"), claude_id);
        }

        // 6) Cost cap rejects AccountBridge v2 accept with `account_bridge_unpriced` (zero residual rows).
        let budgets = PostgresRunCostBudgetAdministration::new(f.pool.clone());
        budgets
            .replace(
                &actor_auth(7),
                Some(RunCostCap::new("USD".into(), 5_000).unwrap()),
            )
            .await
            .unwrap();
        assert_eq!(
            begin_thread_run_v2(
                &desktop_dir,
                &NoArtifactAdministration,
                &actor_auth(7),
                v2_cmd(
                    "ab-cost-cap-denied",
                    mint_thread(20),
                    ThreadRunAnchor::DirectBot,
                    sel_codex.clone(),
                    "Should fail unpriced",
                ),
            )
            .await,
            Err(AppError::MalformedPayload {
                field: "account_bridge_unpriced"
            })
        );
        budgets.replace(&actor_auth(7), None).await.unwrap();

        // 7) Negative accept guards: wrong owner, stale revisions, retired catalog, non-ready states.
        assert_eq!(
            begin_thread_run_v2(
                &desktop_dir,
                &NoArtifactAdministration,
                &other_auth(1),
                v2_cmd(
                    "ab-other-owner-denied",
                    mint_thread(21),
                    ThreadRunAnchor::DirectBot,
                    sel_codex.clone(),
                    "Cross-owner denied",
                ),
            )
            .await
            .unwrap_err()
            .http_status(),
            404
        );
        assert_eq!(
            begin_thread_run_v2(
                &desktop_dir,
                &NoArtifactAdministration,
                &actor_auth(7),
                v2_cmd(
                    "ab-wrong-conn-rev",
                    mint_thread(22),
                    ThreadRunAnchor::DirectBot,
                    ab_selection(codex_id, codex_rev + 1, "gpt-5-codex", 1),
                    "Wrong conn rev",
                ),
            )
            .await
            .unwrap_err()
            .http_status(),
            409
        );
        assert_eq!(
            begin_thread_run_v2(
                &desktop_dir,
                &NoArtifactAdministration,
                &actor_auth(7),
                v2_cmd(
                    "ab-wrong-cat-rev",
                    mint_thread(23),
                    ThreadRunAnchor::DirectBot,
                    ab_selection(codex_id, codex_rev, "gpt-5-codex", 2),
                    "Wrong cat rev",
                ),
            )
            .await
            .unwrap_err()
            .http_status(),
            409
        );

        // Retire `gpt-5-mini` via catalog refresh and verify retired model rejected.
        f.store
            .refresh_model_catalog(
                &actor_auth(7),
                codex_id,
                codex_rev,
                None,
                &[AccountBridgeCatalogInput {
                    model: "gpt-5-codex".into(),
                    name: "GPT-5 Codex".into(),
                }],
                &CancellationToken::new(),
                tokio::time::Instant::now() + Duration::from_secs(30),
            )
            .await
            .unwrap();
        assert_eq!(
            begin_thread_run_v2(
                &desktop_dir,
                &NoArtifactAdministration,
                &actor_auth(7),
                v2_cmd(
                    "ab-retired-model",
                    mint_thread(24),
                    ThreadRunAnchor::DirectBot,
                    ab_selection(codex_id, codex_rev, "gpt-5-mini", 2),
                    "Retired model",
                ),
            )
            .await
            .unwrap_err()
            .http_status(),
            404
        );

        // Non-ready connection states (`rotation_pending` via real begin_refresh, `auth_required`) rejected.
        {
            let (refresh_sess, _) = f
                .store
                .begin_refresh(
                    &actor_auth(7),
                    codex_id,
                    codex_rev,
                    &CancellationToken::new(),
                    tokio::time::Instant::now() + Duration::from_secs(10),
                )
                .await
                .unwrap();
            drop(refresh_sess);
            assert_eq!(
                begin_thread_run_v2(
                    &desktop_dir,
                    &NoArtifactAdministration,
                    &actor_auth(7),
                    v2_cmd(
                        "ab-nonready-rotation_pending",
                        mint_thread(25),
                        ThreadRunAnchor::DirectBot,
                        sel_codex.clone(),
                        "Non-ready denied",
                    ),
                )
                .await
                .unwrap_err()
                .http_status(),
                404
            );
            let c = f.pool.get().await.unwrap();
            c.execute(
                "UPDATE public.account_bridge_connections
                 SET state='auth_required', current_secret_id=NULL, pending_operation_id=NULL
                 WHERE id=$1",
                &[&codex_id],
            )
            .await
            .unwrap();
            drop(c);
            assert_eq!(
                begin_thread_run_v2(
                    &desktop_dir,
                    &NoArtifactAdministration,
                    &actor_auth(7),
                    v2_cmd(
                        "ab-nonready-auth_required",
                        mint_thread(26),
                        ThreadRunAnchor::DirectBot,
                        sel_codex.clone(),
                        "Non-ready denied",
                    ),
                )
                .await
                .unwrap_err()
                .http_status(),
                404
            );
        }

        // Verify none of the rejected runs created any rows.
        {
            let c = f.pool.get().await.unwrap();
            let bad_runs: i64 = c
                .query_one(
                    "SELECT count(*) FROM public.runs
                     WHERE run_id NOT IN ('ab-run-direct','ab-run-channel','ab-run-artifacts-v2','ab-run-queued-claude')",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(bad_runs, 0);
        }
        Ok(())
    })
    .await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17.11; explicit include-ignored only"]
async fn account_bridge_provider_per_start_pg_recheck_drift_auth_generation_and_pre_stdin_invalid_frame()
 {
    let admin = harness::admin_config("ab_per_start");
    harness::with_temp_database(&admin, "abperstart", |config| async move {
        let f = AbFixture::new(config).await;
        let (conn_id, conn_rev) = f
            .seed_ready_connection(
                &actor_auth(7),
                AccountBridgeConnector::Anthropic,
                "Claude Guard",
                "acct-guard-1",
                "tok-guard-1",
                FUTURE_EXPIRES_AT,
                &[("claude-sonnet-4", "Claude Sonnet 4")],
            )
            .await;

        let dir = f.directory(true);
        let (_, _, req_base) = f
            .begin_ab_run(
                &dir,
                "ab-guard-run",
                mint_thread(100),
                conn_id,
                conn_rev,
                "claude-sonnet-4",
                1,
                "Check all start guards",
            )
            .await;

        // 0) ProviderRouter without account_bridge fails closed.
        let unmounted_router = ProviderRouter::new(Arc::new(NoFallback::default()), None);
        assert_eq!(
            expect_start_err(unmounted_router.start(req_base.clone()).await),
            ProviderPortError::InvalidRequest {
                field: "account_bridge_unavailable"
            }
        );

        let transport = Arc::new(MockBridgeTransport::default());
        let provider = Arc::new(f.provider(
            transport.clone(),
            None,
            None, // G4: None/None symmetric assembly must succeed!
        ));
        let retrying = RetryingProvider::new(provider.clone(), fast_retry(2)).unwrap();

        // 1) Step (i): Cost cap injected on runs row precedes binding/credential -> account_bridge_unpriced.
        {
            let c = f.pool.get().await.unwrap();
            c.execute(
                "UPDATE public.runs SET budget_cost_currency='USD', budget_max_cost_micro_units=1000 WHERE run_id='ab-guard-run'",
                &[],
            )
            .await
            .unwrap();
        }
        assert_eq!(
            expect_start_err(retrying.start(req_base.clone()).await),
            ProviderPortError::InvalidRequest {
                field: "account_bridge_unpriced"
            }
        );
        {
            let c = f.pool.get().await.unwrap();
            c.execute(
                "UPDATE public.runs SET budget_cost_currency=NULL, budget_max_cost_micro_units=NULL WHERE run_id='ab-guard-run'",
                &[],
            )
            .await
            .unwrap();
        }

        // 2) Step (ii): Connection revision drift / disabled / catalog retired -> account_bridge_binding (0 transport calls).
        {
            let c = f.pool.get().await.unwrap();
            c.execute(
                "UPDATE public.account_bridge_connections SET enabled=false WHERE id=$1",
                &[&conn_id],
            )
            .await
            .unwrap();
        }
        assert_eq!(
            expect_start_err(retrying.start(req_base.clone()).await),
            ProviderPortError::InvalidRequest {
                field: "account_bridge_binding"
            }
        );
        {
            let c = f.pool.get().await.unwrap();
            c.execute(
                "UPDATE public.account_bridge_connections SET enabled=true WHERE id=$1",
                &[&conn_id],
            )
            .await
            .unwrap();
            c.execute(
                "UPDATE public.account_bridge_model_catalogs SET retired=true WHERE connection_id=$1",
                &[&conn_id],
            )
            .await
            .unwrap();
        }
        assert_eq!(
            expect_start_err(retrying.start(req_base.clone()).await),
            ProviderPortError::InvalidRequest {
                field: "account_bridge_binding"
            }
        );
        {
            let c = f.pool.get().await.unwrap();
            c.execute(
                "UPDATE public.account_bridge_model_catalogs SET retired=false WHERE connection_id=$1",
                &[&conn_id],
            )
            .await
            .unwrap();
        }

        // 3) Step (ii): Closed thread history on a separate thread rejected with account_bridge_binding.
        let closed_thread = mint_thread(101);
        let (_, _, req_closed) = f
            .begin_ab_run(
                &dir,
                "ab-guard-closed-run",
                closed_thread.clone(),
                conn_id,
                conn_rev,
                "claude-sonnet-4",
                1,
                "Check closed thread history guard",
            )
            .await;
        {
            let mut c = f.pool.get().await.unwrap();
            let tx = c.transaction().await.unwrap();
            let op_id = Uuid::now_v7().to_string();
            let req_id = Uuid::now_v7().to_string();
            let closed_at: time::OffsetDateTime = tx
                .query_one("SELECT clock_timestamp()", &[])
                .await
                .unwrap()
                .get(0);
            tx.execute(
                "INSERT INTO openbot_internal.thread_history_clear_intents
                 (deployment_id, tenant_id, thread_id, intent_schema, intent_kind, operation_id,
                  request_id, actor_id, auth_generation, anchor_kind, anchor_id, thread_created_at,
                  recorded_at)
                 SELECT deployment_id, tenant_id, thread_id, 1, 'stop_clear', $2, $3, $4, 7,
                        anchor_kind, anchor_id, thread_created_at, $5
                 FROM openbot_internal.thread_history_heads WHERE thread_id=$1",
                &[&closed_thread.as_str(), &op_id, &req_id, &ACTOR, &closed_at],
            )
            .await
            .unwrap();
            tx.execute(
                "UPDATE openbot_internal.thread_history_heads
                 SET phase='closed', closure_operation_id=$2, closure_request_id=$3,
                     closure_actor_id=$4, closure_auth_generation=7, closed_at=$5
                 WHERE thread_id=$1",
                &[&closed_thread.as_str(), &op_id, &req_id, &ACTOR, &closed_at],
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }
        assert_eq!(
            expect_start_err(retrying.start(req_closed).await),
            ProviderPortError::InvalidRequest {
                field: "account_bridge_binding"
            }
        );

        // 4) Step (iii): auth_required -> non-retryable account_bridge_credential.
        let orig_secret_id: Uuid = {
            let c = f.pool.get().await.unwrap();
            let sid: Uuid = c
                .query_one(
                    "SELECT current_secret_id FROM public.account_bridge_connections WHERE id=$1",
                    &[&conn_id],
                )
                .await
                .unwrap()
                .get(0);
            c.execute(
                "UPDATE public.account_bridge_connections
                 SET state='auth_required', current_secret_id=NULL, pending_operation_id=NULL
                 WHERE id=$1",
                &[&conn_id],
            )
            .await
            .unwrap();
            sid
        };
        assert_eq!(
            expect_start_err(retrying.start(req_base.clone()).await),
            ProviderPortError::InvalidRequest {
                field: "account_bridge_credential"
            }
        );

        // 5) FIX-090-1 / Step (iii) vs (iv): enter genuine `rotation_pending` via begin_refresh,
        //    bump actor auth_generation -> MUST return non-retryable account_bridge_credential (NOT Unavailable)!
        {
            let c = f.pool.get().await.unwrap();
            c.execute(
                "UPDATE public.account_bridge_connections
                 SET state='ready', current_secret_id=$2, pending_operation_id=NULL
                 WHERE id=$1",
                &[&conn_id, &orig_secret_id],
            )
            .await
            .unwrap();
        }
        {
            let (rot_sess, _) = f
                .store
                .begin_refresh(
                    &actor_auth(7),
                    conn_id,
                    conn_rev,
                    &CancellationToken::new(),
                    tokio::time::Instant::now() + Duration::from_secs(10),
                )
                .await
                .unwrap();
            drop(rot_sess);
            let c = f.pool.get().await.unwrap();
            c.execute(
                "UPDATE public.users SET auth_generation=8 WHERE id=$1",
                &[&ACTOR],
            )
            .await
            .unwrap();
        }
        assert_eq!(
            expect_start_err(retrying.start(req_base.clone()).await),
            ProviderPortError::InvalidRequest {
                field: "account_bridge_credential"
            }
        );

        // 6) Step (iv): same-generation active rotation_pending -> retryable ProviderPortError::Unavailable.
        {
            let c = f.pool.get().await.unwrap();
            c.execute(
                "UPDATE public.users SET auth_generation=7 WHERE id=$1",
                &[&ACTOR],
            )
            .await
            .unwrap();
        }
        assert_eq!(
            expect_start_err(provider.start(req_base.clone()).await),
            ProviderPortError::Unavailable
        );

        // Restore ready state; verify zero transport calls happened for all PG recheck failures above!
        {
            let c = f.pool.get().await.unwrap();
            c.execute(
                "UPDATE public.account_bridge_connections
                 SET state='ready', current_secret_id=$2, pending_operation_id=NULL
                 WHERE id=$1",
                &[&conn_id, &orig_secret_id],
            )
            .await
            .unwrap();
        }
        assert_eq!(transport.infer_count(), 0);
        assert_eq!(transport.refresh_count(), 0);

        // 7) G4: pre-stdin InvalidFrame -> InvalidRequest { field: "provider_request" } (NOT CommitUnknown, 0 retries).
        transport.push_infer(MockInferPlan::Err(AccountBridgeTransportError::InvalidFrame));
        assert_eq!(
            expect_start_err(retrying.start(req_base.clone()).await),
            ProviderPortError::InvalidRequest {
                field: "provider_request"
            }
        );
        assert_eq!(transport.infer_count(), 1);

        // 8) SourceBlocked -> InvalidRequest { field: "account_bridge_source_blocked" } (0 retries).
        transport.push_infer(MockInferPlan::Err(
            AccountBridgeTransportError::SourceBlocked,
        ));
        assert_eq!(
            expect_start_err(retrying.start(req_base.clone()).await),
            ProviderPortError::InvalidRequest {
                field: "account_bridge_source_blocked"
            }
        );
        assert_eq!(transport.infer_count(), 2);

        // 9) Mismatched dataset binding (restore/clone) rejected before transport.
        let mut wrong_req = req_base.clone();
        if let ProviderRoute::AccountBridgeModel(ref binding) = wrong_req.route {
            let fake_dataset = openmybot_application::RunModelDatasetSnapshot::new(
                "other-restored-dataset".into(),
                binding.v2_snapshot().dataset().binding_schema(),
                binding.v2_snapshot().dataset().initial_origin(),
                binding.v2_snapshot().dataset().created_at(),
            )
            .unwrap();
            let fake_snap = openmybot_application::RunModelV2Snapshot::new(
                binding.v2_snapshot().selection().clone(),
                fake_dataset,
                openmybot_application::RunModelCredentialPolicy::AccountBridgeStrictTokenV1,
            )
            .unwrap();
            let fake_binding = AccountBridgeRunBinding::from_verified_v2_snapshot(
                &lease_of(&RunId::new("ab-guard-run"), &mint_thread(100)),
                DeploymentId::new(DEP),
                TenantId::new(TENANT),
                AuthGeneration::new(7),
                fake_snap,
                binding.account_subject().to_owned(),
                binding.connector(),
                binding.model().to_owned(),
            )
            .unwrap();
            wrong_req.route = ProviderRoute::AccountBridgeModel(fake_binding);
        }
        assert_eq!(
            expect_start_err(retrying.start(wrong_req).await),
            ProviderPortError::InvalidRequest {
                field: "account_bridge_binding"
            }
        );
        assert_eq!(transport.infer_count(), 2);
        Ok(())
    })
    .await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17.11; explicit include-ignored only"]
async fn account_bridge_provider_streaming_tools_strict_refresh_cancel_crash_and_invariants() {
    let admin = harness::admin_config("ab_stream_full");
    harness::with_temp_database(&admin, "abstreamfull", |config| async move {
        let f = AbFixture::new(config).await;
        let dir = f.directory(true);

        // Connection 1: starts EXPIRED (expires_at = 1) to prove proactive strict refresh 1 -> 2.
        let (conn_id, conn_rev) = f
            .seed_ready_connection(
                &actor_auth(7),
                AccountBridgeConnector::Openai,
                "Codex Stream",
                "acct-stream-1",
                "tok-gen-1",
                1, // already expired -> proactive strict refresh!
                &[("gpt-5-codex", "GPT-5 Codex")],
            )
            .await;

        let transport = Arc::new(MockBridgeTransport::default());
        let provider = Arc::new(f.provider(
            transport.clone(),
            Some(Duration::from_secs(30)),
            Some(Duration::from_secs(5)),
        ));

        // 1) Proactive strict refresh (1 -> 2) + multi-round Tool Call (showNotice) -> Tool Result -> second start -> Completed!
        transport.push_refresh(Ok((
            1,
            AccountBridgeRefreshReply::Refreshed {
                token_set: SecretBytes::new(
                    serde_json::to_vec(&json!({
                        "accessToken": "tok-gen-2",
                        "refreshToken": "refresh-gen-2"
                    }))
                    .unwrap(),
                ),
                expires_at: FUTURE_EXPIRES_AT,
            },
        )));
        transport.push_infer(MockInferPlan::Stream {
            generation: 1,
            request_id: "req-tool-round-1".into(),
            steps: tool_call_stream_steps("msg-tool-1", "call-ab-1"),
            on_start: None,
        });
        transport.push_infer(MockInferPlan::Stream {
            generation: 1,
            request_id: "req-tool-round-2".into(),
            steps: text_stream_steps(
                "msg-tool-2",
                "Notice shown cleanly.",
                20,
                6,
                AccountBridgeInferUsage {
                    input_tokens: 24, // higher than SSE 20 -> authoritative end_usage adopted!
                    output_tokens: 8,
                    cache_read_input_tokens: 4,
                    cache_creation_input_tokens: 0,
                },
            ),
            on_start: None,
        });

        let tool_thread = mint_thread(200);
        let (tool_cmd, _, _) = f
            .begin_ab_run(
                &dir,
                "ab-run-tool-loop",
                tool_thread.clone(),
                conn_id,
                conn_rev,
                "gpt-5-codex",
                1,
                "Show a notice and confirm.",
            )
            .await;
        let running = RunningAbAgent::start(&f, provider.clone(), f.tool_gateway(), fast_retry(1));
        assert_eq!(
            wait_run_terminal(&f.pool, &tool_cmd.run_id).await,
            ("completed".into(), None)
        );
        running.stop().await;

        assert_eq!(transport.refresh_count(), 1);
        assert_eq!(transport.infer_count(), 2);
        {
            let refreshes = transport.refresh_calls.lock().unwrap();
            assert_eq!(refreshes[0].connection_id, conn_id);
            assert_eq!(refreshes[0].connector, AccountBridgeConnector::Openai);
            assert_eq!(refreshes[0].credential_generation, 1);
            assert_eq!(refreshes[0].token_json["accessToken"], "tok-gen-1");
            let infers = transport.infer_calls.lock().unwrap();
            assert_eq!(infers[0].connection_id, conn_id);
            assert_eq!(infers[0].credential_generation, 2);
            assert_eq!(infers[0].token_json["accessToken"], "tok-gen-2");
            assert_eq!(infers[1].credential_generation, 2);
            assert!(
                infers[1].body["messages"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|m| m.to_string().contains("tool_result")),
                "second round must carry tool_result"
            );
        }
        {
            let c = f.pool.get().await.unwrap();
            let gen_db: i64 = c
                .query_one(
                    "SELECT credential_generation FROM public.account_bridge_connections WHERE id=$1",
                    &[&conn_id],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(gen_db, 2);
        }

        // 2) Reactive pre-event CredentialExpired -> single strict refresh (2 -> 3) -> succeeds.
        //    Then verify a second consecutive CredentialExpired does NOT refresh twice (returns Authentication).
        let (_, _, req_reactive) = f
            .begin_ab_run(
                &dir,
                "ab-run-reactive",
                mint_thread(201),
                conn_id,
                conn_rev,
                "gpt-5-codex",
                1,
                "Reactive refresh test",
            )
            .await;
        transport.push_infer(MockInferPlan::Stream {
            generation: 1,
            request_id: "req-exp-1".into(),
            steps: vec![MockStreamStep::Frame(AccountBridgeInferFrame::Failed(
                AccountBridgeErrorCode::CredentialExpired,
            ))],
            on_start: None,
        });
        transport.push_refresh(Ok((
            1,
            AccountBridgeRefreshReply::Refreshed {
                token_set: SecretBytes::new(
                    serde_json::to_vec(&json!({
                        "accessToken": "tok-gen-3",
                        "refreshToken": "refresh-gen-3"
                    }))
                    .unwrap(),
                ),
                expires_at: FUTURE_EXPIRES_AT,
            },
        )));
        transport.push_infer(MockInferPlan::Stream {
            generation: 1,
            request_id: "req-exp-2".into(),
            steps: text_stream_steps(
                "msg-exp-ok",
                "refreshed ok",
                10,
                3,
                AccountBridgeInferUsage {
                    input_tokens: 10,
                    output_tokens: 3,
                    cache_read_input_tokens: 0,
                    cache_creation_input_tokens: 0,
                },
            ),
            on_start: None,
        });
        let events = collect_events(provider.start(req_reactive.clone()).await.unwrap()).await;
        assert!(events.iter().any(|e| matches!(
            e,
            ProviderEvent::Usage(u) if u.input_tokens == 10 && u.output_tokens == 3 && u.total_tokens == 13
        )));
        assert_eq!(events.last(), Some(&ProviderEvent::Completed));
        assert_eq!(transport.refresh_count(), 2);

        // Max-1 refresh bound: if post-refresh infer STILL fails CredentialExpired, emit Authentication with 0 extra refreshes!
        transport.push_infer(MockInferPlan::Stream {
            generation: 1,
            request_id: "req-exp-double-1".into(),
            steps: vec![MockStreamStep::Frame(AccountBridgeInferFrame::Failed(
                AccountBridgeErrorCode::CredentialExpired,
            ))],
            on_start: None,
        });
        transport.push_refresh(Ok((
            1,
            AccountBridgeRefreshReply::Refreshed {
                token_set: SecretBytes::new(
                    serde_json::to_vec(&json!({
                        "accessToken": "tok-gen-4",
                        "refreshToken": "refresh-gen-4"
                    }))
                    .unwrap(),
                ),
                expires_at: FUTURE_EXPIRES_AT,
            },
        )));
        transport.push_infer(MockInferPlan::Stream {
            generation: 1,
            request_id: "req-exp-double-2".into(),
            steps: vec![MockStreamStep::Frame(AccountBridgeInferFrame::Failed(
                AccountBridgeErrorCode::CredentialExpired,
            ))],
            on_start: None,
        });
        let events_double =
            collect_events(provider.start(req_reactive.clone()).await.unwrap()).await;
        assert_eq!(
            events_double,
            vec![ProviderEvent::Failed(ProviderFailure::Authentication)]
        );
        assert_eq!(transport.refresh_count(), 3);

        // 3) InferEnd invariants:
        // (a) Completed without message_stop -> InvalidResponse
        transport.push_infer(MockInferPlan::Stream {
            generation: 1,
            request_id: "req-no-stop".into(),
            steps: vec![
                MockStreamStep::Frame(ev_obj(json!({
                    "type": "message_start",
                    "message": {
                        "id": "msg-nostop",
                        "type": "message",
                        "role": "assistant",
                        "content": [],
                        "usage": { "input_tokens": 5, "output_tokens": 1 }
                    }
                }))),
                MockStreamStep::Frame(AccountBridgeInferFrame::Completed(
                    AccountBridgeInferUsage {
                        input_tokens: 5,
                        output_tokens: 1,
                        cache_read_input_tokens: 0,
                        cache_creation_input_tokens: 0,
                    },
                )),
            ],
            on_start: None,
        });
        let ev_nostop = collect_events(provider.start(req_reactive.clone()).await.unwrap()).await;
        assert_eq!(
            ev_nostop.last(),
            Some(&ProviderEvent::Failed(ProviderFailure::InvalidResponse))
        );

        // (b) Regressed usage on InferEnd (output_tokens 2 < SSE 5) -> InvalidResponse
        transport.push_infer(MockInferPlan::Stream {
            generation: 1,
            request_id: "req-regress".into(),
            steps: text_stream_steps(
                "msg-regress",
                "hi",
                10,
                5,
                AccountBridgeInferUsage {
                    input_tokens: 10,
                    output_tokens: 2, // regressed below SSE 5!
                    cache_read_input_tokens: 0,
                    cache_creation_input_tokens: 0,
                },
            ),
            on_start: None,
        });
        let ev_regress = collect_events(provider.start(req_reactive.clone()).await.unwrap()).await;
        assert_eq!(
            ev_regress.last(),
            Some(&ProviderEvent::Failed(ProviderFailure::InvalidResponse))
        );

        // 4) Mid-stream crash (ProcessExited after message_start) -> CommitUnknown under RetryingProvider (0 resends!).
        let before_crash = transport.infer_count();
        transport.push_infer(MockInferPlan::Stream {
            generation: 1,
            request_id: "req-mid-crash".into(),
            steps: vec![
                MockStreamStep::Frame(ev_obj(json!({
                    "type": "message_start",
                    "message": {
                        "id": "msg-crash",
                        "type": "message",
                        "role": "assistant",
                        "content": [],
                        "usage": { "input_tokens": 5, "output_tokens": 1 }
                    }
                }))),
                MockStreamStep::Err(AccountBridgeTransportError::ProcessExited { generation: 1 }),
            ],
            on_start: None,
        });
        let retrying = RetryingProvider::new(provider.clone(), fast_retry(2)).unwrap();
        let mut crash_session = retrying.start(req_reactive.clone()).await.unwrap();
        let first_ev = crash_session.next_event().await.unwrap();
        assert!(matches!(first_ev, Some(ProviderEvent::ResponseStarted { .. })));
        assert_eq!(
            crash_session.next_event().await.unwrap_err(),
            ProviderPortError::CommitUnknown
        );
        assert_eq!(transport.infer_count(), before_crash + 1);

        // Pre-first-event clean EOF (plugin closed pipe before InferEnd) -> CommitUnknown under RetryingProvider (0 resends!).
        transport.push_infer(MockInferPlan::Stream {
            generation: 1,
            request_id: "req-pre-eof".into(),
            steps: vec![MockStreamStep::Eof],
            on_start: None,
        });
        assert_eq!(
            expect_start_err(retrying.start(req_reactive.clone()).await),
            ProviderPortError::CommitUnknown
        );
        assert_eq!(transport.infer_count(), before_crash + 2);

        // Pre-first-event ProcessExited -> CommitUnknown under RetryingProvider (0 resends!).
        transport.push_infer(MockInferPlan::Stream {
            generation: 1,
            request_id: "req-pre-crash".into(),
            steps: vec![MockStreamStep::Err(
                AccountBridgeTransportError::ProcessExited { generation: 1 },
            )],
            on_start: None,
        });
        assert_eq!(
            expect_start_err(retrying.start(req_reactive.clone()).await),
            ProviderPortError::CommitUnknown
        );
        assert_eq!(transport.infer_count(), before_crash + 3);

        // 5) request_stop sends InferCancel and returns Ok(StopOutcome::Unsupported).
        let hold = Arc::new(Notify::new());
        transport.push_infer(MockInferPlan::Stream {
            generation: 1,
            request_id: "req-cancel-me".into(),
            steps: vec![
                MockStreamStep::Frame(ev_obj(json!({
                    "type": "message_start",
                    "message": {
                        "id": "msg-cancel",
                        "type": "message",
                        "role": "assistant",
                        "content": [],
                        "usage": { "input_tokens": 5, "output_tokens": 1 }
                    }
                }))),
                MockStreamStep::Wait(hold.clone()),
            ],
            on_start: None,
        });
        let mut cancel_session = provider.start(req_reactive.clone()).await.unwrap();
        assert!(matches!(
            cancel_session.next_event().await.unwrap(),
            Some(ProviderEvent::ResponseStarted { .. })
        ));
        let stop_outcome = cancel_session.request_stop().await.unwrap();
        assert_eq!(stop_outcome, StopOutcome::Unsupported);
        assert_eq!(transport.cancelled_ids(), vec!["req-cancel-me".to_owned()]);
        hold.notify_waiters();

        // 6) Refresh crash (ProcessExited) -> CommitUnknown + connection stays durably rotation_pending (0 resend!).
        let (crash_conn_id, crash_conn_rev) = f
            .seed_ready_connection(
                &actor_auth(7),
                AccountBridgeConnector::Anthropic,
                "Claude Refresh Crash",
                "acct-crash-ref",
                "tok-crash-1",
                1, // expired -> triggers strict refresh!
                &[("claude-sonnet-4", "Claude Sonnet 4")],
            )
            .await;
        let (_, _, req_ref_crash) = f
            .begin_ab_run(
                &dir,
                "ab-run-ref-crash",
                mint_thread(202),
                crash_conn_id,
                crash_conn_rev,
                "claude-sonnet-4",
                1,
                "Refresh crash test",
            )
            .await;
        let ref_before = transport.refresh_count();
        transport.push_refresh(Err(AccountBridgeTransportError::ProcessExited {
            generation: 1,
        }));
        assert_eq!(
            expect_start_err(retrying.start(req_ref_crash).await),
            ProviderPortError::CommitUnknown
        );
        assert_eq!(transport.refresh_count(), ref_before + 1);
        {
            let c = f.pool.get().await.unwrap();
            let state: String = c
                .query_one(
                    "SELECT state FROM public.account_bridge_connections WHERE id=$1",
                    &[&crash_conn_id],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(state, "rotation_pending");
        }

        // 7) First-frame RateLimited + disconnect before retry -> retry hits PG recheck (0 second infer!).
        let (rl_conn_id, rl_conn_rev) = f
            .seed_ready_connection(
                &actor_auth(7),
                AccountBridgeConnector::Openai,
                "Codex RateLimited",
                "acct-rl-1",
                "tok-rl-1",
                FUTURE_EXPIRES_AT,
                &[("gpt-5-codex", "GPT-5 Codex")],
            )
            .await;
        let (_, _, req_rl) = f
            .begin_ab_run(
                &dir,
                "ab-run-rl",
                mint_thread(203),
                rl_conn_id,
                rl_conn_rev,
                "gpt-5-codex",
                1,
                "RateLimited disconnect race",
            )
            .await;
        let rl_before = transport.infer_count();
        let rl_started = Arc::new(Notify::new());
        transport.push_infer(MockInferPlan::Stream {
            generation: 1,
            request_id: "req-rl-1".into(),
            steps: vec![MockStreamStep::Frame(AccountBridgeInferFrame::Failed(
                AccountBridgeErrorCode::RateLimited,
            ))],
            on_start: Some(rl_started.clone()),
        });
        let slow_retry = RetryingProvider::new(
            provider.clone(),
            RetryingProviderConfig {
                max_retries: 2,
                base_delay: Duration::from_millis(120),
                max_delay: Duration::from_millis(120),
                jitter: false,
            },
        )
        .unwrap();
        let store_for_disconnect = f.store.clone();
        let disconnect_task = tokio::spawn(async move {
            rl_started.notified().await;
            store_for_disconnect
                .disconnect_local(
                    &actor_auth(7),
                    rl_conn_id,
                    Some(rl_conn_rev),
                    &CancellationToken::new(),
                    tokio::time::Instant::now() + Duration::from_secs(10),
                )
                .await
                .unwrap();
        });
        let rl_err = expect_start_err(slow_retry.start(req_rl).await);
        disconnect_task.await.unwrap();
        assert_eq!(
            rl_err,
            ProviderPortError::InvalidRequest {
                field: "account_bridge_binding"
            }
        );
        assert_eq!(
            transport.infer_count(),
            rl_before + 1,
            "disconnected connection must abort retry before issuing a second infer"
        );
        Ok(())
    })
    .await;
}
