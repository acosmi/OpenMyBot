//! Real PostgreSQL 17.11 integration tests for active-run reasoning block persistence,
//! symmetric replay checks, parallel tool-pair recombination, context byte budget closure,
//! and atomic terminal cleanup.
#![cfg(feature = "server-runtime")]

#[path = "harness/mod.rs"]
mod harness;
#[path = "support/recovery_admission.rs"]
mod recovery_admission;

use openmybot_application::model_connections::ModelConnectionAdministration;
use openmybot_application::{
    AgentContextError, AgentContextSource, BeginThreadRunV2Request, ProviderMessageRole,
    ProviderReasoningBlock, ProviderReasoningProtocol, ProviderReasoningSource, RunExecutionLease,
    RunFailureCode, RunRuntime, RunRuntimeError, RunSamplingReasoning, RunSemanticChannel,
    RunTerminal, RunToolExchange, ThreadDirectory,
};
use openmybot_contracts::auth::{AuthContext, AuthContextBuilder, AuthGeneration, Role};
use openmybot_contracts::command::{BeginThreadRunV2, ThreadRunAnchor};
use openmybot_contracts::ids::thread::ThreadIdentity;
use openmybot_contracts::ids::{
    ActorId, BotId, DeploymentId, RunId, TenantId, ThreadId, ToolCallId,
};
use openmybot_contracts::model_connections::{
    CreateModelConnection, CustomModelProtocol, ModelApiKey,
};
use openmybot_contracts::thinking_effort::ThinkingEffort;
use openmybot_contracts::versioned_model_selection::{
    ModelSelectionIntentSource, RunModelSelectionV2,
};
use openmybot_domain::remote_callback::RemoteRunAssertionSigner;
use openmybot_domain::vault::{KeyVersion, SecretBytes, WrappingKey};
use openmybot_infra::application_assembly::{
    ChannelRoutingProviderInput, PostgresApplicationAssembly, PostgresApplicationAssemblyInput,
    assemble_postgres_application,
};
use openmybot_infra::artifact_registry::ArtifactDatasetRegistry;
use openmybot_infra::db::{fresh, pool};
use openmybot_infra::model_connections::PostgresModelConnections;
use openmybot_infra::policy::PolicyStore;
use openmybot_infra::provider::context::{MAX_AGENT_CONTEXT_BYTES, PostgresAgentContextSource};
use openmybot_infra::recovery_control::RecoveryReadGate;
use openmybot_infra::run_runtime::{DEFAULT_DISPATCH_CLAIM_DURATION, PostgresRunRuntime};
use openmybot_infra::thread_directory::PostgresThreadDirectory;
use openmybot_infra::vault::CredentialRecordVault;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;
use zeroize::Zeroizing;

const DEP: &str = "r167-dep";
const TENANT: &str = "r167-tenant";

struct ClosedProbe;

#[async_trait::async_trait]
impl openmybot_application::provider::RemoteAguiTransport for ClosedProbe {
    async fn start(
        &self,
        _: &str,
        _: Option<&openmybot_application::RemoteAguiAuthorization>,
        _: Vec<u8>,
    ) -> Result<
        Box<dyn openmybot_application::provider::RemoteAguiEventStream>,
        openmybot_application::provider::RemoteAguiTransportError,
    > {
        Err(openmybot_application::provider::RemoteAguiTransportError::Unavailable)
    }
}

fn auth() -> AuthContext {
    recovery_admission::outside_domain(
        AuthContextBuilder::from_verified_session(
            DeploymentId::new(DEP),
            TenantId::new(TENANT),
            ActorId::new("alice"),
            AuthGeneration::new(7),
            false,
        )
        .with_roles([Role::User])
        .build(),
    )
}

fn mint_thread(index: u64) -> ThreadId {
    let mut entropy = [0u8; 16];
    entropy[8..].copy_from_slice(&index.to_be_bytes());
    ThreadIdentity::new(&DeploymentId::new(DEP)).mint_from_entropy(entropy)
}

struct Env {
    pool: pool::DatabasePool,
    _assembly: PostgresApplicationAssembly,
    _registry: Arc<ArtifactDatasetRegistry>,
    directory: PostgresThreadDirectory,
    runtime: PostgresRunRuntime,
    context: PostgresAgentContextSource,
    models: PostgresModelConnections,
}

async fn setup(config: pool::DatabaseConfig) -> Env {
    let config = config.with_max_pool_size(8);
    let p = pool::connect(&config).await.unwrap();
    let mut c = p.get().await.unwrap();
    fresh::apply(&mut c).await.unwrap();
    c.batch_execute(
        "INSERT INTO public.users(id,email,auth_generation) VALUES('alice','r167-alice@example.test',7);
         INSERT INTO public.user_roles(user_id,role) VALUES('alice','user');
         INSERT INTO public.agents(id,name,type,configuration)
           VALUES('bot','R167 bot','built_in','{\"systemPrompt\":\"sys\",\"providerSource\":\"managed\"}');
         INSERT INTO public.agent_profiles(agent_id,owner_user_id,title,role_description,avatar_seed,visibility)
           VALUES('bot','alice','R167 bot','','seed','public');",
    )
    .await
    .unwrap();
    drop(c);

    let vault = CredentialRecordVault::single_key(
        TenantId::new(TENANT),
        KeyVersion::new(1),
        WrappingKey::from_bytes(vec![0x71; 32]).unwrap(),
    );
    let gate = RecoveryReadGate::outside_recovery_domain(
        &p,
        &DeploymentId::new(DEP),
        &TenantId::new(TENANT),
    );
    let registry = Arc::new(
        ArtifactDatasetRegistry::from_server(
            p.clone(),
            &DeploymentId::new(DEP),
            &TenantId::new(TENANT),
        )
        .await
        .unwrap(),
    );
    let policy_store = PolicyStore::postgres(p.clone(), None);
    policy_store.load().await.unwrap();
    let assembly = assemble_postgres_application(PostgresApplicationAssemblyInput {
        recovery_gate: gate.clone(),
        pool: p.clone(),
        listener_database: config.clone().into(),
        deployment: DeploymentId::new(DEP),
        tenant: TenantId::new(TENANT),
        single_user: false,
        admin_floor: None,
        model: "r167-model".into(),
        credential_key_id: "r167-key".into(),
        credential_vault: vault.clone(),
        audit_key: SecretBytes::new(vec![0x72; 32]),
        remote_assertions: Arc::new(RemoteRunAssertionSigner::new(vec![0x73; 32]).unwrap()),
        mcp_oauth_state_key: SecretBytes::new(vec![0x74; 32]),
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
    let binding = assembly.model_dataset_binding.clone();
    binding.enroll_original_registry(&registry).unwrap();
    let directory = PostgresThreadDirectory::with_runtime(
        p.clone(),
        config,
        "r167-runtime".into(),
        time::Duration::seconds(30),
        gate.clone(),
    )
    .unwrap()
    .with_model_dataset_binding(binding.clone())
    .unwrap();
    let runtime = PostgresRunRuntime::new(
        p.clone(),
        "r167-runtime".into(),
        time::Duration::seconds(30),
        DEFAULT_DISPATCH_CLAIM_DURATION,
        gate,
    )
    .unwrap();
    let context = PostgresAgentContextSource::new(
        p.clone(),
        DeploymentId::new(DEP),
        TenantId::new(TENANT),
        Some(1024),
    )
    .unwrap()
    .with_model_dataset_binding(binding)
    .unwrap();
    let models = PostgresModelConnections::new(
        p.clone(),
        vault,
        DeploymentId::new(DEP),
        TenantId::new(TENANT),
        SecretBytes::new(vec![0x75; 32]),
    )
    .unwrap();
    Env {
        pool: p,
        _assembly: assembly,
        _registry: registry,
        directory,
        runtime,
        context,
        models,
    }
}

async fn start_custom_run(
    env: &Env,
    thread_id: ThreadId,
    run_id: &str,
    sel: RunModelSelectionV2,
    effort: Option<ThinkingEffort>,
) -> RunExecutionLease {
    env.directory
        .begin_thread_run_v2(BeginThreadRunV2Request {
            deployment: DeploymentId::new(DEP),
            tenant: TenantId::new(TENANT),
            actor: ActorId::new("alice"),
            auth_generation: AuthGeneration::new(7),
            command: BeginThreadRunV2 {
                model_selection: sel,
                thread_id,
                run_id: RunId::new(run_id),
                bot_id: BotId::new("bot"),
                anchor: ThreadRunAnchor::DirectBot,
                message: "run parallel tools".to_owned(),
                selected_skill_slugs: Vec::new(),
                artifact_refs: Vec::new(),
                thinking_effort: effort,
            },
        })
        .await
        .unwrap();
    let claim = env.runtime.claim_dispatch().await.unwrap().unwrap();
    env.runtime.acknowledge_dispatch(&claim).await.unwrap()
}

fn sample_reasoning() -> RunSamplingReasoning {
    let source = ProviderReasoningSource::new(
        ProviderReasoningProtocol::AnthropicMessages,
        "claude-sonnet-4-5".to_owned(),
    )
    .unwrap();
    RunSamplingReasoning::new(
        source,
        vec![
            ProviderReasoningBlock::thinking("step-1".to_owned(), "sig-opaque-1".to_owned())
                .unwrap(),
            ProviderReasoningBlock::redacted_thinking("opaque-redacted-2".to_owned()).unwrap(),
        ],
    )
    .unwrap()
}

async fn reasoning_row_count(pool: &pool::DatabasePool, run_id: &str) -> i64 {
    pool.get()
        .await
        .unwrap()
        .query_one(
            "SELECT count(*) FROM openbot_internal.run_sampling_reasoning_blocks WHERE run_id=$1",
            &[&run_id],
        )
        .await
        .unwrap()
        .get(0)
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17; explicit include-ignored only"]
async fn r167_parallel_recombination_replay_budget_and_terminal_scrub() {
    harness::with_temp_database(
        &harness::admin_config("r167_reasoning"),
        "r167reasoning",
        |config| async move {
            let env = setup(config).await;
            let custom = env
                .models
                .create(
                    &auth(),
                    &CreateModelConnection {
                        name: "R167 Anthropic".to_owned(),
                        protocol: CustomModelProtocol::AnthropicMessages,
                        endpoint: "https://r167.example.test/v1".to_owned(),
                        model: "claude-sonnet-4-5".to_owned(),
                        enabled: true,
                        api_key: ModelApiKey::new(Zeroizing::new("SYNTH_R167_KEY".to_owned()))
                            .unwrap(),
                        image_input: None,
                        supported_thinking_efforts: None,
                        default_thinking_effort: None,
                        vendor_brand: None,
                    },
                )
                .await
                .unwrap();
            let custom_uuid = Uuid::parse_str(&custom.id).unwrap();
            let client = env.pool.get().await.unwrap();
            client
                .execute(
                    "INSERT INTO public.model_connection_metadata
                     (connection_id, deployment_id, tenant_id, owner_user_id, image_input, supported_thinking_efforts, default_thinking_effort, vendor_brand, updated_at)
                     VALUES ($1,$2,$3,'alice',true,ARRAY['low','high']::text[],'high','anthropic',clock_timestamp())",
                    &[&custom_uuid, &DEP, &TENANT],
                )
                .await
                .unwrap();
            let sel = RunModelSelectionV2::new(
                ModelSelectionIntentSource::Custom,
                custom.id.clone(),
                custom.revision,
                format!("custom:{}", custom.id),
                1,
            )
            .unwrap();
            let thread = mint_thread(1);
            let lease = start_custom_run(
                &env,
                thread.clone(),
                "r167-run-1",
                sel.clone(),
                Some(ThinkingEffort::High),
            )
            .await;

            // Emit assistant text chunk before pair 1, then commit 2 parallel pairs at sampling_index = 0.
            let r_chunk = env
                .runtime
                .append_semantic_chunk(&lease, lease.next_event_sequence(), RunSemanticChannel::Text, "calling tools")
                .await
                .unwrap();
            let advance_lease = |l: &RunExecutionLease, next_seq: u64| {
                RunExecutionLease::new(
                    l.run_id().clone(),
                    l.thread_id().clone(),
                    l.bot_id().clone(),
                    l.actor_id().clone(),
                    l.fencing(),
                    next_seq,
                )
                .unwrap()
            };
            let lease = advance_lease(&lease, r_chunk.run_event_sequence + 1);
            let reasoning = sample_reasoning();
            let pair1 = RunToolExchange::new(
                ToolCallId::new("tc-1"),
                "call_1".to_owned(),
                "remember".to_owned(),
                json!({"a": 1}),
                "ok-1".to_owned(),
                None,
            )
            .unwrap()
            .with_sampling_index(0)
            .with_sampling_reasoning(reasoning.clone());
            let pair1_seq = lease.next_event_sequence();
            let r1 = env
                .runtime
                .append_tool_exchange(&lease, pair1_seq, &pair1)
                .await
                .unwrap();
            let lease = advance_lease(&lease, r1.run_event_sequence + 1);

            let pair2 = RunToolExchange::new(
                ToolCallId::new("tc-2"),
                "call_2".to_owned(),
                "remember".to_owned(),
                json!({"b": 2}),
                "ok-2".to_owned(),
                None,
            )
            .unwrap()
            .with_sampling_index(0);
            let r2 = env
                .runtime
                .append_tool_exchange(&lease, lease.next_event_sequence(), &pair2)
                .await
                .unwrap();
            let lease = advance_lease(&lease, r2.run_event_sequence + 1);
            assert_eq!(reasoning_row_count(&env.pool, "r167-run-1").await, 2);

            // Replay pair 1 succeeds while intact.
            let replayed = env
                .runtime
                .append_tool_exchange(&lease, pair1_seq, &pair1)
                .await
                .unwrap();
            assert!(replayed.replayed);

            // Context load projects thinking_effort and recombines pair1+pair2 into 1 assistant + 2 tool messages.
            let req = env.context.load(&lease).await.unwrap();
            assert_eq!(req.thinking_effort, Some(ThinkingEffort::High));
            let assistants: Vec<_> = req
                .messages
                .iter()
                .filter(|m| m.role == ProviderMessageRole::Assistant)
                .collect();
            assert_eq!(assistants.len(), 1);
            assert_eq!(assistants[0].reasoning_blocks.len(), 2);
            assert_eq!(assistants[0].content, "calling tools");
            assert_eq!(assistants[0].tool_calls.len(), 2);
            assert_eq!(assistants[0].tool_calls[0].call_id, "call_1");
            assert_eq!(assistants[0].tool_calls[1].call_id, "call_2");
            let tools: Vec<_> = req
                .messages
                .iter()
                .filter(|m| m.role == ProviderMessageRole::Tool)
                .collect();
            assert_eq!(tools.len(), 2);

            // Tampering signature_or_data breaks symmetric replay verification with Corrupt.
            client
                .execute(
                    "UPDATE openbot_internal.run_sampling_reasoning_blocks
                     SET signature_or_data='tampered' WHERE run_id='r167-run-1' AND block_order=0",
                    &[],
                )
                .await
                .unwrap();
            assert_eq!(
                env.runtime
                    .append_tool_exchange(&lease, pair1_seq, &pair1)
                    .await,
                Err(RunRuntimeError::Corrupt {
                    field: "sampling_reasoning_blocks"
                })
            );
            client
                .execute(
                    "UPDATE openbot_internal.run_sampling_reasoning_blocks
                     SET signature_or_data='sig-opaque-1' WHERE run_id='r167-run-1' AND block_order=0",
                    &[],
                )
                .await
                .unwrap();

            // Tampering scope on run_thinking_efforts / run_sampling_reasoning_blocks returns Corrupt.
            client
                .execute(
                    "UPDATE openbot_internal.run_thinking_efforts SET tenant_id='wrong' WHERE run_id='r167-run-1'",
                    &[],
                )
                .await
                .unwrap();
            assert_eq!(
                env.context.load(&lease).await,
                Err(AgentContextError::Corrupt {
                    field: "run_thinking_effort"
                })
            );
            client
                .execute(
                    "UPDATE openbot_internal.run_thinking_efforts SET tenant_id=$1 WHERE run_id='r167-run-1'",
                    &[&TENANT],
                )
                .await
                .unwrap();

            // Non-empty text on pair 2 of same samplingIndex returns Corrupt { field: "parallel_tool_text" }.
            client
                .execute(
                    "UPDATE public.messages SET content = jsonb_set(content, '{text}', '\"illegal\"'::jsonb), search_text='illegal'
                     WHERE message_id='r167-run-1:tool:tc-2:assistant'",
                    &[],
                )
                .await
                .unwrap();
            assert_eq!(
                env.context.load(&lease).await,
                Err(AgentContextError::Corrupt {
                    field: "parallel_tool_text"
                })
            );
            client
                .execute(
                    "UPDATE public.messages SET content = jsonb_set(content, '{text}', '\"\"'::jsonb), search_text=''
                     WHERE message_id='r167-run-1:tool:tc-2:assistant'",
                    &[],
                )
                .await
                .unwrap();

            // Non-monotonic samplingIndex returns Corrupt { field: "sampling_index" }.
            client
                .execute(
                    "UPDATE public.messages SET content = jsonb_set(content, '{samplingIndex}', '5'::jsonb)
                     WHERE message_id='r167-run-1:tool:tc-1:assistant'",
                    &[],
                )
                .await
                .unwrap();
            assert_eq!(
                env.context.load(&lease).await,
                Err(AgentContextError::Corrupt {
                    field: "sampling_index"
                })
            );
            client
                .execute(
                    "UPDATE public.messages SET content = jsonb_set(content, '{samplingIndex}', '0'::jsonb)
                     WHERE message_id='r167-run-1:tool:tc-1:assistant'",
                    &[],
                )
                .await
                .unwrap();

            // A-4: non-consecutive strictly increasing samplingIndex (0 -> 3) is valid.
            client
                .execute(
                    "UPDATE public.messages SET content = jsonb_set(content, '{samplingIndex}', '3'::jsonb)
                     WHERE message_id='r167-run-1:tool:tc-2:assistant'",
                    &[],
                )
                .await
                .unwrap();
            let split_req = env.context.load(&lease).await.unwrap();
            assert_eq!(
                split_req
                    .messages
                    .iter()
                    .filter(|m| m.role == ProviderMessageRole::Assistant)
                    .count(),
                2
            );
            client
                .execute(
                    "UPDATE public.messages SET content = jsonb_set(content, '{samplingIndex}', '0'::jsonb)
                     WHERE message_id='r167-run-1:tool:tc-2:assistant'",
                    &[],
                )
                .await
                .unwrap();

            // A-4: plain message between two tool pairs sharing samplingIndex=0 returns Corrupt.
            let mid_seq: i64 = client
                .query_one(
                    "SELECT seq FROM public.messages WHERE message_id='r167-run-1:tool:tc-2:assistant'",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            client
                .execute(
                    "UPDATE public.messages SET seq = seq + 100 WHERE thread_id=$1 AND seq >= $2",
                    &[&thread.as_str(), &mid_seq],
                )
                .await
                .unwrap();
            client
                .execute(
                    "UPDATE public.messages SET seq = seq - 99 WHERE thread_id=$1 AND seq >= $2",
                    &[&thread.as_str(), &(mid_seq + 100)],
                )
                .await
                .unwrap();
            client
                .execute(
                    "INSERT INTO public.messages(message_id,thread_id,seq,role,content,search_text,run_id,actor_id,created_at)
                     VALUES('r167-run-1:interposed',$1,$2,'user','{\"text\":\"gap\"}','gap','r167-run-1','alice',clock_timestamp())",
                    &[&thread.as_str(), &mid_seq],
                )
                .await
                .unwrap();
            assert_eq!(
                env.context.load(&lease).await,
                Err(AgentContextError::Corrupt {
                    field: "sampling_index"
                })
            );
            client
                .execute(
                    "DELETE FROM public.messages WHERE message_id='r167-run-1:interposed'",
                    &[],
                )
                .await
                .unwrap();
            client
                .execute(
                    "UPDATE public.messages SET seq = seq + 100 WHERE thread_id=$1 AND seq > $2",
                    &[&thread.as_str(), &mid_seq],
                )
                .await
                .unwrap();
            client
                .execute(
                    "UPDATE public.messages SET seq = seq - 101 WHERE thread_id=$1 AND seq > $2",
                    &[&thread.as_str(), &(mid_seq + 100)],
                )
                .await
                .unwrap();

            // N-7: corrupting BOTH content.text and search_text identically still fails replay against events.
            client
                .execute(
                    "UPDATE public.messages
                     SET content = jsonb_set(content, '{text}', '\"tampered-both\"'::jsonb),
                         search_text = 'tampered-both'
                     WHERE message_id='r167-run-1:tool:tc-1:assistant'",
                    &[],
                )
                .await
                .unwrap();
            assert_eq!(
                env.runtime
                    .append_tool_exchange(&lease, pair1_seq, &pair1)
                    .await,
                Err(RunRuntimeError::Corrupt {
                    field: "tool_messages"
                })
            );
            client
                .execute(
                    "UPDATE public.messages
                     SET content = jsonb_set(content, '{text}', '\"calling tools\"'::jsonb),
                         search_text = 'calling tools'
                     WHERE message_id='r167-run-1:tool:tc-1:assistant'",
                    &[],
                )
                .await
                .unwrap();

            // N-6: strict paired byte-budget tests including system prompt (NO skip(1)).
            let full_non_reasoning_bytes: usize = req
                .messages
                .iter()
                .map(|m| {
                    m.content.len()
                        + m.tool_calls
                            .iter()
                            .map(|c| {
                                c.call_id.len()
                                    + c.name.len()
                                    + serde_json::to_vec(&c.arguments).unwrap().len()
                            })
                            .sum::<usize>()
                        + m.tool_call_id
                            .as_ref()
                            .zip(m.tool_name.as_ref())
                            .map_or(0, |(a, b)| a.len() + b.len())
                })
                .sum();
            let base_input_len = "run parallel tools".len();
            let non_input_non_reasoning = full_non_reasoning_bytes - base_input_len;
            let set_input = |len: usize| {
                let s = "x".repeat(len);
                let client = &client;
                async move {
                    client
                        .execute(
                            "UPDATE public.messages SET content = jsonb_set(content, '{text}', to_jsonb($1::text))
                             WHERE message_id='r167-run-1:input'",
                            &[&s],
                        )
                        .await
                        .unwrap();
                }
            };
            // Save and delete both reasoning rows to verify exact baseline == MAX vs MAX+1.
            client
                .execute(
                    "DELETE FROM openbot_internal.run_sampling_reasoning_blocks WHERE run_id='r167-run-1'",
                    &[],
                )
                .await
                .unwrap();
            set_input(MAX_AGENT_CONTEXT_BYTES - non_input_non_reasoning).await;
            assert!(env.context.load(&lease).await.is_ok());
            set_input(MAX_AGENT_CONTEXT_BYTES - non_input_non_reasoning + 1).await;
            assert_eq!(env.context.load(&lease).await, Err(AgentContextError::TooLarge));

            // Thinking block exact boundary: +1 byte in thinking_text or signature pushes over MAX.
            let think_bytes =
                ProviderReasoningBlock::thinking("step-1".to_owned(), "sig-opaque-1".to_owned())
                    .unwrap()
                    .encoded_bytes();
            client
                .execute(
                    "INSERT INTO openbot_internal.run_sampling_reasoning_blocks
                     (run_id,deployment_id,tenant_id,sampling_index,block_order,provider_protocol,model_id,block_kind,thinking_text,signature_or_data,created_at)
                     VALUES('r167-run-1',$1,$2,0,0,'anthropic_messages','claude-sonnet-4-5','thinking','step-1','sig-opaque-1',clock_timestamp())",
                    &[&DEP, &TENANT],
                )
                .await
                .unwrap();
            set_input(MAX_AGENT_CONTEXT_BYTES - non_input_non_reasoning - think_bytes).await;
            assert!(env.context.load(&lease).await.is_ok());
            client
                .execute(
                    "UPDATE openbot_internal.run_sampling_reasoning_blocks SET thinking_text='step-1x'
                     WHERE run_id='r167-run-1' AND block_order=0",
                    &[],
                )
                .await
                .unwrap();
            assert_eq!(env.context.load(&lease).await, Err(AgentContextError::TooLarge));
            client
                .execute(
                    "UPDATE openbot_internal.run_sampling_reasoning_blocks SET thinking_text='step-1', signature_or_data='sig-opaque-1x'
                     WHERE run_id='r167-run-1' AND block_order=0",
                    &[],
                )
                .await
                .unwrap();
            assert_eq!(env.context.load(&lease).await, Err(AgentContextError::TooLarge));

            // Redacted block exact boundary: +1 byte in signature_or_data pushes over MAX.
            let redacted_bytes =
                ProviderReasoningBlock::redacted_thinking("opaque-redacted-2".to_owned())
                    .unwrap()
                    .encoded_bytes();
            client
                .execute(
                    "DELETE FROM openbot_internal.run_sampling_reasoning_blocks WHERE run_id='r167-run-1'",
                    &[],
                )
                .await
                .unwrap();
            client
                .execute(
                    "INSERT INTO openbot_internal.run_sampling_reasoning_blocks
                     (run_id,deployment_id,tenant_id,sampling_index,block_order,provider_protocol,model_id,block_kind,thinking_text,signature_or_data,created_at)
                     VALUES('r167-run-1',$1,$2,0,0,'anthropic_messages','claude-sonnet-4-5','redacted_thinking',NULL,'opaque-redacted-2',clock_timestamp())",
                    &[&DEP, &TENANT],
                )
                .await
                .unwrap();
            set_input(MAX_AGENT_CONTEXT_BYTES - non_input_non_reasoning - redacted_bytes).await;
            assert!(env.context.load(&lease).await.is_ok());
            client
                .execute(
                    "UPDATE openbot_internal.run_sampling_reasoning_blocks SET signature_or_data='opaque-redacted-2x'
                     WHERE run_id='r167-run-1' AND block_order=0",
                    &[],
                )
                .await
                .unwrap();
            assert_eq!(env.context.load(&lease).await, Err(AgentContextError::TooLarge));

            // Restore original reasoning blocks and short input before terminal checks.
            client
                .execute(
                    "DELETE FROM openbot_internal.run_sampling_reasoning_blocks WHERE run_id='r167-run-1'",
                    &[],
                )
                .await
                .unwrap();
            client
                .execute(
                    "INSERT INTO openbot_internal.run_sampling_reasoning_blocks
                     (run_id,deployment_id,tenant_id,sampling_index,block_order,provider_protocol,model_id,block_kind,thinking_text,signature_or_data,created_at)
                     VALUES('r167-run-1',$1,$2,0,0,'anthropic_messages','claude-sonnet-4-5','thinking','step-1','sig-opaque-1',clock_timestamp()),
                           ('r167-run-1',$1,$2,0,1,'anthropic_messages','claude-sonnet-4-5','redacted_thinking',NULL,'opaque-redacted-2',clock_timestamp())",
                    &[&DEP, &TENANT],
                )
                .await
                .unwrap();
            client
                .execute(
                    "UPDATE public.messages SET content = jsonb_set(content, '{text}', '\"short\"'::jsonb)
                     WHERE message_id='r167-run-1:input'",
                    &[],
                )
                .await
                .unwrap();

            // Finish run (Completed) atomically deletes all active-run reasoning blocks.
            env.runtime
                .finish_run(&lease, lease.next_event_sequence(), RunTerminal::Completed)
                .await
                .unwrap();
            assert_eq!(reasoning_row_count(&env.pool, "r167-run-1").await, 0);

            // N-7: post-terminal replay succeeds when sidecar is empty, fails Corrupt if rogue row exists.
            let post_replay = env
                .runtime
                .append_tool_exchange(&lease, pair1_seq, &pair1)
                .await
                .unwrap();
            assert!(post_replay.replayed);
            client
                .execute(
                    "INSERT INTO openbot_internal.run_sampling_reasoning_blocks
                     (run_id,deployment_id,tenant_id,sampling_index,block_order,provider_protocol,model_id,block_kind,thinking_text,signature_or_data,created_at)
                     VALUES('r167-run-1',$1,$2,0,0,'anthropic_messages','claude-sonnet-4-5','thinking','rogue','sig',clock_timestamp())",
                    &[&DEP, &TENANT],
                )
                .await
                .unwrap();
            assert_eq!(
                env.runtime
                    .append_tool_exchange(&lease, pair1_seq, &pair1)
                    .await,
                Err(RunRuntimeError::Corrupt {
                    field: "sampling_reasoning_blocks"
                })
            );
            client
                .execute(
                    "DELETE FROM openbot_internal.run_sampling_reasoning_blocks WHERE run_id='r167-run-1'",
                    &[],
                )
                .await
                .unwrap();

            // Second run on same thread: write reasoning blocks then terminate via failure -> 0 rows retained.
            let lease2 =
                start_custom_run(&env, thread.clone(), "r167-run-2", sel.clone(), None).await;
            let p_fail = RunToolExchange::new(
                ToolCallId::new("tc-3"),
                "call_3".to_owned(),
                "remember".to_owned(),
                json!({}),
                "ok".to_owned(),
                None,
            )
            .unwrap()
            .with_sampling_index(0)
            .with_sampling_reasoning(reasoning.clone());
            let rf = env
                .runtime
                .append_tool_exchange(&lease2, lease2.next_event_sequence(), &p_fail)
                .await
                .unwrap();
            let lease2 = advance_lease(&lease2, rf.run_event_sequence + 1);
            assert_eq!(reasoning_row_count(&env.pool, "r167-run-2").await, 2);
            let loaded2 = env.context.load(&lease2).await.unwrap();
            assert_eq!(loaded2.thinking_effort, None);
            assert_eq!(
                loaded2
                    .messages
                    .iter()
                    .filter(|m| !m.reasoning_blocks.is_empty())
                    .count(),
                1
            );
            env.runtime
                .finish_run(
                    &lease2,
                    lease2.next_event_sequence(),
                    RunTerminal::Failed(RunFailureCode::ProviderUnavailable),
                )
                .await
                .unwrap();
            assert_eq!(reasoning_row_count(&env.pool, "r167-run-2").await, 0);

            // A-5: Cancelled terminal cleans reasoning blocks to 0.
            let lease3 =
                start_custom_run(&env, thread.clone(), "r167-run-cancel", sel.clone(), None).await;
            let p_cancel = RunToolExchange::new(
                ToolCallId::new("tc-4"),
                "call_4".to_owned(),
                "remember".to_owned(),
                json!({}),
                "ok".to_owned(),
                None,
            )
            .unwrap()
            .with_sampling_index(0)
            .with_sampling_reasoning(reasoning.clone());
            let rc = env
                .runtime
                .append_tool_exchange(&lease3, lease3.next_event_sequence(), &p_cancel)
                .await
                .unwrap();
            let lease3 = advance_lease(&lease3, rc.run_event_sequence + 1);
            assert_eq!(reasoning_row_count(&env.pool, "r167-run-cancel").await, 2);
            env.runtime
                .finish_run(&lease3, lease3.next_event_sequence(), RunTerminal::Cancelled)
                .await
                .unwrap();
            assert_eq!(reasoning_row_count(&env.pool, "r167-run-cancel").await, 0);

            // A-5: stale recovery via public recover_one_stale_run() for delivered -> reconciliation_required
            // and dead_letter -> failed both scrub reasoning blocks to 0.
            for (thread_idx, run_id, call_id, outbox_status, expected_status) in [
                (
                    2_u64,
                    "r167-run-stale-delivered",
                    "tc-5",
                    "delivered",
                    "reconciliation_required",
                ),
                (3_u64, "r167-run-stale-dead", "tc-6", "dead_letter", "failed"),
            ] {
                let thread_s = mint_thread(thread_idx);
                let lease_s =
                    start_custom_run(&env, thread_s.clone(), run_id, sel.clone(), None).await;
                let p_s = RunToolExchange::new(
                    ToolCallId::new(call_id),
                    format!("call_{call_id}"),
                    "remember".to_owned(),
                    json!({}),
                    "ok".to_owned(),
                    None,
                )
                .unwrap()
                .with_sampling_index(0)
                .with_sampling_reasoning(reasoning.clone());
                env.runtime
                    .append_tool_exchange(&lease_s, lease_s.next_event_sequence(), &p_s)
                    .await
                    .unwrap();
                assert_eq!(reasoning_row_count(&env.pool, run_id).await, 2);
                client
                    .execute(
                        "UPDATE public.thread_leases
                         SET acquired_at=clock_timestamp()-interval '2 minutes',
                             expires_at=clock_timestamp()-interval '1 minute',
                             updated_at=clock_timestamp()-interval '1 minute'
                         WHERE thread_id=$1",
                        &[&thread_s.as_str()],
                    )
                    .await
                    .unwrap();
                if outbox_status == "dead_letter" {
                    client
                        .execute(
                            "UPDATE public.outbox SET status='dead_letter', delivered_at=NULL, claimed_by=NULL, claim_expires_at=NULL WHERE outbox_id=$1",
                            &[&format!("{run_id}:agent_run_dispatch")],
                        )
                        .await
                        .unwrap();
                } else {
                    client
                        .execute(
                            "UPDATE public.outbox SET status='delivered', delivered_at=clock_timestamp(), claimed_by=NULL, claim_expires_at=NULL WHERE outbox_id=$1",
                            &[&format!("{run_id}:agent_run_dispatch")],
                        )
                        .await
                        .unwrap();
                }
                assert!(env.runtime.recover_one_stale_run().await.unwrap().is_some());
                let status: String = client
                    .query_one("SELECT status FROM public.runs WHERE run_id=$1", &[&run_id])
                    .await
                    .unwrap()
                    .get(0);
                assert_eq!(status, expected_status);
                assert_eq!(reasoning_row_count(&env.pool, run_id).await, 0);
            }

            // Corrected A-5 SQL invariants: terminal-zero and scope-consistency (runs.run_id + JOIN threads).
            let terminal_residual: i64 = client
                .query_one(
                    "SELECT count(*)
                     FROM openbot_internal.run_sampling_reasoning_blocks AS b
                     JOIN public.runs AS r ON r.run_id = b.run_id
                     WHERE r.status IN ('completed','failed','cancelled','reconciliation_required')",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(terminal_residual, 0);
            let scope_mismatch: i64 = client
                .query_one(
                    "SELECT count(*)
                     FROM openbot_internal.run_sampling_reasoning_blocks AS b
                     JOIN public.runs AS r ON r.run_id = b.run_id
                     JOIN public.threads AS t ON t.thread_id = r.thread_id
                     WHERE t.deployment_id IS DISTINCT FROM b.deployment_id
                        OR t.tenant_id IS DISTINCT FROM b.tenant_id",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(scope_mismatch, 0);

            drop(client);
            env.pool.close();
            Ok(())
        },
    )
    .await;
}
