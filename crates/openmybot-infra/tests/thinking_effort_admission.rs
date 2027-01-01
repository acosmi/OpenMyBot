//! Real PostgreSQL 17.11 integration tests for `thinking_effort` admission, replay exemption,
//! conflict vs corrupt discrimination, and `thread_pending_inputs` lifecycle.
#![cfg(feature = "server-runtime")]

#[path = "harness/mod.rs"]
mod harness;
#[path = "support/recovery_admission.rs"]
mod recovery_admission;

use openmybot_application::model_connections::ModelConnectionAdministration;
use openmybot_application::{
    BeginThreadRunRequest, BeginThreadRunV2Request, NoArtifactAdministration,
    PendingInputDispatcher, RunFailureCode, RunRuntime, RunTerminal, SubmitThreadInputAttempt,
    ThreadDirectory, ThreadDirectoryError,
};
use openmybot_contracts::auth::{AuthContext, AuthContextBuilder, AuthGeneration, Role};
use openmybot_contracts::command::{
    BeginThreadRun, BeginThreadRunV2, PendingInputState, ThreadInputOutcome, ThreadRunAnchor,
};
use openmybot_contracts::ids::thread::ThreadIdentity;
use openmybot_contracts::ids::{ActorId, BotId, DeploymentId, RunId, TenantId, ThreadId};
use openmybot_contracts::model_connections::{
    CreateModelConnection, CustomModelProtocol, ModelApiKey, RunModelSelection,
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
use openmybot_infra::gateway_authority::PostgresGatewayAccounts;
use openmybot_infra::model_connections::PostgresModelConnections;
use openmybot_infra::net::safe_http::{DnsResolver, DnsUnavailable, EgressPolicy, SafeDialer};
use openmybot_infra::policy::PolicyStore;
use openmybot_infra::recovery_control::RecoveryReadGate;
use openmybot_infra::run_runtime::{DEFAULT_DISPATCH_CLAIM_DURATION, PostgresRunRuntime};
use openmybot_infra::thread_directory::PostgresThreadDirectory;
use openmybot_infra::vault::CredentialRecordVault;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::Zeroizing;

const DEP: &str = "thinking-effort-dep";
const TENANT: &str = "thinking-effort-tenant";
const SDK_ORIGIN: &str = "https://thinking-gateway.example.test";

struct NoDns;

#[async_trait::async_trait]
impl DnsResolver for NoDns {
    async fn resolve(&self, _host: &str, _port: u16) -> Result<Vec<SocketAddr>, DnsUnavailable> {
        Err(DnsUnavailable)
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

fn legacy_req(
    thread_id: ThreadId,
    run_id: &str,
    model_selection: Option<RunModelSelection>,
    thinking_effort: Option<ThinkingEffort>,
) -> BeginThreadRunRequest {
    BeginThreadRunRequest {
        deployment: DeploymentId::new(DEP),
        tenant: TenantId::new(TENANT),
        actor: ActorId::new("alice"),
        auth_generation: AuthGeneration::new(7),
        command: BeginThreadRun {
            model_selection,
            thread_id,
            run_id: RunId::new(run_id),
            bot_id: BotId::new("bot"),
            anchor: ThreadRunAnchor::DirectBot,
            message: "thinking effort admission check".to_owned(),
            selected_skill_slugs: Vec::new(),
            artifact_refs: Vec::new(),
            thinking_effort,
        },
    }
}

fn v2_req(
    thread_id: ThreadId,
    run_id: &str,
    model_selection: RunModelSelectionV2,
    thinking_effort: Option<ThinkingEffort>,
) -> BeginThreadRunV2Request {
    BeginThreadRunV2Request {
        deployment: DeploymentId::new(DEP),
        tenant: TenantId::new(TENANT),
        actor: ActorId::new("alice"),
        auth_generation: AuthGeneration::new(7),
        command: BeginThreadRunV2 {
            model_selection,
            thread_id,
            run_id: RunId::new(run_id),
            bot_id: BotId::new("bot"),
            anchor: ThreadRunAnchor::DirectBot,
            message: "thinking effort v2 check".to_owned(),
            selected_skill_slugs: Vec::new(),
            artifact_refs: Vec::new(),
            thinking_effort,
        },
    }
}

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

struct Env {
    pool: pool::DatabasePool,
    _assembly: PostgresApplicationAssembly,
    _registry: Arc<ArtifactDatasetRegistry>,
    directory: PostgresThreadDirectory,
    models: PostgresModelConnections,
    vault: CredentialRecordVault,
}

async fn setup_env(config: pool::DatabaseConfig) -> Env {
    let config = config.with_max_pool_size(8);
    let p = pool::connect(&config).await.unwrap();
    let mut c = p.get().await.unwrap();
    fresh::apply(&mut c).await.unwrap();
    c.batch_execute(
        "INSERT INTO public.users(id,email,auth_generation) VALUES('alice','effort-alice@example.test',7);
         INSERT INTO public.user_roles(user_id,role) VALUES('alice','user');
         INSERT INTO public.agents(id,name,type,configuration)
           VALUES('bot','Effort bot','built_in','{\"systemPrompt\":\"sys\",\"providerSource\":\"managed\"}');
         INSERT INTO public.agent_profiles(agent_id,owner_user_id,title,role_description,avatar_seed,visibility)
           VALUES('bot','alice','Effort bot','','seed','public');",
    )
    .await
    .unwrap();
    drop(c);

    let vault = CredentialRecordVault::single_key(
        TenantId::new(TENANT),
        KeyVersion::new(1),
        WrappingKey::from_bytes(vec![0x61; 32]).unwrap(),
    );
    let gate = RecoveryReadGate::outside_recovery_domain(
        &p,
        &DeploymentId::new(DEP),
        &TenantId::new(TENANT),
    );
    let accounts = Arc::new(
        PostgresGatewayAccounts::new(
            p.clone(),
            vault.clone(),
            DeploymentId::new(DEP),
            TenantId::new(TENANT),
            SecretBytes::new(vec![0x62; 32]),
            SafeDialer::with_resolver(EgressPolicy::default(), Arc::new(NoDns)),
            SDK_ORIGIN,
            gate.clone(),
        )
        .unwrap(),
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
        model: "effort-model".into(),
        credential_key_id: "effort-key-ref".into(),
        credential_vault: vault.clone(),
        audit_key: SecretBytes::new(vec![0x62; 32]),
        remote_assertions: Arc::new(RemoteRunAssertionSigner::new(vec![0x63; 32]).unwrap()),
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
    let binding = assembly.model_dataset_binding.clone();
    binding.enroll_original_registry(&registry).unwrap();
    let directory = PostgresThreadDirectory::with_runtime(
        p.clone(),
        config,
        "thinking-effort-runtime".into(),
        time::Duration::seconds(30),
        gate,
    )
    .unwrap()
    .with_model_dataset_binding(binding)
    .unwrap()
    .with_sdk_gateway_accounts(accounts, SDK_ORIGIN)
    .unwrap()
    .with_account_bridge_enabled()
    .unwrap();
    let models = PostgresModelConnections::new(
        p.clone(),
        vault.clone(),
        DeploymentId::new(DEP),
        TenantId::new(TENANT),
        SecretBytes::new(vec![0x63; 32]),
    )
    .unwrap();
    Env {
        pool: p,
        _assembly: assembly,
        _registry: registry,
        directory,
        models,
        vault,
    }
}

async fn run_effort_row(
    pool: &pool::DatabasePool,
    run_id: &str,
) -> Option<(String, String, String)> {
    let client = pool.get().await.unwrap();
    client
        .query_opt(
            "SELECT deployment_id, tenant_id, thinking_effort
             FROM openbot_internal.run_thinking_efforts WHERE run_id=$1",
            &[&run_id],
        )
        .await
        .unwrap()
        .map(|r| (r.get(0), r.get(1), r.get(2)))
}

async fn seed_sdk_connection_and_model(
    env: &Env,
    thinking_levels: Option<Vec<&str>>,
) -> (Uuid, String) {
    let conn_id = Uuid::now_v7();
    let secret_id = Uuid::now_v7();
    let model = "claude-effort-test";
    let model_id = format!("sdk_gateway:{conn_id}:{model}");
    let encrypted = env
        .vault
        .seal(
            &secret_id,
            openmybot_domain::vault::SecretKind::Model,
            openmybot_domain::vault::SecretPrincipal::Actor(ActorId::new("alice")),
            openmybot_domain::vault::SecretPrincipal::Service(
                openmybot_domain::vault::ServiceId::new(conn_id.to_string()),
            ),
            &SecretBytes::new(b"{\"access\":\"tok\"}".to_vec()),
        )
        .unwrap();
    let now = OffsetDateTime::now_utc();
    let levels: Option<Vec<String>> =
        thinking_levels.map(|v| v.into_iter().map(str::to_owned).collect());
    let client = env.pool.get().await.unwrap();
    client
        .execute(
            "INSERT INTO public.sdk_gateway_connections (
                id, deployment_id, tenant_id, owner_user_id, name, issuer, client_id,
                account_id, organization_id, auth_contract_version, error_contract_version,
                enabled, revision, credential_generation, auth_generation, state,
                current_secret_id, pending_operation_id, created_at, updated_at
             ) VALUES ($1,$2,$3,'alice','SDK Effort',$4,'client-id','acct-sdk',NULL,2,1,true,1,1,7,'missing',NULL,NULL,$5,$5)",
            &[&conn_id, &DEP, &TENANT, &SDK_ORIGIN, &now],
        )
        .await
        .unwrap();
    client
        .execute(
            "INSERT INTO public.sdk_gateway_secrets (
                id, connection_id, deployment_id, tenant_id, owner_user_id,
                credential_generation, encrypted_value, created_at
             ) VALUES ($1,$2,$3,$4,'alice',1,$5,$6)",
            &[&secret_id, &conn_id, &DEP, &TENANT, &encrypted, &now],
        )
        .await
        .unwrap();
    client
        .execute(
            "UPDATE public.sdk_gateway_connections SET state='ready', current_secret_id=$2 WHERE id=$1",
            &[&conn_id, &secret_id],
        )
        .await
        .unwrap();
    client
        .execute(
            "INSERT INTO public.sdk_gateway_model_catalogs (
                model_id, connection_id, deployment_id, tenant_id, owner_user_id,
                model, protocol, name, image_input, request_betas, catalog_revision,
                retired, refreshed_at, created_at, updated_at, free_pool_eligible,
                thinking_levels, vendor_provider
             ) VALUES ($1,$2,$3,$4,'alice',$5,'anthropic_messages','Effort Model',true,'',1,false,$6,$6,$6,NULL,$7,'anthropic')",
            &[&model_id, &conn_id, &DEP, &TENANT, &model, &now, &levels],
        )
        .await
        .unwrap();
    (conn_id, model_id)
}

async fn seed_account_bridge_connection_and_model(env: &Env) -> (Uuid, String) {
    let conn_id = Uuid::now_v7();
    let secret_id = Uuid::now_v7();
    let model = "gpt-5-effort-test";
    let model_id = format!("account_bridge:{conn_id}:{model}");
    let encrypted = env
        .vault
        .seal(
            &secret_id,
            openmybot_domain::vault::SecretKind::Model,
            openmybot_domain::vault::SecretPrincipal::Actor(ActorId::new("alice")),
            openmybot_domain::vault::SecretPrincipal::Service(
                openmybot_domain::vault::ServiceId::new(conn_id.to_string()),
            ),
            &SecretBytes::new(b"{\"access\":\"tok\"}".to_vec()),
        )
        .unwrap();
    let now = OffsetDateTime::now_utc();
    let client = env.pool.get().await.unwrap();
    client
        .execute(
            "INSERT INTO public.account_bridge_connections (
                id, deployment_id, tenant_id, owner_user_id, name, connector_id, account_id,
                enabled, revision, credential_generation, auth_generation, state,
                current_secret_id, pending_operation_id, created_at, updated_at
             ) VALUES ($1,$2,$3,'alice','Bridge Effort','openai','acct-bridge',true,1,1,7,'missing',NULL,NULL,$4,$4)",
            &[&conn_id, &DEP, &TENANT, &now],
        )
        .await
        .unwrap();
    client
        .execute(
            "INSERT INTO public.account_bridge_secrets (
                id, connection_id, deployment_id, tenant_id, owner_user_id,
                credential_generation, encrypted_value, created_at
             ) VALUES ($1,$2,$3,$4,'alice',1,$5,$6)",
            &[&secret_id, &conn_id, &DEP, &TENANT, &encrypted, &now],
        )
        .await
        .unwrap();
    client
        .execute(
            "UPDATE public.account_bridge_connections SET state='ready', current_secret_id=$2 WHERE id=$1",
            &[&conn_id, &secret_id],
        )
        .await
        .unwrap();
    client
        .execute(
            "INSERT INTO public.account_bridge_model_catalogs (
                model_id, connection_id, deployment_id, tenant_id, owner_user_id,
                model, name, catalog_revision, retired, refreshed_at, created_at, updated_at
             ) VALUES ($1,$2,$3,$4,'alice',$5,'Bridge Model',1,false,$6,$6,$6)",
            &[&model_id, &conn_id, &DEP, &TENANT, &model, &now],
        )
        .await
        .unwrap();
    (conn_id, model_id)
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17; explicit include-ignored only"]
async fn thinking_effort_admission_enforces_whitelist_replay_exemption_and_corrupt_scope() {
    harness::with_temp_database(
        &harness::admin_config("thinking_effort_admission"),
        "effortadmit",
        |config| async move {
            let env = setup_env(config).await;
            let custom = env
                .models
                .create(
                    &auth(),
                    &CreateModelConnection {
                        name: "Custom Effort".to_owned(),
                        protocol: CustomModelProtocol::AnthropicMessages,
                        endpoint: "https://effort.example.test/v1".to_owned(),
                        model: "claude-custom".to_owned(),
                        enabled: true,
                        api_key: ModelApiKey::new(Zeroizing::new("SYNTH_EFFORT_KEY".to_owned()))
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
            let custom_v1 = RunModelSelection {
                connection_id: custom.id.clone(),
                expected_revision: custom.revision,
            };
            let custom_v2 = RunModelSelectionV2::new(
                ModelSelectionIntentSource::Custom,
                custom.id.clone(),
                custom.revision,
                format!("custom:{}", custom.id),
                1,
            )
            .unwrap();

            // 1. Legacy v1 without model_selection rejects any Some(effort).
            assert_eq!(
                env.directory
                    .begin_thread_run(legacy_req(
                        mint_thread(1),
                        "run-leg-reject",
                        None,
                        Some(ThinkingEffort::High),
                    ))
                    .await,
                Err(ThreadDirectoryError::InvalidInput {
                    field: "thinking_effort"
                })
            );

            // 2. Custom v1 & v2 fail closed when metadata row missing / NULL / '{}' / not in list.
            assert_eq!(
                env.directory
                    .begin_thread_run(legacy_req(
                        mint_thread(2),
                        "run-c1-missing",
                        Some(custom_v1.clone()),
                        Some(ThinkingEffort::High),
                    ))
                    .await,
                Err(ThreadDirectoryError::InvalidInput {
                    field: "thinking_effort"
                })
            );
            assert_eq!(
                env.directory
                    .begin_thread_run_v2(v2_req(
                        mint_thread(3),
                        "run-c2-missing",
                        custom_v2.clone(),
                        Some(ThinkingEffort::High),
                    ))
                    .await,
                Err(ThreadDirectoryError::InvalidInput {
                    field: "thinking_effort"
                })
            );

            let client = env.pool.get().await.unwrap();
            client
                .execute(
                    "INSERT INTO public.model_connection_metadata
                     (connection_id, deployment_id, tenant_id, owner_user_id, image_input, supported_thinking_efforts, default_thinking_effort, vendor_brand, updated_at)
                     VALUES ($1,$2,$3,'alice',true,NULL,NULL,'anthropic',clock_timestamp())",
                    &[&custom_uuid, &DEP, &TENANT],
                )
                .await
                .unwrap();
            assert_eq!(
                env.directory
                    .begin_thread_run_v2(v2_req(
                        mint_thread(4),
                        "run-c2-null",
                        custom_v2.clone(),
                        Some(ThinkingEffort::Low),
                    ))
                    .await,
                Err(ThreadDirectoryError::InvalidInput {
                    field: "thinking_effort"
                })
            );
            client
                .execute(
                    "UPDATE public.model_connection_metadata SET supported_thinking_efforts='{}'::text[] WHERE connection_id=$1",
                    &[&custom_uuid],
                )
                .await
                .unwrap();
            assert_eq!(
                env.directory
                    .begin_thread_run_v2(v2_req(
                        mint_thread(5),
                        "run-c2-empty",
                        custom_v2.clone(),
                        Some(ThinkingEffort::Low),
                    ))
                    .await,
                Err(ThreadDirectoryError::InvalidInput {
                    field: "thinking_effort"
                })
            );
            client
                .execute(
                    "UPDATE public.model_connection_metadata SET supported_thinking_efforts=ARRAY['low','high']::text[] WHERE connection_id=$1",
                    &[&custom_uuid],
                )
                .await
                .unwrap();
            assert_eq!(
                env.directory
                    .begin_thread_run_v2(v2_req(
                        mint_thread(6),
                        "run-c2-max",
                        custom_v2.clone(),
                        Some(ThinkingEffort::Max),
                    ))
                    .await,
                Err(ThreadDirectoryError::InvalidInput {
                    field: "thinking_effort"
                })
            );

            // Admitted custom v1 and v2 record exact rows in openbot_internal.run_thinking_efforts.
            let c1_thread = mint_thread(7);
            let c1_ok = legacy_req(
                c1_thread.clone(),
                "run-c1-ok",
                Some(custom_v1.clone()),
                Some(ThinkingEffort::High),
            );
            env.directory.begin_thread_run(c1_ok.clone()).await.unwrap();
            assert_eq!(
                run_effort_row(&env.pool, "run-c1-ok").await,
                Some((DEP.to_owned(), TENANT.to_owned(), "high".to_owned()))
            );
            let c2_thread = mint_thread(8);
            let c2_ok = v2_req(
                c2_thread.clone(),
                "run-c2-ok",
                custom_v2.clone(),
                Some(ThinkingEffort::High),
            );
            env.directory
                .begin_thread_run_v2(c2_ok.clone())
                .await
                .unwrap();
            assert_eq!(
                run_effort_row(&env.pool, "run-c2-ok").await,
                Some((DEP.to_owned(), TENANT.to_owned(), "high".to_owned()))
            );

            // Tighten metadata whitelist to empty: replay with original High MUST stay exempt!
            client
                .execute(
                    "UPDATE public.model_connection_metadata SET supported_thinking_efforts='{}'::text[] WHERE connection_id=$1",
                    &[&custom_uuid],
                )
                .await
                .unwrap();
            assert!(env.directory.begin_thread_run(c1_ok.clone()).await.unwrap().replayed);
            assert!(env.directory.begin_thread_run_v2(c2_ok.clone()).await.unwrap().replayed);
            assert_eq!(
                env.directory
                    .begin_thread_run(legacy_req(
                        c1_thread.clone(),
                        "run-c1-ok",
                        Some(custom_v1.clone()),
                        Some(ThinkingEffort::Low),
                    ))
                    .await,
                Err(ThreadDirectoryError::RequestConflict)
            );
            assert_eq!(
                env.directory
                    .begin_thread_run_v2(v2_req(
                        c2_thread.clone(),
                        "run-c2-ok",
                        custom_v2.clone(),
                        None,
                    ))
                    .await,
                Err(ThreadDirectoryError::RequestConflict)
            );

            // Wrong scope in openbot_internal.run_thinking_efforts returns Corrupt, never RequestConflict.
            client
                .execute(
                    "UPDATE openbot_internal.run_thinking_efforts SET deployment_id='wrong-dep' WHERE run_id='run-c2-ok'",
                    &[],
                )
                .await
                .unwrap();
            assert_eq!(
                env.directory.begin_thread_run_v2(c2_ok).await,
                Err(ThreadDirectoryError::Corrupt {
                    field: "run_thinking_effort"
                })
            );

            // 3. SDK Gateway v2 whitelist, admission, replay exemption, and conflict check.
            let (sdk_conn, sdk_model_id) = seed_sdk_connection_and_model(&env, None).await;
            let sdk_sel = RunModelSelectionV2::new(
                ModelSelectionIntentSource::SdkGateway,
                sdk_conn.to_string(),
                1,
                sdk_model_id.clone(),
                1,
            )
            .unwrap();
            assert_eq!(
                env.directory
                    .begin_thread_run_v2(v2_req(
                        mint_thread(20),
                        "run-sdk-null",
                        sdk_sel.clone(),
                        Some(ThinkingEffort::High),
                    ))
                    .await,
                Err(ThreadDirectoryError::InvalidInput {
                    field: "thinking_effort"
                })
            );
            client
                .execute(
                    "UPDATE public.sdk_gateway_model_catalogs SET thinking_levels='{}'::text[] WHERE model_id=$1",
                    &[&sdk_model_id],
                )
                .await
                .unwrap();
            assert_eq!(
                env.directory
                    .begin_thread_run_v2(v2_req(
                        mint_thread(21),
                        "run-sdk-empty",
                        sdk_sel.clone(),
                        Some(ThinkingEffort::High),
                    ))
                    .await,
                Err(ThreadDirectoryError::InvalidInput {
                    field: "thinking_effort"
                })
            );
            client
                .execute(
                    "UPDATE public.sdk_gateway_model_catalogs SET thinking_levels=ARRAY['low','high']::text[] WHERE model_id=$1",
                    &[&sdk_model_id],
                )
                .await
                .unwrap();
            assert_eq!(
                env.directory
                    .begin_thread_run_v2(v2_req(
                        mint_thread(22),
                        "run-sdk-max",
                        sdk_sel.clone(),
                        Some(ThinkingEffort::Max),
                    ))
                    .await,
                Err(ThreadDirectoryError::InvalidInput {
                    field: "thinking_effort"
                })
            );
            let sdk_thread = mint_thread(23);
            let sdk_ok = v2_req(
                sdk_thread.clone(),
                "run-sdk-ok",
                sdk_sel.clone(),
                Some(ThinkingEffort::High),
            );
            env.directory
                .begin_thread_run_v2(sdk_ok.clone())
                .await
                .unwrap();
            assert_eq!(
                run_effort_row(&env.pool, "run-sdk-ok").await,
                Some((DEP.to_owned(), TENANT.to_owned(), "high".to_owned()))
            );
            client
                .execute(
                    "UPDATE public.sdk_gateway_model_catalogs SET thinking_levels='{}'::text[] WHERE model_id=$1",
                    &[&sdk_model_id],
                )
                .await
                .unwrap();
            assert!(env.directory.begin_thread_run_v2(sdk_ok).await.unwrap().replayed);
            assert_eq!(
                env.directory
                    .begin_thread_run_v2(v2_req(
                        sdk_thread,
                        "run-sdk-ok",
                        sdk_sel,
                        Some(ThinkingEffort::Low),
                    ))
                    .await,
                Err(ThreadDirectoryError::RequestConflict)
            );

            // 4. AccountBridge v2 stays fail-closed for any Some(effort) while allowing None.
            let (bridge_conn, bridge_model_id) = seed_account_bridge_connection_and_model(&env).await;
            let bridge_sel = RunModelSelectionV2::new(
                ModelSelectionIntentSource::AccountBridge,
                bridge_conn.to_string(),
                1,
                bridge_model_id,
                1,
            )
            .unwrap();
            assert_eq!(
                env.directory
                    .begin_thread_run_v2(v2_req(
                        mint_thread(30),
                        "run-bridge-reject",
                        bridge_sel.clone(),
                        Some(ThinkingEffort::High),
                    ))
                    .await,
                Err(ThreadDirectoryError::InvalidInput {
                    field: "thinking_effort"
                })
            );
            env.directory
                .begin_thread_run_v2(v2_req(mint_thread(31), "run-bridge-none", bridge_sel, None))
                .await
                .unwrap();
            assert_eq!(run_effort_row(&env.pool, "run-bridge-none").await, None);

            drop(client);
            env.pool.close();
            Ok(())
        },
    )
    .await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17; explicit include-ignored only"]
async fn pending_input_preserves_thinking_effort_across_release_dispatch_and_withdrawn_anchor() {
    harness::with_temp_database(
        &harness::admin_config("thinking_effort_pending"),
        "effortpending",
        |config| async move {
            let env = setup_env(config).await;
            let custom = env
                .models
                .create(
                    &auth(),
                    &CreateModelConnection {
                        name: "Pending Effort".to_owned(),
                        protocol: CustomModelProtocol::AnthropicMessages,
                        endpoint: "https://effort.example.test/v1".to_owned(),
                        model: "claude-pending".to_owned(),
                        enabled: true,
                        api_key: ModelApiKey::new(Zeroizing::new("SYNTH_PENDING_KEY".to_owned()))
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
                     VALUES ($1,$2,$3,'alice',true,ARRAY['low','medium','high']::text[],'medium','anthropic',clock_timestamp())",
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
            let thread = mint_thread(40);
            let first = v2_req(thread.clone(), "run-fg-effort", sel.clone(), Some(ThinkingEffort::Low));
            assert!(matches!(
                env.directory.submit_thread_input(first, None).await.unwrap(),
                SubmitThreadInputAttempt::Accepted(ThreadInputOutcome::Started(_))
            ));

            // Busy thread rejects new queued input with unsupported thinking_effort immediately
            // and writes zero pending rows.
            let invalid_queued = v2_req(
                thread.clone(),
                "run-pend-invalid-effort",
                sel.clone(),
                Some(ThinkingEffort::Max),
            );
            assert_eq!(
                env.directory
                    .submit_thread_input(invalid_queued, None)
                    .await,
                Err(ThreadDirectoryError::InvalidInput {
                    field: "thinking_effort"
                })
            );
            let invalid_count: i64 = client
                .query_one(
                    "SELECT count(*) FROM openbot_internal.thread_pending_inputs WHERE run_id='run-pend-invalid-effort'",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(invalid_count, 0);

            // Queue pending input with Medium while foreground run occupies the thread.
            let queued = v2_req(
                thread.clone(),
                "run-pend-effort",
                sel.clone(),
                Some(ThinkingEffort::Medium),
            );
            assert!(matches!(
                env.directory
                    .submit_thread_input(queued.clone(), None)
                    .await
                    .unwrap(),
                SubmitThreadInputAttempt::Accepted(ThreadInputOutcome::Queued {
                    position: 1,
                    ..
                })
            ));
            let listed = env
                .directory
                .list_pending_inputs(&auth(), &thread)
                .await
                .unwrap();
            assert_eq!(listed.items.len(), 1);
            assert_eq!(listed.items[0].thinking_effort, Some(ThinkingEffort::Medium));

            // Shrinking the whitelist after acceptance still lets exact idempotent replay succeed.
            client
                .execute(
                    "UPDATE public.model_connection_metadata SET supported_thinking_efforts=ARRAY['low','high']::text[], default_thinking_effort='high' WHERE connection_id=$1",
                    &[&custom_uuid],
                )
                .await
                .unwrap();
            assert!(matches!(
                env.directory
                    .submit_thread_input(queued.clone(), None)
                    .await
                    .unwrap(),
                SubmitThreadInputAttempt::Accepted(ThreadInputOutcome::Queued {
                    position: 1,
                    ..
                })
            ));
            client
                .execute(
                    "UPDATE public.model_connection_metadata SET supported_thinking_efforts=ARRAY['low','medium','high']::text[], default_thinking_effort='medium' WHERE connection_id=$1",
                    &[&custom_uuid],
                )
                .await
                .unwrap();

            // Duplicate check: exact effort replays Queued; differing effort or None conflicts.
            assert!(matches!(
                env.directory
                    .submit_thread_input(queued.clone(), None)
                    .await
                    .unwrap(),
                SubmitThreadInputAttempt::Accepted(ThreadInputOutcome::Queued { .. })
            ));
            assert_eq!(
                env.directory
                    .submit_thread_input(
                        v2_req(
                            thread.clone(),
                            "run-pend-effort",
                            sel.clone(),
                            Some(ThinkingEffort::High),
                        ),
                        None,
                    )
                    .await,
                Err(ThreadDirectoryError::RequestConflict)
            );
            assert_eq!(
                env.directory
                    .submit_thread_input(
                        v2_req(thread.clone(), "run-pend-effort", sel.clone(), None),
                        None,
                    )
                    .await,
                Err(ThreadDirectoryError::RequestConflict)
            );

            // Queue a second input to withdraw and anchor the existing withdrawn duplicate-check behavior.
            let withdrawn_req = v2_req(
                thread.clone(),
                "run-withdrawn-effort",
                sel.clone(),
                Some(ThinkingEffort::High),
            );
            env.directory
                .submit_thread_input(withdrawn_req.clone(), None)
                .await
                .unwrap();
            assert_eq!(
                env.directory
                    .withdraw_pending_input(&auth(), &thread, &RunId::new("run-withdrawn-effort"))
                    .await
                    .unwrap()
                    .state,
                PendingInputState::Withdrawn
            );
            assert!(matches!(
                env.directory
                    .submit_thread_input(withdrawn_req, None)
                    .await
                    .unwrap(),
                SubmitThreadInputAttempt::Accepted(ThreadInputOutcome::Queued { .. })
            ));
            assert_eq!(
                env.directory
                    .submit_thread_input(
                        v2_req(
                            thread.clone(),
                            "run-withdrawn-effort",
                            sel,
                            Some(ThinkingEffort::Low),
                        ),
                        None,
                    )
                    .await,
                Err(ThreadDirectoryError::RequestConflict)
            );

            // Hold via stop_thread_work(None), then release_pending_input preserves thinking_effort.
            env.directory
                .stop_thread_work(&auth(), &thread, None)
                .await
                .unwrap();
            assert_eq!(
                env.directory
                    .release_pending_input(&auth(), &thread, &RunId::new("run-pend-effort"))
                    .await
                    .unwrap()
                    .state,
                PendingInputState::Pending
            );
            let after_release = env
                .directory
                .list_pending_inputs(&auth(), &thread)
                .await
                .unwrap();
            assert_eq!(after_release.items.len(), 1);
            assert_eq!(
                after_release.items[0].thinking_effort,
                Some(ThinkingEffort::Medium)
            );

            // Finish foreground run -> dispatcher starts the pending input with exact thinking_effort.
            let dispatcher = Arc::new(PendingInputDispatcher::new(
                Arc::new(env.directory.clone()),
                Arc::new(NoArtifactAdministration),
            ));
            let runtime = PostgresRunRuntime::new(
                env.pool.clone(),
                "thinking-effort-runtime".into(),
                time::Duration::seconds(30),
                DEFAULT_DISPATCH_CLAIM_DURATION,
                RecoveryReadGate::outside_recovery_domain(
                    &env.pool,
                    &DeploymentId::new(DEP),
                    &TenantId::new(TENANT),
                ),
            )
            .unwrap()
            .with_pending_input_dispatcher(dispatcher.clone());
            let claim = runtime.claim_dispatch().await.unwrap().unwrap();
            assert_eq!(claim.lease().run_id(), &RunId::new("run-fg-effort"));
            let lease = runtime.acknowledge_dispatch(&claim).await.unwrap();
            runtime
                .finish_run(
                    &lease,
                    1,
                    RunTerminal::Failed(RunFailureCode::ProviderUnavailable),
                )
                .await
                .unwrap();
            assert_eq!(
                run_effort_row(&env.pool, "run-pend-effort").await,
                Some((DEP.to_owned(), TENANT.to_owned(), "medium".to_owned()))
            );
            drop(client);
            drop(runtime);
            drop(dispatcher);
            env.pool.close();
            Ok(())
        },
    )
    .await;
}
