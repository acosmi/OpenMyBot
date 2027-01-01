//! Real PostgreSQL 17.11 + Vault + owned TLS + `enroll_token_owner` acceptance for SDK Gateway v2 run acceptance and context projection (`spec revision R489`).
#![cfg(feature = "server-runtime")]
#![allow(dead_code)]

#[path = "harness/mod.rs"]
mod harness;
#[path = "support/recovery_admission.rs"]
mod recovery_admission;

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use openmybot_application::model_connections::ModelConnectionAdministration;
use openmybot_application::provider::{
    RemoteAguiEventStream, RemoteAguiTransport, RemoteAguiTransportError,
};
use openmybot_application::use_cases::thread::{begin_thread_run_v2, submit_thread_input};
use openmybot_application::{
    AgentContextSource, BeginThreadRunV2Request, NoArtifactAdministration, ProviderRoute,
    RunCostBudgetAdministration, RunCostCap, RunExecutionLease, ThreadDirectory,
    ThreadDirectoryError,
};
use openmybot_contracts::auth::{AuthContext, AuthContextBuilder, AuthGeneration, Role};
use openmybot_contracts::command::{BeginThreadRunV2, ThreadInputOutcome, ThreadRunAnchor};
use openmybot_contracts::error::{AppError, ErrorCode};
use openmybot_contracts::ids::thread::ThreadIdentity;
use openmybot_contracts::ids::{ActorId, BotId, ChannelId, DeploymentId, RunId, TenantId};
use openmybot_contracts::model_connections::{
    CreateModelConnection, CustomModelProtocol, ModelApiKey,
};
use openmybot_contracts::recovery::{
    RecoveryAdmissionLease, RecoveryAdmissionPurpose, RecoveryAdmissionWitness, RestoreCohortRef,
};
use openmybot_contracts::request_binding::{
    BorrowedServerSessionEpoch, GatewayAuthorizationCallbackUrlInvocation,
    GatewayAuthorizationCallbackUrlPort, GatewayAuthorizationCallbackUrlReceiver,
    GatewayAuthorizationHostObservation, GatewayAuthorizationHostTailFactory,
    GatewayAuthorizationHostTailWitness, GatewayAuthorizationHostTarget,
    GatewayAuthorizationSessionFacts, HostRequestBindingError, HostRequestBindingGuard,
    HostRequestBindingIdentity, HostRequestBindingKind, RequestBindingIssuer,
    RequestBindingOwnerLease, RequestBindingOwnerObservation, VerifiedHostRequestBinding,
};
use openmybot_contracts::sdk_gateway_model_catalog::SdkGatewayModelProtocol;
use openmybot_contracts::versioned_model_selection::{
    ModelSelectionIntentSource, RunModelSelectionV2,
};
use openmybot_domain::thread::FencingToken;
use openmybot_domain::vault::{KeyVersion, SecretBytes, WrappingKey};
use openmybot_infra::artifact_registry::ArtifactDatasetRegistry;
use openmybot_infra::auth::single_user::{SINGLE_USER_ACTOR_ID, SINGLE_USER_EMAIL};
use openmybot_infra::db::{
    fresh,
    pool::{self, DatabaseConfig},
    tables::run_model_selection_v2_snapshots,
};
use openmybot_infra::gateway_account::{GatewayAccountClient, GatewayDesktopMetadata};
use openmybot_infra::gateway_authority::{GatewayConnectionReceipt, PostgresGatewayAccounts};
use openmybot_infra::gateway_transport::{
    GatewayAttempt, GatewayFenceError, GatewayHttpAuthority, GatewayHttpOutcomes,
    GatewayHttpPermit, GatewayOAuthEndpoints, GatewayOAuthProfile, GatewayRequestDescriptor,
    GatewayRequestKind, GatewayTransportFactory, GatewayTransportLimits, VerifiedGatewayEndpoints,
};
use openmybot_infra::model_connections::PostgresModelConnections;
use openmybot_infra::net::safe_http::{
    CidrAllowlist, DnsResolver, DnsUnavailable, EgressPolicy, SafeDialer,
};
use openmybot_infra::provider::context::PostgresAgentContextSource;
use openmybot_infra::recovery_control::RecoveryReadGate;
use openmybot_infra::run_cost_budget::PostgresRunCostBudgetAdministration;
use openmybot_infra::thread_directory::PostgresThreadDirectory;
use openmybot_infra::vault::CredentialRecordVault;
use openmybot_infra::{
    GatewayAuthorizationCancellationToken, GatewayAuthorizationJournal,
    GatewayAuthorizationJournalRuntimeOwner,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::json;
use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{
    Arc, Mutex, OnceLock, Weak,
    atomic::{AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::Zeroizing;

include!("gateway_sdk_transport/tls.rs");

const DEP: &str = "sdk-v2-runtime-dep";
const TENANT: &str = "sdk-v2-runtime-tenant";
const ACTOR: &str = SINGLE_USER_ACTOR_ID;
const INSTALLATION_ID: &str = "4848484848484848484848484848484848484848484848484848484848484848";
const ACCOUNT_ID: &str = "owned-sdk-account";
const ORG_ID: &str = "owned-sdk-org";

#[derive(Default)]
struct Outcomes(Mutex<Vec<GatewayAttempt>>);

impl GatewayHttpOutcomes for Outcomes {
    fn started(&self, attempt: GatewayAttempt) {
        self.0.lock().unwrap().push(attempt);
    }
}

struct DiscoveryPermit;

#[async_trait]
impl GatewayHttpPermit for DiscoveryPermit {
    async fn release_after_headers(self: Box<Self>) -> Result<(), GatewayFenceError> {
        Ok(())
    }
}

struct DiscoveryOnlyAuthority;

#[async_trait]
impl GatewayHttpAuthority for DiscoveryOnlyAuthority {
    async fn before_request(
        &self,
        request: GatewayRequestDescriptor,
        _cancel: CancellationToken,
    ) -> Result<Box<dyn GatewayHttpPermit>, GatewayFenceError> {
        match request.kind() {
            GatewayRequestKind::OAuthDiscovery => Ok(Box::new(DiscoveryPermit)),
            _ => Err(GatewayFenceError::Refused),
        }
    }
}

struct CountingLocalhostDns {
    port: u16,
    calls: AtomicUsize,
}

#[async_trait]
impl DnsResolver for CountingLocalhostDns {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, DnsUnavailable> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if host != "idp.test" || port != self.port {
            return Err(DnsUnavailable);
        }
        Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
    }
}

#[derive(Default)]
struct CallbackUrlCapture(Mutex<Option<String>>);

impl GatewayAuthorizationCallbackUrlReceiver for CallbackUrlCapture {
    fn accept_url(&self, url: &str) -> Result<(), HostRequestBindingError> {
        let mut slot = self.0.lock().unwrap();
        if slot.is_some() {
            return Err(HostRequestBindingError::Unavailable);
        }
        *slot = Some(url.to_owned());
        Ok(())
    }
}

struct TestHostState {
    pool: pool::DatabasePool,
    journal: OnceLock<Weak<GatewayAuthorizationJournal>>,
    callback_sink: Arc<CallbackUrlCapture>,
    expected_auth: AuthContext,
}

#[derive(Clone)]
struct TestHostTail {
    state: Weak<TestHostState>,
    owner: RequestBindingOwnerObservation,
    issuer: RequestBindingIssuer,
    original: AuthContext,
}

impl GatewayAuthorizationHostTailFactory for TestHostTail {
    fn witness(
        &self,
        auth: &AuthContext,
        session: Option<GatewayAuthorizationSessionFacts>,
        deadline: Instant,
    ) -> Result<Box<dyn GatewayAuthorizationHostTailWitness>, HostRequestBindingError> {
        if session.is_some() {
            return Err(HostRequestBindingError::NotCurrent);
        }
        self.verify_current(auth, deadline)?;
        Ok(Box::new(self.clone()))
    }
}

impl GatewayAuthorizationHostTailWitness for TestHostTail {
    fn verify_current(
        &self,
        auth: &AuthContext,
        deadline: Instant,
    ) -> Result<(), HostRequestBindingError> {
        if Instant::now() >= deadline || !self.owner.is_current() || auth != &self.original {
            return Err(HostRequestBindingError::NotCurrent);
        }
        let binding = auth
            .request_binding()
            .ok_or(HostRequestBindingError::Missing)?;
        if !self.issuer.owns_identity(binding.identity()) {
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
        if !journal.matches_pool_scope(&state.pool, auth.deployment(), auth.tenant()) {
            return Err(HostRequestBindingError::Unavailable);
        }
        Ok(())
    }
}

struct TestCallbackPort {
    state: Weak<TestHostState>,
    owner: RequestBindingOwnerObservation,
    issuer: RequestBindingIssuer,
    identity: HostRequestBindingIdentity,
    original: AuthContext,
}

impl GatewayAuthorizationCallbackUrlPort for TestCallbackPort {
    fn handoff(
        &self,
        auth: &AuthContext,
        target: &dyn GatewayAuthorizationHostTarget,
        invocation: GatewayAuthorizationCallbackUrlInvocation<'_>,
        deadline: Instant,
    ) -> Result<(), HostRequestBindingError> {
        if Instant::now() >= deadline
            || !self.owner.is_current()
            || auth != &self.original
            || !target.matches_auth(auth)
        {
            return Err(HostRequestBindingError::NotCurrent);
        }
        let state = self
            .state
            .upgrade()
            .ok_or(HostRequestBindingError::NotCurrent)?;
        invocation.deliver_to(&self.issuer, &self.identity, state.callback_sink.as_ref())
    }
}

struct TestHostGuard {
    state: Weak<TestHostState>,
    owner: RequestBindingOwnerObservation,
    issuer: RequestBindingIssuer,
}

struct TestNormalAdmission(AuthContext);

impl RecoveryAdmissionWitness for TestNormalAdmission {
    fn purpose(&self) -> RecoveryAdmissionPurpose {
        RecoveryAdmissionPurpose::Normal
    }

    fn verify_current_before(
        &self,
        _binding: &VerifiedHostRequestBinding,
        auth: &AuthContext,
        deadline: Instant,
    ) -> Result<(), HostRequestBindingError> {
        if Instant::now() >= deadline {
            return Err(HostRequestBindingError::Unavailable);
        }
        if auth == &self.0 {
            Ok(())
        } else {
            Err(HostRequestBindingError::NotCurrent)
        }
    }

    fn restore_cohort(&self) -> Option<RestoreCohortRef> {
        None
    }
}

impl HostRequestBindingGuard for TestHostGuard {
    fn borrow_recovery_admission_before<'a>(
        &'a self,
        _binding: &'a VerifiedHostRequestBinding,
        auth: &'a AuthContext,
        deadline: Instant,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<RecoveryAdmissionLease<'a>, HostRequestBindingError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            if Instant::now() >= deadline || !self.owner.is_current() {
                return Err(HostRequestBindingError::Unavailable);
            }
            let state = self
                .state
                .upgrade()
                .ok_or(HostRequestBindingError::NotCurrent)?;
            if &state.expected_auth != auth {
                return Err(HostRequestBindingError::NotCurrent);
            }
            Ok(Box::new(TestNormalAdmission(auth.clone())) as RecoveryAdmissionLease<'a>)
        })
    }

    fn borrow_gateway_authorization_host_before<'a>(
        &'a self,
        auth: &'a AuthContext,
        target: &'a dyn GatewayAuthorizationHostTarget,
        deadline: Instant,
    ) -> Result<GatewayAuthorizationHostObservation<'a>, HostRequestBindingError> {
        if !self.owner.is_current() || Instant::now() >= deadline {
            return Err(HostRequestBindingError::NotCurrent);
        }
        let state = self
            .state
            .upgrade()
            .ok_or(HostRequestBindingError::NotCurrent)?;
        if &state.expected_auth != auth {
            return Err(HostRequestBindingError::NotCurrent);
        }
        let journal = state
            .journal
            .get()
            .and_then(Weak::upgrade)
            .ok_or(HostRequestBindingError::Unavailable)?;
        if !journal.matches_pool_scope(&state.pool, auth.deployment(), auth.tenant())
            || !journal.matches_host_target(target)
            || !target.matches_auth(auth)
        {
            return Err(HostRequestBindingError::Unavailable);
        }
        let binding = auth
            .request_binding()
            .ok_or(HostRequestBindingError::Missing)?;
        if binding.kind() != HostRequestBindingKind::ServerSingleUserOwner
            || !self.issuer.owns_identity(binding.identity())
        {
            return Err(HostRequestBindingError::NotCurrent);
        }
        let tail = TestHostTail {
            state: self.state.clone(),
            owner: self.owner.clone(),
            issuer: self.issuer.clone(),
            original: auth.clone(),
        };
        tail.verify_current(auth, deadline)?;
        let no_session_epoch: Option<BorrowedServerSessionEpoch<'a>> = None;
        GatewayAuthorizationHostObservation::with_callback_port(
            HostRequestBindingKind::ServerSingleUserOwner,
            binding.identity().clone(),
            no_session_epoch,
            Box::new(tail),
            Box::new(TestCallbackPort {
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
    ) -> Pin<Box<dyn Future<Output = Result<(), HostRequestBindingError>> + Send + 'a>> {
        self.verify_current_before(auth, Instant::now() + Duration::from_secs(5))
    }

    fn verify_current_before<'a>(
        &'a self,
        auth: &'a AuthContext,
        deadline: Instant,
    ) -> Pin<Box<dyn Future<Output = Result<(), HostRequestBindingError>> + Send + 'a>> {
        Box::pin(async move {
            if !self.owner.is_current() || Instant::now() >= deadline {
                return Err(HostRequestBindingError::NotCurrent);
            }
            let state = self
                .state
                .upgrade()
                .ok_or(HostRequestBindingError::NotCurrent)?;
            if &state.expected_auth != auth {
                return Err(HostRequestBindingError::NotCurrent);
            }
            let row = state
                .pool
                .get()
                .await
                .map_err(|_| HostRequestBindingError::Unavailable)?
                .query_opt(
                    "SELECT 1 FROM public.users u WHERE u.id=$1 AND coalesce(u.auth_generation,0)=$2",
                    &[&ACTOR, &(auth.auth_generation().get() as i64)],
                )
                .await
                .map_err(|_| HostRequestBindingError::Unavailable)?;
            if row.is_none() || !self.owner.is_current() {
                return Err(HostRequestBindingError::NotCurrent);
            }
            Ok(())
        })
    }
}

fn json_plan_status(status: u16, body: String) -> ResponsePlan {
    let mut plan = ResponsePlan::ok(body);
    plan.status = status;
    plan.content_type = "application/json";
    plan
}

fn metadata_json() -> String {
    json!({
        "issuer": "OWNED_ORIGIN",
        "authorization_endpoint": "OWNED_ORIGIN/oauth/desktop/authorize",
        "token_endpoint": "OWNED_ORIGIN/oauth/desktop/token",
        "registration_endpoint": "OWNED_ORIGIN/oauth/desktop/register",
        "revocation_endpoint": "OWNED_ORIGIN/oauth/desktop/revoke",
        "scopes_supported": ["ai", "account"],
        "response_types_supported": ["code"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "crabcode_auth_contract_version": 2,
        "gateway_error_contract_version": 1
    })
    .to_string()
}

fn profile_json() -> String {
    json!({
        "id": ACCOUNT_ID,
        "uuid": ACCOUNT_ID,
        "account": {"uuid": ACCOUNT_ID, "email": "must-not-persist@example.test"},
        "organization": {"uuid": ORG_ID},
        "name": "Owned SDK User"
    })
    .to_string()
}

async fn fetch_desktop_metadata(tls: &TlsFixture, origin: &str) -> GatewayDesktopMetadata {
    let oauth = GatewayOAuthEndpoints::new(
        GatewayOAuthProfile::Desktop,
        &format!("{origin}/oauth/desktop/register"),
        &format!("{origin}/oauth/desktop/token"),
        Some(&format!("{origin}/oauth/desktop/revoke")),
    )
    .unwrap();
    let factory = GatewayTransportFactory::new(
        tls.dialer_with(false, true),
        VerifiedGatewayEndpoints::new(origin, None, Some(oauth)).unwrap(),
        GatewayTransportLimits::new(Duration::from_secs(10), 65536).unwrap(),
    );
    let transport = factory
        .for_operation(
            Arc::new(DiscoveryOnlyAuthority),
            Arc::new(Outcomes::default()),
            tokio::time::Instant::now() + Duration::from_secs(15),
            Duration::from_secs(2),
        )
        .unwrap();
    GatewayAccountClient::new(origin, transport)
        .unwrap()
        .fetch_metadata(CancellationToken::new())
        .await
        .unwrap()
}

async fn enroll_via_journal_enroll_token_owner(
    pool: &pool::DatabasePool,
    tls: &TlsFixture,
    accounts: &PostgresGatewayAccounts,
) -> GatewayConnectionReceipt {
    let origin = tls.endpoint();
    let (owner_lease, issuer) =
        RequestBindingOwnerLease::for_trusted_host(HostRequestBindingKind::ServerSingleUserOwner);
    let base_auth = AuthContextBuilder::from_verified_session(
        DeploymentId::new(DEP),
        TenantId::new(TENANT),
        ActorId::new(ACTOR),
        AuthGeneration::new(7),
        true,
    )
    .with_roles([Role::Admin, Role::User])
    .build();
    let callback_sink = Arc::new(CallbackUrlCapture::default());
    let state = Arc::new(TestHostState {
        pool: pool.clone(),
        journal: OnceLock::new(),
        callback_sink: callback_sink.clone(),
        expected_auth: base_auth.clone(),
    });
    let guard = Arc::new(TestHostGuard {
        state: Arc::downgrade(&state),
        owner: issuer.observation(),
        issuer: issuer.clone(),
    });
    let binding = issuer.bind_single_user_owner(&base_auth, guard).unwrap();
    let host_auth = base_auth.with_verified_request_binding(binding).unwrap();

    let runtime_owner = Arc::new(
        GatewayAuthorizationJournalRuntimeOwner::new(
            pool.clone(),
            DeploymentId::new(DEP),
            TenantId::new(TENANT),
            INSTALLATION_ID,
        )
        .unwrap(),
    );
    let journal = Arc::new(
        GatewayAuthorizationJournal::new(
            pool.clone(),
            DeploymentId::new(DEP),
            TenantId::new(TENANT),
            SecretBytes::new(vec![0x49; 32]),
            &runtime_owner,
        )
        .unwrap(),
    );
    journal.enroll_host_issuer(&issuer).unwrap();
    state.journal.set(Arc::downgrade(&journal)).unwrap();

    let metadata = fetch_desktop_metadata(tls, &origin).await;
    let oauth = GatewayOAuthEndpoints::new(
        GatewayOAuthProfile::Desktop,
        &format!("{origin}/oauth/desktop/register"),
        &format!("{origin}/oauth/desktop/token"),
        Some(&format!("{origin}/oauth/desktop/revoke")),
    )
    .unwrap();
    let factory = GatewayTransportFactory::new(
        tls.dialer_with(false, true),
        VerifiedGatewayEndpoints::new(&origin, None, Some(oauth)).unwrap(),
        GatewayTransportLimits::new(Duration::from_secs(10), 65536).unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(45);
    let wait_owner = journal
        .start_callback(
            &host_auth,
            metadata,
            GatewayAuthorizationCancellationToken::new(),
            deadline,
            &factory,
        )
        .await
        .unwrap();

    let authorize_url = callback_sink.0.lock().unwrap().clone().unwrap();
    let parsed_auth = url::Url::parse(&authorize_url).unwrap();
    let mut state_param = None;
    let mut redirect_uri = None;
    for (k, v) in parsed_auth.query_pairs() {
        if k == "state" {
            state_param = Some(v.into_owned());
        } else if k == "redirect_uri" {
            redirect_uri = Some(v.into_owned());
        }
    }
    let state_param = state_param.unwrap();
    let redirect_parsed = url::Url::parse(&redirect_uri.unwrap()).unwrap();
    let callback_port = redirect_parsed.port().unwrap();

    let wait_fut = journal.wait_callback(&host_auth, wait_owner);
    let deliver_fut = async move {
        let mut stream = TcpStream::connect(("127.0.0.1", callback_port))
            .await
            .unwrap();
        let req = format!(
            "GET /callback?state={state_param}&code=owned-auth-code-090 HTTP/1.1\r\nHost: 127.0.0.1:{callback_port}\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let _ = (&mut stream).take(4096).read_to_end(&mut buf).await;
    };
    let (verified_res, ()) = tokio::join!(wait_fut, deliver_fut);
    let verified_code = verified_res.unwrap();

    let token_owner = journal
        .dispatch_token(&host_auth, verified_code, &factory)
        .await
        .unwrap();
    let outcomes = Arc::new(Outcomes::default());
    let receipt = journal
        .enroll_token_owner(
            &host_auth,
            token_owner,
            accounts,
            "Owned SDK Gateway",
            outcomes,
        )
        .await
        .unwrap();
    owner_lease.close();
    drop(runtime_owner);
    receipt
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

async fn assemble_dataset_binding(
    pool: &pool::DatabasePool,
    config: &DatabaseConfig,
    vault: &CredentialRecordVault,
    gate: &RecoveryReadGate,
) -> (
    openmybot_infra::application_assembly::PostgresApplicationAssembly,
    Arc<openmybot_infra::model_dataset::PostgresModelDatasetBinding>,
) {
    use openmybot_infra::application_assembly::{
        ChannelRoutingProviderInput, PostgresApplicationAssemblyInput,
        assemble_postgres_application,
    };
    let policy_store = openmybot_infra::policy::PolicyStore::postgres(pool.clone(), None);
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
        audit_key: SecretBytes::new(vec![0x64; 32]),
        remote_assertions: Arc::new(
            openmybot_domain::remote_callback::RemoteRunAssertionSigner::new(vec![0x65; 32])
                .unwrap(),
        ),
        mcp_oauth_state_key: SecretBytes::new(vec![0x66; 32]),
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
    (assembly, binding)
}

fn user_auth(generation: u64) -> AuthContext {
    recovery_admission::outside_domain(
        AuthContextBuilder::from_verified_session(
            DeploymentId::new(DEP),
            TenantId::new(TENANT),
            ActorId::new(ACTOR),
            AuthGeneration::new(generation),
            false,
        )
        .with_roles([Role::Admin, Role::User])
        .build(),
    )
}

fn v2_command(
    index: u64,
    thread_id: openmybot_contracts::ids::ThreadId,
    anchor: ThreadRunAnchor,
    selection: RunModelSelectionV2,
    message: &str,
) -> BeginThreadRunV2 {
    BeginThreadRunV2 {
        artifact_refs: Vec::new(),
        thread_id,
        run_id: RunId::new(format!("sdk-v2-run-{index}")),
        bot_id: BotId::new("bot"),
        anchor,
        message: message.to_owned(),
        selected_skill_slugs: Vec::new(),
        model_selection: selection,
        thinking_effort: None,
    }
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17.11 and owned TLS; explicit include-ignored only"]
async fn sdk_gateway_v2_accept_snapshot_replay_context_and_error_matrix_with_enroll_token_owner() {
    let admin = harness::admin_config("sdk_gateway_v2_runtime");
    harness::with_temp_database(&admin, "sdkgatewayv2runtime", |config: DatabaseConfig| async move {
        let config = config.with_max_pool_size(12);
        let pool = pool::connect(&config).await.unwrap();
        let mut c = pool.get().await.unwrap();
        fresh::apply(&mut c).await.unwrap();
        c.batch_execute(&format!(
            "INSERT INTO public.users(id,email,auth_generation) VALUES
               ('{ACTOR}','{SINGLE_USER_EMAIL}',7),
               ('bob','bob@example.test',3);
             INSERT INTO public.user_roles(user_id,role) VALUES
               ('{ACTOR}','admin'),
               ('bob','user');
             INSERT INTO public.agents(id,name,type,configuration) VALUES
               ('bot','Bot','built_in','{{\"systemPrompt\":\"Standing prompt.\",\"providerSource\":\"managed\"}}');
             INSERT INTO public.agent_profiles(agent_id,owner_user_id,title,role_description,avatar_seed,visibility) VALUES
               ('bot','{ACTOR}','Bot','','seed','public');
             INSERT INTO public.channels(id,name,description,suggested_prompts,allowed_groups) VALUES
               ('channel','Channel','',ARRAY[]::text[],ARRAY[]::text[]);
             INSERT INTO public.channel_memberships(channel_id,user_id) VALUES
               ('channel','{ACTOR}');
             INSERT INTO public.channel_agents(channel_id,agent_id) VALUES
               ('channel','bot');"
        ))
        .await
        .unwrap();
        drop(c);

        // 5 TLS responses drive full PKCE + dynamic registration + token exchange + enroll_token_owner:
        // 1) metadata discovery, 2) dynamic client registration, 3) token exchange,
        // 4) enrollment metadata re-check, 5) enrollment Bearer profile fetch.
        let tls = TlsFixture::new(vec![
            json_plan_status(200, metadata_json()),
            json_plan_status(201, json!({"client_id": "owned-registration-client"}).to_string()),
            json_plan_status(
                200,
                json!({
                    "access_token": "QA_SDK_ACCESS_090",
                    "refresh_token": "QA_SDK_REFRESH_090",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "scope": "ai account"
                })
                .to_string(),
            ),
            json_plan_status(200, metadata_json()),
            json_plan_status(200, profile_json()),
        ])
        .await;
        let origin = tls.endpoint();

        let vault = CredentialRecordVault::single_key(
            TenantId::new(TENANT),
            KeyVersion::new(1),
            WrappingKey::from_bytes(vec![0x61; 32]).unwrap(),
        );
        let gate = RecoveryReadGate::outside_recovery_domain(
            &pool,
            &DeploymentId::new(DEP),
            &TenantId::new(TENANT),
        );
        let accept_dns = Arc::new(CountingLocalhostDns {
            port: tls.address.port(),
            calls: AtomicUsize::new(0),
        });
        let counted_dialer = SafeDialer::with_extra_roots(
            EgressPolicy::new(CidrAllowlist::parse_exact(["127.0.0.1/32"]).unwrap()),
            accept_dns.clone(),
            [tls.root.clone()],
        )
        .unwrap();
        let accounts = Arc::new(
            PostgresGatewayAccounts::new(
                pool.clone(),
                vault.clone(),
                DeploymentId::new(DEP),
                TenantId::new(TENANT),
                SecretBytes::new(vec![0x62; 32]),
                counted_dialer,
                &origin,
                gate.clone(),
            )
            .unwrap(),
        );

        let receipt = enroll_via_journal_enroll_token_owner(&pool, &tls, &accounts).await;
        assert_eq!(receipt.revision(), 1);
        assert_eq!(receipt.credential_generation(), 1);
        let conn_id = receipt.id();
        let conn_id_str = conn_id.to_string();

        // Record post-enrollment network counters: accept, replay, and context projection must add ZERO!
        let tls_after_enroll = tls.count();
        assert_eq!(tls_after_enroll, 5);
        let dns_after_enroll = accept_dns.calls.load(Ordering::SeqCst);

        // Seed two SDK Gateway catalog entries:
        // - openai_chat_completions with refreshed_at 48h in the past (> 24h must still be accepted!)
        // - anthropic_messages with current refreshed_at
        let openai_model = "gpt-5-mini";
        let openai_model_id = format!("sdk_gateway:{conn_id}:{openai_model}");
        let anthropic_model = "claude-sonnet-4";
        let anthropic_model_id = format!("sdk_gateway:{conn_id}:{anthropic_model}");
        {
            let client = pool.get().await.unwrap();
            client
                .execute(
                    "INSERT INTO public.sdk_gateway_model_catalogs(
                        model_id,connection_id,deployment_id,tenant_id,owner_user_id,model,protocol,
                        name,image_input,request_betas,catalog_revision,retired,refreshed_at,
                        created_at,updated_at
                     ) VALUES
                     ($1,$2,$3,$4,$8,$5,'openai_chat_completions','GPT-5 Mini',true,'',1,false,
                      clock_timestamp() - interval '48 hours',clock_timestamp(),clock_timestamp()),
                     ($6,$2,$3,$4,$8,$7,'anthropic_messages','Claude Sonnet 4',NULL,'prompt-caching-2024-07-31',1,false,
                      clock_timestamp(),clock_timestamp(),clock_timestamp())",
                    &[
                        &openai_model_id,
                        &conn_id,
                        &DEP,
                        &TENANT,
                        &openai_model,
                        &anthropic_model_id,
                        &anthropic_model,
                        &ACTOR,
                    ],
                )
                .await
                .unwrap();
        }

        let registry = Arc::new(
            ArtifactDatasetRegistry::from_server(
                pool.clone(),
                &DeploymentId::new(DEP),
                &TenantId::new(TENANT),
            )
            .await
            .unwrap(),
        );
        let (assembly, dataset_binding) =
            assemble_dataset_binding(&pool, &config, &vault, &gate).await;
        dataset_binding.enroll_original_registry(&registry).unwrap();

        // Directory WITHOUT SDK Gateway accounts (Server assembly) vs WITH SDK Gateway accounts (Desktop Local assembly).
        let server_directory = PostgresThreadDirectory::with_runtime(
            pool.clone(),
            config.clone(),
            "sdk-v2-server-dir".into(),
            time::Duration::seconds(30),
            gate.clone(),
        )
        .unwrap()
        .with_model_dataset_binding(dataset_binding.clone())
        .unwrap();

        let desktop_directory = PostgresThreadDirectory::with_runtime(
            pool.clone(),
            config.clone(),
            "sdk-v2-desktop-dir".into(),
            time::Duration::seconds(30),
            gate.clone(),
        )
        .unwrap()
        .with_model_dataset_binding(dataset_binding.clone())
        .unwrap()
        .with_sdk_gateway_accounts(accounts.clone(), &origin)
        .unwrap();

        let context = PostgresAgentContextSource::new(
            pool.clone(),
            DeploymentId::new(DEP),
            TenantId::new(TENANT),
            Some(64),
        )
        .unwrap()
        .with_model_dataset_binding(dataset_binding.clone())
        .unwrap();

        let mint_thread = |n: u8| {
            ThreadIdentity::new(&DeploymentId::new(DEP)).mint_from_entropy([n; 16])
        };
        let valid_openai_sel = RunModelSelectionV2::new(
            ModelSelectionIntentSource::SdkGateway,
            conn_id_str.clone(),
            1,
            openai_model_id.clone(),
            1,
        )
        .unwrap();
        let valid_anthropic_sel = RunModelSelectionV2::new(
            ModelSelectionIntentSource::SdkGateway,
            conn_id_str.clone(),
            1,
            anthropic_model_id.clone(),
            1,
        )
        .unwrap();

        // --- 1. Unassembled ThreadDirectory (Server) rejects SdkGateway with 400 malformed_payload (model_selection) ---
        // Also test on an already-busy conversation to verify SubmitThreadInput does NOT enqueue sdk_gateway on Server!
        let custom_models = PostgresModelConnections::new(
            pool.clone(),
            vault.clone(),
            DeploymentId::new(DEP),
            TenantId::new(TENANT),
            SecretBytes::new(vec![0x63; 32]),
        )
        .unwrap();
        let custom_conn = custom_models
            .create(
                &user_auth(7),
                &CreateModelConnection {
                    name: "Custom Busy Seed".into(),
                    protocol: CustomModelProtocol::OpenaiChatCompletions,
                    endpoint: origin.clone(),
                    model: "custom-seed".into(),
                    enabled: true,
                    api_key: ModelApiKey::new(Zeroizing::new("CUSTOM_SEED_KEY".into())).unwrap(),
                    image_input: None,
                    supported_thinking_efforts: None,
                    default_thinking_effort: None,
                    vendor_brand: None,
                },
            )
            .await
            .unwrap();
        let busy_thread = mint_thread(10);
        let custom_sel = RunModelSelectionV2::new(
            ModelSelectionIntentSource::Custom,
            custom_conn.id.clone(),
            1,
            format!("custom:{}", custom_conn.id),
            1,
        )
        .unwrap();
        begin_thread_run_v2(
            &server_directory,
            &NoArtifactAdministration,
            &user_auth(7),
            v2_command(
                10,
                busy_thread.clone(),
                ThreadRunAnchor::DirectBot,
                custom_sel,
                "Occupy thread with custom run",
            ),
        )
        .await
        .unwrap();

        let server_sdk_cmd = v2_command(
            11,
            busy_thread.clone(),
            ThreadRunAnchor::DirectBot,
            valid_openai_sel.clone(),
            "Attempt SDK Gateway on unassembled Server",
        );
        assert_eq!(
            begin_thread_run_v2(
                &server_directory,
                &NoArtifactAdministration,
                &user_auth(7),
                server_sdk_cmd.clone(),
            )
            .await,
            Err(AppError::MalformedPayload {
                field: "model_selection"
            })
        );
        assert_eq!(
            submit_thread_input(
                &server_directory,
                &NoArtifactAdministration,
                &user_auth(7),
                server_sdk_cmd.clone(),
            )
            .await,
            Err(AppError::MalformedPayload {
                field: "model_selection"
            })
        );
        assert!(matches!(
            server_directory
                .observe_begin_replay_v2(BeginThreadRunV2Request {
                    deployment: DeploymentId::new(DEP),
                    tenant: TenantId::new(TENANT),
                    actor: ActorId::new(ACTOR),
                    auth_generation: AuthGeneration::new(7),
                    command: server_sdk_cmd,
                })
                .await,
            Err(ThreadDirectoryError::InvalidInput {
                field: "model_selection"
            })
        ));
        let pending_count: i64 = pool
            .get()
            .await
            .unwrap()
            .query_one(
                "SELECT count(*) FROM openbot_internal.thread_pending_inputs",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(
            pending_count, 0,
            "unassembled directory must not retain sdk_gateway pending input on busy thread"
        );

        // --- 2. Successful accept (>24h refreshed_at) + snapshot DB readback + context projection ---
        let thread_direct = mint_thread(20);
        let cmd_direct = v2_command(
            20,
            thread_direct.clone(),
            ThreadRunAnchor::DirectBot,
            valid_openai_sel.clone(),
            "Run via SDK Gateway OpenAI wire",
        );
        let started_direct = begin_thread_run_v2(
            &desktop_directory,
            &NoArtifactAdministration,
            &user_auth(7),
            cmd_direct.clone(),
        )
        .await
        .unwrap();
        assert!(!started_direct.replayed);
        assert_eq!(started_direct.run_id, cmd_direct.run_id);

        // Read back persisted snapshot row and verify all 22 columns.
        {
            let client = pool.get().await.unwrap();
            let snap_row = client
                .query_one(
                    "SELECT * FROM openbot_internal.run_model_selection_v2_snapshots WHERE run_id=$1",
                    &[&cmd_direct.run_id.as_str()],
                )
                .await
                .unwrap();
            let snap = run_model_selection_v2_snapshots::Row::try_from(&snap_row).unwrap();
            assert_eq!(snap.run_id, cmd_direct.run_id.as_str());
            assert_eq!(snap.deployment_id, DEP);
            assert_eq!(snap.tenant_id, TENANT);
            assert_eq!(snap.owner_user_id, ACTOR);
            assert_eq!(snap.auth_generation, 7);
            assert_eq!(snap.connection_id, conn_id);
            assert_eq!(snap.connection_revision, 1);
            assert_eq!(snap.secret_id, None);
            assert_eq!(snap.account_subject.as_deref(), Some(ACCOUNT_ID));
            assert_eq!(snap.protocol, "openai_chat_completions");
            assert_eq!(snap.endpoint, origin);
            assert_eq!(snap.model, openai_model);
            assert_eq!(snap.snapshot_schema, 2);
            assert_eq!(snap.source, "sdk_gateway");
            assert_eq!(snap.model_id, openai_model_id);
            assert_eq!(snap.catalog_revision, 1);
            assert_eq!(snap.dataset_id, registry.binding().dataset_id());
            assert_eq!(snap.dataset_binding_schema, registry.binding().binding_schema());
            assert_eq!(snap.dataset_initial_origin, registry.binding().initial_origin());
            assert_eq!(snap.dataset_binding_created_at, registry.binding().created_at());
            assert_eq!(snap.credential_policy, "sdk_gateway_strict_token_v1");
        }

        // Context projection returns ProviderRoute::SdkGatewayModel with rate_card = None.
        let lease_direct = RunExecutionLease::new(
            cmd_direct.run_id.clone(),
            thread_direct.clone(),
            BotId::new("bot"),
            ActorId::new(ACTOR),
            FencingToken::new(1).unwrap(),
            0,
        )
        .unwrap();
        let projected_direct = context.load(&lease_direct).await.unwrap();
        assert!(projected_direct.rate_card.is_none());
        assert!(projected_direct.cost_cap.is_none());
        let ProviderRoute::SdkGatewayModel(sdk_binding) = projected_direct.route else {
            panic!("expected ProviderRoute::SdkGatewayModel");
        };
        assert_eq!(sdk_binding.connection_id(), conn_id_str);
        assert_eq!(sdk_binding.connection_revision(), 1);
        assert_eq!(sdk_binding.account_subject(), ACCOUNT_ID);
        assert_eq!(
            sdk_binding.protocol(),
            SdkGatewayModelProtocol::OpenaiChatCompletions
        );
        assert_eq!(sdk_binding.endpoint(), origin);
        assert_eq!(sdk_binding.model(), openai_model);

        // Channel anchor + anthropic_messages wire also accepts and projects cleanly.
        let thread_channel = mint_thread(21);
        let cmd_channel = v2_command(
            21,
            thread_channel.clone(),
            ThreadRunAnchor::Channel {
                channel_id: ChannelId::new("channel"),
            },
            valid_anthropic_sel.clone(),
            "Run via SDK Gateway Anthropic wire on channel",
        );
        let started_channel = begin_thread_run_v2(
            &desktop_directory,
            &NoArtifactAdministration,
            &user_auth(7),
            cmd_channel.clone(),
        )
        .await
        .unwrap();
        assert!(!started_channel.replayed);
        let lease_channel = RunExecutionLease::new(
            cmd_channel.run_id.clone(),
            thread_channel.clone(),
            BotId::new("bot"),
            ActorId::new(ACTOR),
            FencingToken::new(1).unwrap(),
            0,
        )
        .unwrap();
        let projected_channel = context.load(&lease_channel).await.unwrap();
        assert!(projected_channel.rate_card.is_none());
        let ProviderRoute::SdkGatewayModel(ch_binding) = projected_channel.route else {
            panic!("expected ProviderRoute::SdkGatewayModel");
        };
        assert_eq!(
            ch_binding.protocol(),
            SdkGatewayModelProtocol::AnthropicMessages
        );
        assert_eq!(ch_binding.model(), anthropic_model);

        // --- 3. Exact retry returns identical Run (replayed = true); differing payload returns 409 ---
        let replayed = begin_thread_run_v2(
            &desktop_directory,
            &NoArtifactAdministration,
            &user_auth(7),
            cmd_direct.clone(),
        )
        .await
        .unwrap();
        assert!(replayed.replayed);
        assert_eq!(replayed.run_id, started_direct.run_id);
        assert_eq!(replayed.thread_id, started_direct.thread_id);
        assert_eq!(replayed.message_sequence, started_direct.message_sequence);
        assert_eq!(replayed.event_sequence, started_direct.event_sequence);

        let observed_replay = desktop_directory
            .observe_begin_replay_v2(BeginThreadRunV2Request {
                deployment: DeploymentId::new(DEP),
                tenant: TenantId::new(TENANT),
                actor: ActorId::new(ACTOR),
                auth_generation: AuthGeneration::new(7),
                command: cmd_direct.clone(),
            })
            .await
            .unwrap()
            .expect("replay must be observed");
        assert!(observed_replay.replayed);
        assert_eq!(observed_replay.run_id, started_direct.run_id);

        let mut conflicting_text = cmd_direct.clone();
        conflicting_text.message = "Different text under same run_id".into();
        assert_eq!(
            begin_thread_run_v2(
                &desktop_directory,
                &NoArtifactAdministration,
                &user_auth(7),
                conflicting_text,
            )
            .await,
            Err(AppError::RequestConflict { resource: "run" })
        );
        let mut conflicting_model = cmd_direct.clone();
        conflicting_model.model_selection = valid_anthropic_sel.clone();
        assert_eq!(
            begin_thread_run_v2(
                &desktop_directory,
                &NoArtifactAdministration,
                &user_auth(7),
                conflicting_model,
            )
            .await,
            Err(AppError::RequestConflict { resource: "run" })
        );

        // --- 4. Malformed modelId shapes & AccountBridge -> 400 malformed_payload (field: model_selection) ---
        let missing_conn = Uuid::now_v7();
        let bad_selections = [
            // Wrong prefix on existing connection
            RunModelSelectionV2::new(
                ModelSelectionIntentSource::SdkGateway,
                conn_id_str.clone(),
                1,
                format!("custom:{conn_id}"),
                1,
            )
            .unwrap(),
            // Mismatched UUID in modelId vs connectionId
            RunModelSelectionV2::new(
                ModelSelectionIntentSource::SdkGateway,
                conn_id_str.clone(),
                1,
                format!("sdk_gateway:{missing_conn}:{openai_model}"),
                1,
            )
            .unwrap(),
            // Uppercase connectionId (even for non-existent connection -> must 400 before DB 404!)
            RunModelSelectionV2::new(
                ModelSelectionIntentSource::SdkGateway,
                missing_conn.to_string().to_ascii_uppercase(),
                1,
                format!("sdk_gateway:{missing_conn}:{openai_model}"),
                1,
            )
            .unwrap(),
            // Empty trailing model name on non-existent connection -> must 400 before DB 404!
            RunModelSelectionV2::new(
                ModelSelectionIntentSource::SdkGateway,
                missing_conn.to_string(),
                1,
                format!("sdk_gateway:{missing_conn}:"),
                1,
            )
            .unwrap(),
            // AccountBridge source -> 400 model_selection
            RunModelSelectionV2::new(
                ModelSelectionIntentSource::AccountBridge,
                conn_id_str.clone(),
                1,
                format!("account_bridge:{conn_id}:m"),
                1,
            )
            .unwrap(),
        ];
        for (idx, bad_sel) in bad_selections.into_iter().enumerate() {
            let err = begin_thread_run_v2(
                &desktop_directory,
                &NoArtifactAdministration,
                &user_auth(7),
                v2_command(
                    30 + idx as u64,
                    mint_thread(30 + idx as u8),
                    ThreadRunAnchor::DirectBot,
                    bad_sel,
                    "Malformed selection",
                ),
            )
            .await
            .unwrap_err();
            assert_eq!(
                err,
                AppError::MalformedPayload {
                    field: "model_selection"
                },
                "bad selection case {idx}"
            );
            assert_eq!(
                (err.http_status(), err.code()),
                (400, ErrorCode::MALFORMED_PAYLOAD)
            );
        }

        // --- 5. Cost budget row present -> 400 malformed_payload (field: sdk_gateway_unpriced) ---
        let budgets = PostgresRunCostBudgetAdministration::new(pool.clone());
        budgets
            .replace(&user_auth(7), Some(RunCostCap::new("USD".into(), 5_000).unwrap()))
            .await
            .unwrap();
        let unpriced_begin = v2_command(
            40,
            mint_thread(40),
            ThreadRunAnchor::DirectBot,
            valid_openai_sel.clone(),
            "Blocked by cost budget",
        );
        let unpriced_submit = v2_command(
            41,
            mint_thread(41),
            ThreadRunAnchor::DirectBot,
            valid_openai_sel.clone(),
            "Submit blocked by cost budget",
        );
        assert_eq!(
            begin_thread_run_v2(
                &desktop_directory,
                &NoArtifactAdministration,
                &user_auth(7),
                unpriced_begin.clone(),
            )
            .await,
            Err(AppError::MalformedPayload {
                field: "sdk_gateway_unpriced"
            })
        );
        assert_eq!(
            submit_thread_input(
                &desktop_directory,
                &NoArtifactAdministration,
                &user_auth(7),
                unpriced_submit.clone(),
            )
            .await,
            Err(AppError::MalformedPayload {
                field: "sdk_gateway_unpriced"
            })
        );
        budgets.replace(&user_auth(7), None).await.unwrap();
        assert!(matches!(
            submit_thread_input(
                &desktop_directory,
                &NoArtifactAdministration,
                &user_auth(7),
                unpriced_submit,
            )
            .await
            .unwrap(),
            ThreadInputOutcome::Started(_)
        ));

        // --- 6. Two revision mismatches on operable connection & active catalog -> 409 request_conflict ---
        let wrong_conn_rev = RunModelSelectionV2::new(
            ModelSelectionIntentSource::SdkGateway,
            conn_id_str.clone(),
            2,
            openai_model_id.clone(),
            1,
        )
        .unwrap();
        assert_eq!(
            begin_thread_run_v2(
                &desktop_directory,
                &NoArtifactAdministration,
                &user_auth(7),
                v2_command(
                    50,
                    mint_thread(50),
                    ThreadRunAnchor::DirectBot,
                    wrong_conn_rev,
                    "Wrong connection revision",
                ),
            )
            .await,
            Err(AppError::RequestConflict { resource: "run" })
        );

        let wrong_cat_rev = RunModelSelectionV2::new(
            ModelSelectionIntentSource::SdkGateway,
            conn_id_str.clone(),
            1,
            openai_model_id.clone(),
            2,
        )
        .unwrap();
        assert_eq!(
            begin_thread_run_v2(
                &desktop_directory,
                &NoArtifactAdministration,
                &user_auth(7),
                v2_command(
                    51,
                    mint_thread(51),
                    ThreadRunAnchor::DirectBot,
                    wrong_cat_rev,
                    "Wrong catalog revision",
                ),
            )
            .await,
            Err(AppError::RequestConflict { resource: "run" })
        );

        // --- 7. Connection inoperability cases & catalog missing/retired -> 404 not_visible (precedes 409!) ---
        // (a) Non-existent connectionId
        let nonexistent_sel = RunModelSelectionV2::new(
            ModelSelectionIntentSource::SdkGateway,
            missing_conn.to_string(),
            1,
            format!("sdk_gateway:{missing_conn}:{openai_model}"),
            1,
        )
        .unwrap();
        assert_eq!(
            begin_thread_run_v2(
                &desktop_directory,
                &NoArtifactAdministration,
                &user_auth(7),
                v2_command(
                    60,
                    mint_thread(60),
                    ThreadRunAnchor::DirectBot,
                    nonexistent_sel,
                    "Missing connection",
                ),
            )
            .await,
            Err(AppError::NotVisible)
        );

        // (b) Missing catalog entry on operable connection
        let missing_cat_sel = RunModelSelectionV2::new(
            ModelSelectionIntentSource::SdkGateway,
            conn_id_str.clone(),
            1,
            format!("sdk_gateway:{conn_id}:nonexistent-model"),
            1,
        )
        .unwrap();
        assert_eq!(
            begin_thread_run_v2(
                &desktop_directory,
                &NoArtifactAdministration,
                &user_auth(7),
                v2_command(
                    61,
                    mint_thread(61),
                    ThreadRunAnchor::DirectBot,
                    missing_cat_sel,
                    "Missing catalog entry",
                ),
            )
            .await,
            Err(AppError::NotVisible)
        );

        // (c) Foreign owner ('bob' attempting to use 'alice's connection)
        let bob_auth = recovery_admission::outside_domain(
            AuthContextBuilder::from_verified_session(
                DeploymentId::new(DEP),
                TenantId::new(TENANT),
                ActorId::new("bob"),
                AuthGeneration::new(3),
                false,
            )
            .with_roles([Role::User])
            .build(),
        );
        assert_eq!(
            begin_thread_run_v2(
                &desktop_directory,
                &NoArtifactAdministration,
                &bob_auth,
                v2_command(
                    62,
                    mint_thread(62),
                    ThreadRunAnchor::DirectBot,
                    valid_openai_sel.clone(),
                    "Bob using Alice connection",
                ),
            )
            .await,
            Err(AppError::NotVisible)
        );

        // (d) Retired catalog entry (EVEN when catalog_revision incremented on retirement -> must 404, NOT 409!)
        let client = pool.get().await.unwrap();
        client
            .execute(
                "UPDATE public.sdk_gateway_model_catalogs SET retired=true,catalog_revision=2 WHERE model_id=$1",
                &[&openai_model_id],
            )
            .await
            .unwrap();
        assert_eq!(
            begin_thread_run_v2(
                &desktop_directory,
                &NoArtifactAdministration,
                &user_auth(7),
                v2_command(
                    63,
                    mint_thread(63),
                    ThreadRunAnchor::DirectBot,
                    valid_openai_sel.clone(),
                    "Retired catalog entry with revision bump",
                ),
            )
            .await,
            Err(AppError::NotVisible)
        );
        client
            .execute(
                "UPDATE public.sdk_gateway_model_catalogs SET retired=false,catalog_revision=1 WHERE model_id=$1",
                &[&openai_model_id],
            )
            .await
            .unwrap();

        // (e) Soft-deleted, disabled, non-ready ('auth_required'), issuer mismatch, and lagging auth_generation
        for (idx, (mutate_sql, restore_sql, user_gen, label)) in [
            (
                "UPDATE public.sdk_gateway_connections SET deleted_at=clock_timestamp() WHERE id=$1",
                "UPDATE public.sdk_gateway_connections SET deleted_at=NULL WHERE id=$1",
                7_u64,
                "soft deleted",
            ),
            (
                "UPDATE public.sdk_gateway_connections SET enabled=false WHERE id=$1",
                "UPDATE public.sdk_gateway_connections SET enabled=true WHERE id=$1",
                7_u64,
                "disabled",
            ),
            (
                "UPDATE public.sdk_gateway_connections SET state='auth_required',current_secret_id=NULL WHERE id=$1",
                "UPDATE public.sdk_gateway_connections SET state='ready',current_secret_id=(SELECT id FROM public.sdk_gateway_secrets WHERE connection_id=$1 LIMIT 1) WHERE id=$1",
                7_u64,
                "state auth_required",
            ),
            (
                "UPDATE public.sdk_gateway_connections SET issuer='https://stale-origin.example.test' WHERE id=$1",
                "",
                7_u64,
                "issuer mismatch",
            ),
            (
                "UPDATE public.users SET auth_generation=8 WHERE id='dev-local-user' AND $1::uuid IS NOT NULL",
                "UPDATE public.users SET auth_generation=7 WHERE id='dev-local-user' AND $1::uuid IS NOT NULL",
                8_u64,
                "ready connection with lagging auth_generation",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            client.execute(mutate_sql, &[&conn_id]).await.unwrap();
            let err = begin_thread_run_v2(
                &desktop_directory,
                &NoArtifactAdministration,
                &user_auth(user_gen),
                v2_command(
                    70 + idx as u64,
                    mint_thread(70 + idx as u8),
                    ThreadRunAnchor::DirectBot,
                    valid_openai_sel.clone(),
                    label,
                ),
            )
            .await;
            assert_eq!(err, Err(AppError::NotVisible), "{label}");
            if restore_sql.is_empty() {
                client
                    .execute(
                        "UPDATE public.sdk_gateway_connections SET issuer=$2 WHERE id=$1",
                        &[&conn_id, &origin],
                    )
                    .await
                    .unwrap();
            } else {
                client.execute(restore_sql, &[&conn_id]).await.unwrap();
            }
        }

        // --- 8. Zero Vault open (corrupting ciphertext does not affect accept/context; exact open_calls()==0 counter also verified in model_runtime::sdk_v2_tests) & zero outbound network / DNS after enrollment ---
        let saved_ciphertext: String = client
            .query_one(
                "SELECT encrypted_value FROM public.sdk_gateway_secrets WHERE connection_id=$1",
                &[&conn_id],
            )
            .await
            .unwrap()
            .get(0);
        client
            .execute(
                "UPDATE public.sdk_gateway_secrets SET encrypted_value='corrupt-if-opened' WHERE connection_id=$1",
                &[&conn_id],
            )
            .await
            .unwrap();
        let zero_vault_thread = mint_thread(80);
        let zero_vault_cmd = v2_command(
            80,
            zero_vault_thread.clone(),
            ThreadRunAnchor::DirectBot,
            valid_openai_sel.clone(),
            "Accept without opening Vault",
        );
        let zero_vault_started = begin_thread_run_v2(
            &desktop_directory,
            &NoArtifactAdministration,
            &user_auth(7),
            zero_vault_cmd.clone(),
        )
        .await
        .unwrap();
        assert!(!zero_vault_started.replayed);
        let zero_vault_lease = RunExecutionLease::new(
            zero_vault_cmd.run_id,
            zero_vault_thread,
            BotId::new("bot"),
            ActorId::new(ACTOR),
            FencingToken::new(1).unwrap(),
            0,
        )
        .unwrap();
        assert!(matches!(
            context.load(&zero_vault_lease).await.unwrap().route,
            ProviderRoute::SdkGatewayModel(_)
        ));
        client
            .execute(
                "UPDATE public.sdk_gateway_secrets SET encrypted_value=$2 WHERE connection_id=$1",
                &[&conn_id, &saved_ciphertext],
            )
            .await
            .unwrap();

        assert_eq!(
            tls.count(),
            tls_after_enroll,
            "zero outbound TLS requests during SDK v2 accept, replay, refusal, and context load"
        );
        assert_eq!(
            accept_dns.calls.load(Ordering::SeqCst),
            dns_after_enroll,
            "zero DNS lookups on PostgresGatewayAccounts dialer during SDK v2 accept"
        );

        tls.stop().await;
        drop((
            context,
            desktop_directory,
            server_directory,
            accounts,
            custom_models,
            registry,
            dataset_binding,
            assembly,
        ));
        pool.close();
        Ok(())
    })
    .await;
}
