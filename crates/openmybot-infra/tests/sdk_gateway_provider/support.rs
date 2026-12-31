// Shared PG 17.11 + Vault + owned TLS + `enroll_token_owner` support for `sdk_gateway_provider`.

use acosmi::TokenSet;
use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use openmybot_agent::{
    AgentToolInvoker, AuthorizedAgentToolGateway, BuiltInAgentConfig, BuiltInAgentRuntime,
    NoAgentToolInvoker, ProviderRouter, RetryingProvider, RetryingProviderConfig,
};
use openmybot_application::model_connections::ModelConnectionAdministration;
use openmybot_application::provider::{
    RemoteAguiEventStream, RemoteAguiTransport, RemoteAguiTransportError,
};
use openmybot_application::sdk_gateway_model_catalog::refresh_sdk_gateway_model_catalog;
use openmybot_application::use_cases::thread::begin_thread_run_v2;
use openmybot_application::{
    AgentContextSource, ApplicationService, ComponentAdministration, NoArtifactAdministration,
    OpenMyBotApplication, ProviderAdapter, ProviderEvent, ProviderFailure, ProviderPortError,
    ProviderRequest, ProviderRoute, ProviderSession, RunExecutionLease,
};
use openmybot_contracts::auth::{AuthContext, AuthContextBuilder, AuthGeneration, Role};
use openmybot_contracts::command::{BeginThreadRunV2, ThreadRunAnchor};
use openmybot_contracts::components::compiled_component_manifest;
use openmybot_contracts::ids::thread::ThreadIdentity;
use openmybot_contracts::ids::{ActorId, BotId, DeploymentId, RunId, TenantId, ThreadId};
use openmybot_contracts::model_connections::{
    CreateModelConnection, CustomModelProtocol, ModelApiKey, ModelConnection,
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
use openmybot_contracts::sdk_gateway_model_catalog::{
    RefreshSdkGatewayModelCatalog, SdkGatewayModelProtocol,
};
use openmybot_contracts::versioned_model_selection::{
    ModelSelectionIntentSource, RunModelSelectionV2,
};
use openmybot_domain::thread::FencingToken;
use openmybot_domain::vault::{KeyVersion, SecretBytes, WrappingKey};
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
    tables::sdk_gateway_model_catalogs,
};
use openmybot_infra::gateway_account::{GatewayAccountClient, GatewayDesktopMetadata};
use openmybot_infra::gateway_authority::{GatewayConnectionReceipt, PostgresGatewayAccounts};
use openmybot_infra::gateway_transport::{
    GatewayAttempt, GatewayFenceError, GatewayHttpAuthority, GatewayHttpOutcomes,
    GatewayHttpPermit, GatewayOAuthEndpoints, GatewayOAuthProfile, GatewayRequestDescriptor,
    GatewayRequestKind, GatewayTransportFactory, GatewayTransportLimits, VerifiedGatewayEndpoints,
};
use openmybot_infra::model_connections::PostgresModelConnections;
use openmybot_infra::model_dataset::PostgresModelDatasetBinding;
use openmybot_infra::net::safe_http::{
    CidrAllowlist, DnsResolver, DnsUnavailable, EgressPolicy, SafeDialer, SafeHttpBudget,
};
use openmybot_infra::policy::PolicyStore;
use openmybot_infra::provider::context::PostgresAgentContextSource;
use openmybot_infra::provider::custom::PostgresCustomModelProvider;
use openmybot_infra::provider::sdk_gateway::PostgresSdkGatewayProvider;
use openmybot_infra::recovery_control::RecoveryReadGate;
use openmybot_infra::repo::ChannelRepo;
use openmybot_infra::run_runtime::{DEFAULT_DISPATCH_CLAIM_DURATION, PostgresRunRuntime, RunRelay};
use openmybot_infra::sdk_gateway_model_catalog::PostgresSdkGatewayModelCatalog;
use openmybot_infra::thread_directory::PostgresThreadDirectory;
use openmybot_infra::vault::CredentialRecordVault;
use openmybot_infra::{
    GatewayAuthorizationCancellationToken, GatewayAuthorizationJournal,
    GatewayAuthorizationJournalRuntimeOwner,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{Value, json};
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

include!("../gateway_sdk_transport/tls.rs");

pub const DEP: &str = "sdk-provider-dep";
pub const TENANT: &str = "sdk-provider-tenant";
pub const ACTOR: &str = SINGLE_USER_ACTOR_ID;
pub const OWNER: &str = "sdk-provider-runtime";
pub const INSTALLATION_ID: &str =
    "5959595959595959595959595959595959595959595959595959595959595959";
pub const ACCOUNT_ID: &str = "owned-sdk-provider-account";
pub const ORG_ID: &str = "owned-sdk-provider-org";
pub const CLIENT_ID: &str = "owned-registration-client";
pub const CUSTOM_KEY: &str = "OWNED_CUSTOM_PROVIDER_CANARY";

#[derive(Default)]
pub struct Outcomes(pub Mutex<Vec<GatewayAttempt>>);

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

fn json_plan(status: u16, body: String) -> ResponsePlan {
    let mut plan = ResponsePlan::ok(body);
    plan.status = status;
    plan.content_type = "application/json";
    plan
}

pub fn metadata_json() -> String {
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

pub fn profile_json() -> String {
    json!({
        "id": ACCOUNT_ID,
        "uuid": ACCOUNT_ID,
        "account": {"uuid": ACCOUNT_ID, "email": "must-not-persist@example.test"},
        "organization": {"uuid": ORG_ID},
        "name": "Owned SDK Provider User"
    })
    .to_string()
}

fn enroll_token_owner_plans(tag: &str) -> Vec<ResponsePlan> {
    vec![
        json_plan(200, metadata_json()),
        json_plan(201, json!({"client_id": CLIENT_ID}).to_string()),
        json_plan(
            200,
            json!({
                "access_token": format!("QA_SDK_ACCESS_{tag}"),
                "refresh_token": format!("QA_SDK_REFRESH_{tag}"),
                "token_type": "Bearer",
                "expires_in": 3600,
                "scope": "ai account"
            })
            .to_string(),
        ),
        json_plan(200, metadata_json()),
        json_plan(200, profile_json()),
    ]
}

fn refresh_rotation_plans(tag: &str) -> Vec<ResponsePlan> {
    vec![
        json_plan(200, metadata_json()),
        json_plan(
            200,
            json!({
                "access_token": format!("QA_SDK_ROTATED_ACCESS_{tag}"),
                "refresh_token": format!("QA_SDK_ROTATED_REFRESH_{tag}"),
                "token_type": "Bearer",
                "expires_in": 3600,
                "scope": "ai account"
            })
            .to_string(),
        ),
        json_plan(200, metadata_json()),
        json_plan(200, profile_json()),
    ]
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
            "GET /callback?state={state_param}&code=owned-auth-code-092 HTTP/1.1\r\nHost: 127.0.0.1:{callback_port}\r\n\r\n"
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
            "Owned SDK Provider Account",
            outcomes,
        )
        .await
        .unwrap();
    owner_lease.close();
    drop(runtime_owner);
    receipt
}

pub async fn enroll_direct(
    accounts: &PostgresGatewayAccounts,
    origin: &str,
    tag: &str,
) -> GatewayConnectionReceipt {
    let intent = accounts
        .prepare_enrollment(actor_auth(7), "Owned SDK Direct Account", CLIENT_ID)
        .unwrap();
    let tokens = TokenSet {
        access_token: format!("QA_DIRECT_ACCESS_{tag}"),
        refresh_token: format!("QA_DIRECT_REFRESH_{tag}"),
        expires_at: "2099-01-01T00:00:00Z".to_owned(),
        scope: "ai account".to_owned(),
        client_id: CLIENT_ID.to_owned(),
        server_url: origin.to_owned(),
    };
    accounts
        .enroll(
            &intent,
            &tokens,
            CancellationToken::new(),
            Arc::new(Outcomes::default()),
        )
        .await
        .unwrap()
}

pub fn actor_auth(generation: u64) -> AuthContext {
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
pub struct NoFallback(pub AtomicUsize);

#[async_trait]
impl ProviderAdapter for NoFallback {
    async fn start(
        &self,
        _request: ProviderRequest,
    ) -> Result<Box<dyn ProviderSession>, ProviderPortError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(ProviderPortError::Unavailable)
    }
}

pub struct SdkProviderFixture {
    pub config: DatabaseConfig,
    pub pool: pool::DatabasePool,
    pub vault: CredentialRecordVault,
    pub binding: Arc<PostgresModelDatasetBinding>,
    pub components: Arc<PostgresComponentAdministration>,
    pub custom_models: Arc<PostgresModelConnections>,
    pub gate: RecoveryReadGate,
    _registry: Arc<ArtifactDatasetRegistry>,
    _assembly: PostgresApplicationAssembly,
}

impl SdkProviderFixture {
    pub async fn new(config: DatabaseConfig) -> Self {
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

        let vault = CredentialRecordVault::single_key(
            TenantId::new(TENANT),
            KeyVersion::new(1),
            WrappingKey::from_bytes(vec![0x71; 32]).unwrap(),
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
            audit_key: SecretBytes::new(vec![0x62; 32]),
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

        let custom_models = Arc::new(
            PostgresModelConnections::new(
                pool.clone(),
                vault.clone(),
                DeploymentId::new(DEP),
                TenantId::new(TENANT),
                SecretBytes::new(vec![0x73; 32]),
            )
            .unwrap(),
        );

        Self {
            config,
            pool,
            vault,
            binding,
            components,
            custom_models,
            gate,
            _registry: registry,
            _assembly: assembly,
        }
    }

    fn accounts(&self, tls: &TlsFixture, origin: &str) -> Arc<PostgresGatewayAccounts> {
        Arc::new(
            PostgresGatewayAccounts::new(
                self.pool.clone(),
                self.vault.clone(),
                DeploymentId::new(DEP),
                TenantId::new(TENANT),
                SecretBytes::new(vec![0x56; 32]),
                tls.dialer_with(false, true),
                origin,
                self.gate.clone(),
            )
            .unwrap(),
        )
    }

    pub fn catalog(
        &self,
        accounts: Arc<PostgresGatewayAccounts>,
        origin: &str,
    ) -> PostgresSdkGatewayModelCatalog {
        PostgresSdkGatewayModelCatalog::new(
            self.pool.clone(),
            DeploymentId::new(DEP),
            TenantId::new(TENANT),
            accounts,
            origin,
            self.gate.clone(),
        )
        .unwrap()
    }

    pub fn directory(
        &self,
        accounts: Arc<PostgresGatewayAccounts>,
        origin: &str,
    ) -> PostgresThreadDirectory {
        PostgresThreadDirectory::with_runtime(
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
        .unwrap()
        .with_sdk_gateway_accounts(accounts, origin)
        .unwrap()
    }

    pub fn context(&self) -> PostgresAgentContextSource {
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

    pub fn sdk_provider(
        &self,
        accounts: Arc<PostgresGatewayAccounts>,
        origin: &str,
        run_deadline: Duration,
        stall_timeout: Duration,
    ) -> PostgresSdkGatewayProvider {
        PostgresSdkGatewayProvider::new(
            self.pool.clone(),
            DeploymentId::new(DEP),
            TenantId::new(TENANT),
            accounts,
            origin,
            run_deadline,
            stall_timeout,
            self.gate.clone(),
        )
        .unwrap()
        .with_model_dataset_binding(self.binding.clone())
        .unwrap()
    }

    fn custom_provider(
        &self,
        tls: &TlsFixture,
        timeout: Duration,
    ) -> PostgresCustomModelProvider {
        PostgresCustomModelProvider::new(
            self.pool.clone(),
            self.vault.clone(),
            DeploymentId::new(DEP),
            TenantId::new(TENANT),
            tls.dialer_with(false, true),
            SafeHttpBudget::new(64 * 1024 * 1024, timeout).unwrap(),
            Some(Duration::from_secs(2)),
            self.gate.clone(),
        )
        .unwrap()
        .with_model_dataset_binding(self.binding.clone())
        .unwrap()
    }

    pub fn tool_gateway(&self) -> Arc<dyn AgentToolInvoker> {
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

    pub fn noop_tools(&self) -> Arc<dyn AgentToolInvoker> {
        Arc::new(NoAgentToolInvoker)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn begin_sdk_run(
        &self,
        directory: &PostgresThreadDirectory,
        index: u64,
        conn_id: Uuid,
        conn_rev: i64,
        model: &str,
        cat_rev: i64,
        prompt: &str,
    ) -> (BeginThreadRunV2, RunExecutionLease, ProviderRequest) {
        let mut entropy = [0x92u8; 16];
        entropy[8..16].copy_from_slice(&index.to_be_bytes());
        let thread_id =
            ThreadIdentity::new(&DeploymentId::new(DEP)).mint_from_entropy(entropy);
        let cmd = BeginThreadRunV2 {
            artifact_refs: Vec::new(),
            thread_id: thread_id.clone(),
            run_id: RunId::new(format!("sdk-run-{index}")),
            bot_id: BotId::new("bot"),
            anchor: ThreadRunAnchor::DirectBot,
            message: prompt.to_owned(),
            selected_skill_slugs: Vec::new(),
            model_selection: RunModelSelectionV2::new(
                ModelSelectionIntentSource::SdkGateway,
                conn_id.to_string(),
                conn_rev,
                format!("sdk_gateway:{conn_id}:{model}"),
                cat_rev,
            )
            .unwrap(),
            thinking_effort: None,
        };
        begin_thread_run_v2(
            directory,
            &NoArtifactAdministration,
            &actor_auth(7),
            cmd.clone(),
        )
        .await
        .unwrap();
        let lease = lease_of(&cmd.run_id, &thread_id);
        let loaded = self.context().load(&lease).await.unwrap();
        (cmd, lease, loaded)
    }

    pub async fn begin_custom_run(
        &self,
        directory: &PostgresThreadDirectory,
        index: u64,
        protocol: CustomModelProtocol,
        endpoint: &str,
        model: &str,
        prompt: &str,
    ) -> (
        ModelConnection,
        BeginThreadRunV2,
        RunExecutionLease,
        ProviderRequest,
    ) {
        let conn = self
            .custom_models
            .create(
                &actor_auth(7),
                &CreateModelConnection {
                    name: format!("Custom {index}"),
                    protocol,
                    endpoint: endpoint.to_owned(),
                    model: model.to_owned(),
                    api_key: ModelApiKey::new(Zeroizing::new(CUSTOM_KEY.into())).unwrap(),
                    enabled: true,
                    image_input: None,
                    supported_thinking_efforts: None,
                    default_thinking_effort: None,
                    vendor_brand: None,
                },
            )
            .await
            .unwrap();
        let mut entropy = [0x99u8; 16];
        entropy[8..16].copy_from_slice(&index.to_be_bytes());
        let thread_id =
            ThreadIdentity::new(&DeploymentId::new(DEP)).mint_from_entropy(entropy);
        let rev = conn.revision;
        let cmd = BeginThreadRunV2 {
            artifact_refs: Vec::new(),
            thread_id: thread_id.clone(),
            run_id: RunId::new(format!("custom-run-{index}")),
            bot_id: BotId::new("bot"),
            anchor: ThreadRunAnchor::DirectBot,
            message: prompt.to_owned(),
            selected_skill_slugs: Vec::new(),
            model_selection: RunModelSelectionV2::new(
                ModelSelectionIntentSource::Custom,
                conn.id.clone(),
                rev,
                format!("custom:{}", conn.id),
                rev,
            )
            .unwrap(),
            thinking_effort: None,
        };
        begin_thread_run_v2(
            directory,
            &NoArtifactAdministration,
            &actor_auth(7),
            cmd.clone(),
        )
        .await
        .unwrap();
        let lease = lease_of(&cmd.run_id, &thread_id);
        let loaded = self.context().load(&lease).await.unwrap();
        (conn, cmd, lease, loaded)
    }
}

pub fn lease_of(run_id: &RunId, thread_id: &ThreadId) -> RunExecutionLease {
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

pub struct RunningSdkAgent {
    agent: BuiltInAgentRuntime,
    relay: RunRelay,
    legacy: Arc<NoFallback>,
}

impl RunningSdkAgent {
    pub fn start(
        f: &SdkProviderFixture,
        sdk_provider: Option<Arc<dyn ProviderAdapter>>,
        custom_provider: Option<Arc<dyn ProviderAdapter>>,
        tools: Arc<dyn AgentToolInvoker>,
        run_deadline: Option<Duration>,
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
        let mut router = ProviderRouter::new(legacy.clone(), None);
        if let Some(sdk) = sdk_provider {
            router = router.with_sdk_gateway(sdk);
        }
        if let Some(custom) = custom_provider {
            router = router.with_custom(custom);
        }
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
                run_deadline,
            },
        )
        .unwrap();
        let relay =
            RunRelay::start_with_database(runtime, agent.consumer(), f.config.clone());
        Self {
            agent,
            relay,
            legacy,
        }
    }

    pub async fn stop(self) {
        self.relay.stop().await;
        self.agent.stop().await;
        assert_eq!(self.legacy.0.load(Ordering::SeqCst), 0);
    }
}

pub async fn wait_run_terminal(
    pool: &pool::DatabasePool,
    run_id: &RunId,
) -> (String, Option<String>) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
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
        assert!(
            tokio::time::Instant::now() < deadline,
            "durable terminal deadline exceeded for {}: status={status}, err={:?}",
            run_id.as_str(),
            row.get::<_, Option<String>>(1),
        );
        drop(c);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

pub async fn collect_events(mut session: Box<dyn ProviderSession>) -> Vec<ProviderEvent> {
    let mut out = Vec::new();
    while let Some(ev) = session.next_event().await.unwrap() {
        out.push(ev);
    }
    out
}

pub async fn read_catalog_rows(
    pool: &pool::DatabasePool,
    conn_id: Uuid,
) -> BTreeMap<String, sdk_gateway_model_catalogs::Row> {
    let client = pool.get().await.unwrap();
    let rows = client
        .query(
            "SELECT * FROM public.sdk_gateway_model_catalogs WHERE connection_id = $1 ORDER BY model_id COLLATE \"C\" ASC",
            &[&conn_id],
        )
        .await
        .unwrap();
    rows.iter()
        .map(|row| {
            let parsed = sdk_gateway_model_catalogs::Row::try_from(row).unwrap();
            (parsed.model.clone(), parsed)
        })
        .collect()
}

pub async fn refresh_catalog(
    catalog: &PostgresSdkGatewayModelCatalog,
    conn_id: Uuid,
    expected_connection_revision: i64,
) {
    refresh_sdk_gateway_model_catalog(
        Some(catalog),
        &actor_auth(7),
        RefreshSdkGatewayModelCatalog {
            connection_id: conn_id.to_string(),
            expected_connection_revision,
        },
    )
    .await
    .unwrap();
}

pub fn base_caps() -> Value {
    json!({
        "supports_thinking": false,
        "supports_adaptive_thinking": false,
        "supports_isp": false,
        "supports_web_search": false,
        "supports_tool_search": false,
        "supports_structured_output": false,
        "supports_effort": false,
        "supports_max_effort": false,
        "supports_fast_mode": false,
        "supports_auto_mode": false,
        "supports_1m_context": false,
        "supports_prompt_cache": false,
        "supports_cache_editing": false,
        "supports_token_efficient": false,
        "supports_redact_thinking": false,
        "max_input_tokens": 2048,
        "max_output_tokens": 256
    })
}

pub fn prompt_cache_caps() -> Value {
    let mut c = base_caps();
    c["supports_prompt_cache"] = json!(true);
    c
}

pub fn model_entry(id: &str, provider: &str, caps: Value) -> Value {
    json!({
        "id": id,
        "name": format!("Owned {id}"),
        "provider": provider,
        "modelId": format!("upstream-{id}"),
        "maxTokens": 4096,
        "isEnabled": true,
        "chatRuntimeSupported": true,
        "inputModalities": ["text"],
        "capabilities": caps
    })
}

pub fn catalog_json(entries: Vec<Value>) -> String {
    json!({ "code": 0, "data": entries }).to_string()
}

pub fn anthropic_text_and_tool_sse(
    resp_id: &str,
    text: &str,
    call_id: &str,
    include_gateway_meta: bool,
) -> String {
    let args = json!({
        "title": "Ready",
        "body": "Tool result delivered",
        "tone": "positive"
    })
    .to_string();
    let mut parts = Vec::new();
    if include_gateway_meta {
        parts.push("event: started\ndata: {\"request_id\":\"gw-req-1\"}\n\n".to_owned());
    }
    parts.extend([
        format!(
            "event: message_start\ndata: {}\n\n",
            json!({
                "type": "message_start",
                "message": {
                    "id": resp_id,
                    "type": "message",
                    "role": "assistant",
                    "content": [],
                    "usage": {"input_tokens": 11, "output_tokens": 1}
                }
            })
        ),
        format!(
            "event: content_block_start\ndata: {}\n\n",
            json!({
                "type": "content_block_start",
                "index": 0,
                "content_block": {"type": "text", "text": ""}
            })
        ),
        format!(
            "event: content_block_delta\ndata: {}\n\n",
            json!({
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "text_delta", "text": text}
            })
        ),
        format!(
            "event: content_block_stop\ndata: {}\n\n",
            json!({"type": "content_block_stop", "index": 0})
        ),
        format!(
            "event: content_block_start\ndata: {}\n\n",
            json!({
                "type": "content_block_start",
                "index": 1,
                "content_block": {
                    "type": "tool_use",
                    "id": call_id,
                    "name": "showNotice",
                    "input": {}
                }
            })
        ),
        format!(
            "event: content_block_delta\ndata: {}\n\n",
            json!({
                "type": "content_block_delta",
                "index": 1,
                "delta": {"type": "input_json_delta", "partial_json": args}
            })
        ),
        format!(
            "event: content_block_stop\ndata: {}\n\n",
            json!({"type": "content_block_stop", "index": 1})
        ),
        format!(
            "event: message_delta\ndata: {}\n\n",
            json!({
                "type": "message_delta",
                "delta": {"stop_reason": "tool_use"},
                "usage": {"output_tokens": 7}
            })
        ),
    ]);
    if include_gateway_meta {
        parts.push(
            "event: sources\ndata: {\"sources\":[{\"title\":\"Ignored\",\"url\":\"https://example.test\"}]}\n\n"
                .to_owned(),
        );
        parts.push(
            "event: settled\ndata: {\"input_tokens\":999,\"output_tokens\":999,\"etu_consumed\":42,\"remaining_balance\":1000}\n\n"
                .to_owned(),
        );
    }
    parts.push(format!(
        "event: message_stop\ndata: {}\n\n",
        json!({"type": "message_stop"})
    ));
    parts.concat()
}

pub fn anthropic_text_only_sse(resp_id: &str, text: &str) -> String {
    [
        format!(
            "event: message_start\ndata: {}\n\n",
            json!({
                "type": "message_start",
                "message": {
                    "id": resp_id,
                    "type": "message",
                    "role": "assistant",
                    "content": [],
                    "usage": {"input_tokens": 8, "output_tokens": 1}
                }
            })
        ),
        format!(
            "event: content_block_start\ndata: {}\n\n",
            json!({
                "type": "content_block_start",
                "index": 0,
                "content_block": {"type": "text", "text": ""}
            })
        ),
        format!(
            "event: content_block_delta\ndata: {}\n\n",
            json!({
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "text_delta", "text": text}
            })
        ),
        format!(
            "event: content_block_stop\ndata: {}\n\n",
            json!({"type": "content_block_stop", "index": 0})
        ),
        format!(
            "event: message_delta\ndata: {}\n\n",
            json!({
                "type": "message_delta",
                "delta": {"stop_reason": "end_turn"},
                "usage": {"output_tokens": 4}
            })
        ),
        format!(
            "event: message_stop\ndata: {}\n\n",
            json!({"type": "message_stop"})
        ),
    ]
    .concat()
}

pub fn openai_text_and_tool_sse(resp_id: &str, text: &str, call_id: &str) -> String {
    let args = json!({
        "title": "Ready",
        "body": "Tool result delivered",
        "tone": "positive"
    })
    .to_string();
    [
        format!(
            "data: {}\n\n",
            json!({
                "id": resp_id,
                "object": "chat.completion.chunk",
                "choices": [{
                    "index": 0,
                    "delta": {"role": "assistant", "content": text},
                    "finish_reason": null
                }]
            })
        ),
        format!(
            "data: {}\n\n",
            json!({
                "id": resp_id,
                "object": "chat.completion.chunk",
                "choices": [{
                    "index": 0,
                    "delta": {
                        "tool_calls": [{
                            "index": 0,
                            "id": call_id,
                            "type": "function",
                            "function": {
                                "name": "showNotice",
                                "arguments": args
                            }
                        }]
                    },
                    "finish_reason": "tool_calls"
                }]
            })
        ),
        format!(
            "data: {}\n\n",
            json!({
                "id": resp_id,
                "object": "chat.completion.chunk",
                "choices": [],
                "usage": {"prompt_tokens": 9, "completion_tokens": 5, "total_tokens": 14}
            })
        ),
        "data: [DONE]\n\n".to_owned(),
    ]
    .concat()
}

pub fn openai_tool_only_sse(step: usize) -> String {
    let args = json!({
        "title": format!("Step {step}"),
        "body": "Tool loop step",
        "tone": "positive"
    })
    .to_string();
    [
        format!(
            "data: {}\n\n",
            json!({
                "id": format!("chat-loop-{step}"),
                "object": "chat.completion.chunk",
                "choices": [{
                    "index": 0,
                    "delta": {
                        "role": "assistant",
                        "tool_calls": [{
                            "index": 0,
                            "id": format!("owned-loop-call-{step}"),
                            "type": "function",
                            "function": {
                                "name": "showNotice",
                                "arguments": args
                            }
                        }]
                    },
                    "finish_reason": "tool_calls"
                }],
                "usage": {"prompt_tokens": 6, "completion_tokens": 4, "total_tokens": 10}
            })
        ),
        "data: [DONE]\n\n".to_owned(),
    ]
    .concat()
}
