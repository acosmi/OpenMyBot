//! Shared PostgreSQL-backed [`ApplicationService`] assembly for Server and Desktop Local.
//!
//! This is a composition root, not a transport: every input is already parsed/verified, no process
//! environment is read, and no HTTP listener or native window is created. Server and Tauri must
//! both consume the returned *same* typed application boundary instead of reproducing business
//! adapter wiring.

use std::sync::Arc;
use std::time::Duration;

use crate::db::pool::DatabasePool as Pool;
use openmybot_application::provider::RemoteAguiTransport;
use openmybot_application::{
    ApplicationService, ArtifactAdministration, OpenMyBotApplication, ProviderAdapter, RunRuntime,
    ScreenSessionAdministration, ToolCancellationRegistry, UiPreferenceAdministration,
};
use openmybot_contracts::ids::{DeploymentId, TenantId};
use openmybot_domain::identity::roles::AdminFloor;
use openmybot_domain::remote_callback::RemoteRunAssertionSigner;
use openmybot_domain::vault::SecretBytes;
use url::Url;

use crate::agent_callback::{PostgresAgentCallbackTokens, PostgresRemoteCallbackAuthenticator};
use crate::agent_tools::PostgresBuiltInToolControlPlane;
use crate::component_catalogue::PostgresComponentAdministration;
use crate::credential_admin::PostgresCredentialAdministration;
use crate::custom_model_catalog::PostgresCustomModelCatalogInventory;
use crate::google_drive::GoogleDriveRestTransport;
use crate::google_drive_oauth::GoogleDriveOAuthClient;
use crate::mcp::SafeRmcpClient;
use crate::mcp_catalog::PostgresMcpCatalog;
use crate::mcp_connections::{McpRevocationReconciler, PostgresMcpConnections};
use crate::mcp_credentials::PostgresMcpCredentialBroker;
use crate::mcp_oauth::McpOAuthClient;
use crate::memory_admin::PostgresMemoryAdministration;
use crate::model_dataset::PostgresModelDatasetBinding;
use crate::net::safe_http::{
    CidrAllowlist, EgressPolicy, SafeDialer, SafeHttpBudget, SchemePolicy,
};
use crate::policy::PolicyStore;
use crate::provider::credential::PostgresOpenAiCredentialSource;
use crate::provider::openai::{OpenAiApiKey, OpenAiProtocol, OpenAiProvider, OpenAiProviderConfig};
use crate::remote_interrupt::PostgresRemoteInterruptCoordinator;
use crate::repo::ChannelRepo;
use crate::repo::agents::{PostgresAgentAdministration, PostgresAgentDirectory};
use crate::repo::audit::PostgresAuditReader;
use crate::repo::people_admin::PostgresPeopleAdministration;
use crate::repo::tools::PostgresToolJournal;
use crate::routing::PostgresChannelRouting;
use crate::run_cost_budget::PostgresRunCostBudgetAdministration;
use crate::run_runtime::{DEFAULT_DISPATCH_CLAIM_DURATION, PostgresRunRuntime};
use crate::runtime_capability_facts::{
    PostgresRuntimeCapabilityFacts, RuntimeCapabilityAssemblyFactsInput,
    RuntimeCapabilityCollectorFactory,
};
use crate::sandboxed_components::PostgresSandboxedComponentAdministration;
use crate::store::plugin_user_credential::PostgresOwnedCredentialRetirer;
use crate::thread_directory::{DEFAULT_THREAD_LEASE_DURATION, PostgresThreadDirectory};
use crate::thread_history_authority::PostgresThreadHistoryAuthority;
use crate::thread_id::mint_thread_id;
use crate::thread_listener::ThreadListenerDatabase;
use crate::tool_approval::PostgresToolApprovalCoordinator;
use crate::vault::CredentialRecordVault;

const CHANNEL_ROUTING_PROTOCOL: OpenAiProtocol = OpenAiProtocol::ChatCompletions;

/// Closed OpenAI-compatible route provider input; secrets stay in [`SecretBytes`].
pub struct ChannelRoutingProviderInput {
    /// Exact already-validated Chat Completions endpoint.
    pub endpoint: Url,
    /// Optional environment fallback retained for Server compatibility; Desktop normally passes
    /// `None` and uses its Vault.
    pub environment_api_key: Option<SecretBytes>,
    /// Exact numeric CIDRs already parsed from configuration syntax.
    pub egress_allow_cidrs: Vec<String>,
    /// Explicit local/test HTTP allowance; production defaults false.
    pub allow_http: bool,
}

impl core::fmt::Debug for ChannelRoutingProviderInput {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ChannelRoutingProviderInput")
            .field("endpoint", &"<redacted>")
            .field(
                "environment_api_key",
                &self.environment_api_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("egress_allow_cidrs", &self.egress_allow_cidrs.len())
            .field("allow_http", &self.allow_http)
            .finish()
    }
}

/// Desktop Local SDK Gateway configuration (`spec revision R489`/`R490`).
pub struct DesktopSdkGatewayConfig {
    /// Canonical HTTPS gateway origin (production passes [`crate::gateway_authority::DEFAULT_SDK_GATEWAY_ORIGIN`]).
    pub origin: String,
    /// Reviewed safe dialer used for fenced gateway operations.
    pub dialer: SafeDialer,
    /// Persistent 64-hex Desktop Local installation identifier (`desktop-instance-v1`).
    pub installation_id: String,
}

impl core::fmt::Debug for DesktopSdkGatewayConfig {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("DesktopSdkGatewayConfig")
            .field("origin", &"<reviewed-https>")
            .finish_non_exhaustive()
    }
}

/// Desktop Local built-in Account Bridge administration wiring (`spec revision R486`).
pub struct DesktopAccountBridgeAssemblyInput {
    /// Desktop supervisor-backed domain plugin port.
    pub plugin: Arc<dyn openmybot_application::account_bridge::AccountBridgePlugin>,
    /// System browser opener port used for browser OAuth / device verification URLs.
    pub browser_opener: Arc<dyn openmybot_application::account_bridge::AccountBridgeBrowserOpener>,
}

impl core::fmt::Debug for DesktopAccountBridgeAssemblyInput {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("DesktopAccountBridgeAssemblyInput")
            .finish_non_exhaustive()
    }
}

/// Desktop Local native accessibility control wiring (`spec revision R491`).
pub struct DesktopNativeAssemblyInput {
    /// Non-Serde macOS native accessibility control port.
    pub port: Arc<dyn openmybot_application::native::NativeComputer>,
    /// Expose the three native built-in tools in the tool control plane only when this process
    /// holds the native owner lock (`spec revision R491`).
    pub expose_tools: bool,
}

impl core::fmt::Debug for DesktopNativeAssemblyInput {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("DesktopNativeAssemblyInput")
            .field("expose_tools", &self.expose_tools)
            .finish_non_exhaustive()
    }
}

/// Desktop Local optional provider/authority composition inputs (`spec revision R486`/`R489`/`R490`/`R491`).
pub struct DesktopSdkGatewayAssemblyInput {
    /// Optional SDK Gateway composition config (`None` when budgets do not enable SDK Gateway).
    pub sdk_gateway: Option<DesktopSdkGatewayConfig>,
    /// Optional built-in Account Bridge wiring (`Some` when release manifest verifies v4 `account_bridge`).
    pub account_bridge: Option<DesktopAccountBridgeAssemblyInput>,
    /// Optional macOS Desktop Local native accessibility control wiring (`spec revision R491`).
    pub native_computer: Option<DesktopNativeAssemblyInput>,
}

impl core::fmt::Debug for DesktopSdkGatewayAssemblyInput {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("DesktopSdkGatewayAssemblyInput")
            .field("sdk_gateway", &self.sdk_gateway.is_some())
            .field("account_bridge", &self.account_bridge.is_some())
            .field("native_computer", &self.native_computer.is_some())
            .finish_non_exhaustive()
    }
}

/// Explicit inputs shared by Server and the Tauri background setup.
pub struct PostgresApplicationAssemblyInput {
    /// Held runtime gate (or the typed outside-domain admission) for worker consumers.
    pub recovery_gate: crate::recovery_control::RecoveryReadGate,
    pub pool: Pool,
    pub listener_database: ThreadListenerDatabase,
    pub deployment: DeploymentId,
    pub tenant: TenantId,
    pub single_user: bool,
    pub admin_floor: Option<AdminFloor>,
    pub model: String,
    pub credential_key_id: String,
    pub credential_vault: CredentialRecordVault,
    pub audit_key: SecretBytes,
    pub remote_assertions: Arc<RemoteRunAssertionSigner>,
    pub mcp_oauth_state_key: SecretBytes,
    pub policy_store: PolicyStore,
    pub ui_preferences: Arc<dyn UiPreferenceAdministration>,
    pub screen_sessions: Arc<dyn ScreenSessionAdministration>,
    /// Actual authoritative artifact dependency, or a truthful unavailable default when absent.
    pub artifacts: Option<Arc<dyn ArtifactAdministration>>,
    /// Only a trusted actual host can build the optional observer from these exact dependencies.
    pub runtime_capabilities: Option<Arc<dyn RuntimeCapabilityCollectorFactory>>,
    pub remote_agent_probe: Arc<dyn RemoteAguiTransport>,
    pub managed_slot_available: bool,
    pub channel_routing_provider: ChannelRoutingProviderInput,
    pub stall_timeout: Option<Duration>,
    pub oauth_public_url: Option<String>,
    pub app_url: Option<String>,
    /// Explicit immutable extension adapter registrations.
    pub extra_provider_adapters: Vec<(
        openmybot_application::ProviderExtensionKey,
        Arc<dyn ProviderAdapter>,
    )>,
    /// Optional process-local terminal wakeup consumer.
    pub run_event_subscriber: Option<Arc<dyn openmybot_application::RunTerminalSubscriber>>,
    /// Optional trusted downstream delegation resolver; local single-user assembly only.
    pub delegation_authority: Option<Arc<dyn openmybot_application::DelegationAuthority>>,
}

/// Sealed by the actual fixed tool/ScreenSession assembly, not a caller inventory.
/// R474 exposes this borrowed DATA getter; only the original assembly constructs it.
#[cfg(all(feature = "server-runtime", target_os = "macos"))]
pub struct CaptureAssemblyMaterialLayout {
    application: std::sync::Weak<dyn ApplicationService>,
    screen: std::sync::Weak<dyn ScreenSessionAdministration>,
}
#[cfg(all(feature = "server-runtime", target_os = "macos"))]
impl PostgresApplicationAssembly {
    pub fn capture_material_layout(
        &self,
        original_screen: &Arc<dyn ScreenSessionAdministration>,
    ) -> Result<
        &CaptureAssemblyMaterialLayout,
        openmybot_domain::backup::whole_pg_carrier::WholePgCarrierFault,
    > {
        if !self
            .capture_material_layout
            .application
            .ptr_eq(&Arc::downgrade(&self.application))
            || !self
                .capture_material_layout
                .screen
                .ptr_eq(&Arc::downgrade(original_screen))
        {
            return Err(
                openmybot_domain::backup::whole_pg_carrier::WholePgCarrierFault::SourceChanged,
            );
        }
        Ok(&self.capture_material_layout)
    }
}

impl core::fmt::Debug for PostgresApplicationAssemblyInput {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("PostgresApplicationAssemblyInput")
            .field("deployment", &self.deployment)
            .field("tenant", &self.tenant)
            .field("single_user", &self.single_user)
            .field("model", &self.model)
            .field("credential_key_id", &"<redacted-reference>")
            .field("credential_vault", &self.credential_vault)
            .field("audit_key", &"[REDACTED]")
            .field("remote_assertions", &self.remote_assertions)
            .field("mcp_oauth_state_key", &"[REDACTED]")
            .field("ui_preferences", &"Arc<dyn UiPreferenceAdministration>")
            .field("screen_sessions", &"Arc<dyn ScreenSessionAdministration>")
            .field(
                "artifacts",
                &self
                    .artifacts
                    .as_ref()
                    .map(|_| "Arc<dyn ArtifactAdministration>"),
            )
            .field("managed_slot_available", &self.managed_slot_available)
            .field("channel_routing_provider", &self.channel_routing_provider)
            .field("stall_timeout", &self.stall_timeout)
            .field("oauth_public_url", &self.oauth_public_url.is_some())
            .field("app_url", &self.app_url.is_some())
            .field(
                "extra_provider_adapters",
                &self.extra_provider_adapters.len(),
            )
            .field("run_event_subscriber", &self.run_event_subscriber.is_some())
            .field("delegation_authority", &self.delegation_authority.is_some())
            .finish_non_exhaustive()
    }
}

/// Shared assembly output plus the background/lifecycle adapters its host must retain.
pub struct PostgresApplicationAssembly {
    /// One original current history observer shared with the actual host enrollment.
    pub thread_history_authority: Arc<PostgresThreadHistoryAuthority>,
    /// Same once-enrolled original dataset binding used by every V2 consumer.
    pub model_dataset_binding: Arc<PostgresModelDatasetBinding>,
    pub custom_model_catalog_inventory: Arc<PostgresCustomModelCatalogInventory>,
    pub runtime_capability_facts: Option<Arc<PostgresRuntimeCapabilityFacts>>,
    pub application: Arc<dyn ApplicationService>,
    /// The Server's original-Pool automation management, dispatch and execution budget adapter.
    pub automations: Option<Arc<crate::automation::PostgresAutomations>>,
    pub run_runtime: Arc<dyn RunRuntime>,
    pub remote_interrupts: Arc<PostgresRemoteInterruptCoordinator>,
    pub mcp_catalog: Arc<PostgresMcpCatalog>,
    pub components: Arc<PostgresComponentAdministration>,
    pub sandboxed_components: Arc<PostgresSandboxedComponentAdministration>,
    pub mcp_connections: Arc<PostgresMcpConnections>,
    pub remote_callback_auth: Arc<PostgresRemoteCallbackAuthenticator>,
    pub tool_cancellations: Arc<ToolCancellationRegistry>,
    pub mcp_revocation_reconciler: McpRevocationReconciler,
    /// Same immutable registrations for context loading and provider dispatch.
    pub provider_extensions: openmybot_application::ProviderExtensions,
    /// Sole delegated Run admission handle, absent without a trusted authority.
    pub delegated_entry: Option<openmybot_application::DelegatedRunEntry>,
    /// Sender-key ingress admission: Some only where Server automation is assembled.
    pub automation_delivery: Option<openmybot_application::automation::AutomationDeliveryEntry>,
    /// Desktop Local SDK Gateway account authority and canonical origin (`spec revision R489`); `None` on Server and when release budgets are incomplete.
    pub sdk_gateway_accounts: Option<(
        Arc<crate::gateway_authority::PostgresGatewayAccounts>,
        String,
    )>,
    /// Desktop Local SDK Gateway authorization journal (`spec revision R490`); `None` on Server and when release budgets are incomplete.
    pub sdk_gateway_authorization_journal:
        Option<Arc<crate::gateway_authorization::journal::GatewayAuthorizationJournal>>,
    sdk_gateway_journal_runtime:
        Option<Arc<crate::gateway_authorization::journal::GatewayAuthorizationJournalRuntimeOwner>>,
    sdk_gateway_login: Option<Arc<crate::sdk_gateway_login::PostgresSdkGatewayLoginService>>,
    /// Desktop Local Account Bridge PostgreSQL/Vault authority store (`spec revision R486`); `None` on Server and when release lacks v4 `account_bridge`.
    pub account_bridge_store: Option<Arc<crate::account_bridge::PostgresAccountBridgeStore>>,
    terminal_runtime: Option<Arc<PostgresRunRuntime>>,
    capture_facts_closed: bool,
    #[cfg(all(feature = "server-runtime", target_os = "macos"))]
    capture_material_layout: CaptureAssemblyMaterialLayout,
}

impl core::fmt::Debug for PostgresApplicationAssembly {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("PostgresApplicationAssembly")
            .field("model_dataset_binding", &self.model_dataset_binding)
            .field(
                "custom_model_catalog_inventory",
                &"PostgresCustomModelCatalogInventory",
            )
            .field("application", &"Arc<dyn ApplicationService>")
            .field("run_runtime", &"Arc<dyn RunRuntime>")
            .field("remote_interrupts", &"PostgresRemoteInterruptCoordinator")
            .field("mcp_catalog", &"PostgresMcpCatalog")
            .field("components", &"PostgresComponentAdministration")
            .field(
                "sandboxed_components",
                &"PostgresSandboxedComponentAdministration",
            )
            .field("mcp_connections", &"PostgresMcpConnections")
            .field(
                "remote_callback_auth",
                &"PostgresRemoteCallbackAuthenticator",
            )
            .field("tool_cancellations", &self.tool_cancellations)
            .field("mcp_revocation_reconciler", &"running")
            .field("provider_extensions", &self.provider_extensions.len())
            .field("delegated_entry", &self.delegated_entry.is_some())
            .field("automation_delivery", &self.automation_delivery.is_some())
            .field("sdk_gateway_accounts", &self.sdk_gateway_accounts.is_some())
            .field("account_bridge_store", &self.account_bridge_store.is_some())
            .finish()
    }
}

/// Actual original reconciler failure; it never grants a closed normal capture source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureAssemblyStopFailure {
    /// The original reconciler was cancelled.
    ReconcilerCancelled,
    /// The original reconciler panicked.
    ReconcilerPanicked,
}

impl PostgresApplicationAssembly {
    /// Stop background reconcilers before dropping database-backed adapter handles.
    pub async fn shutdown(mut self) {
        let _ = self.stop_for_capture().await;
    }

    /// Keep the entire original assembly outside the cancellable waiter. Actual facts drain
    /// and the original reconciler join are both mandatory; a cached join sends no new stop.
    pub async fn stop_for_capture(&mut self) -> Result<(), CaptureAssemblyStopFailure> {
        if let Some(facts) = &self.runtime_capability_facts {
            if !self.capture_facts_closed {
                facts.close();
                self.capture_facts_closed = true;
            }
            facts.drain().await;
        }
        if let Some(runtime_owner) = &self.sdk_gateway_journal_runtime {
            runtime_owner.close();
        }
        if let Some(login) = &self.sdk_gateway_login {
            login.shutdown().await;
        }
        let stopped = self
            .mcp_revocation_reconciler
            .stop_for_capture()
            .await
            .map_err(|error| match error {
                crate::mcp_connections::McpReconcilerStopFailure::Cancelled => {
                    CaptureAssemblyStopFailure::ReconcilerCancelled
                }
                crate::mcp_connections::McpReconcilerStopFailure::Panicked => {
                    CaptureAssemblyStopFailure::ReconcilerPanicked
                }
            });
        if let Some(runtime) = self.terminal_runtime.take() {
            runtime.shutdown_terminal_delivery().await;
        }
        stopped
    }
}

/// Stable assembly failure. Detailed dependency errors remain inside their typed adapters and are
/// not carried toward transport/UI errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("postgres_application_assembly_failed")]
pub struct PostgresApplicationAssemblyError;

/// Assemble the original PostgreSQL boundary for Desktop and downstream hosts.
pub async fn assemble_postgres_application(
    input: PostgresApplicationAssemblyInput,
) -> Result<PostgresApplicationAssembly, PostgresApplicationAssemblyError> {
    assemble_with_automation(input, None, None).await
}

/// Assemble Desktop Local with optional SDK Gateway authority and catalog (`spec revision R489`).
pub async fn assemble_postgres_desktop_application(
    input: PostgresApplicationAssemblyInput,
    sdk_gateway: Option<DesktopSdkGatewayAssemblyInput>,
) -> Result<PostgresApplicationAssembly, PostgresApplicationAssemblyError> {
    assemble_with_automation(input, None, sdk_gateway).await
}

/// Assemble the Server with its own scoped PostgreSQL automation authority.
pub async fn assemble_postgres_server_application(
    input: PostgresApplicationAssemblyInput,
) -> Result<PostgresApplicationAssembly, PostgresApplicationAssemblyError> {
    if input.delegation_authority.is_some() {
        return Err(fail("server_automation_authority"));
    }
    let authority = crate::automation::PostgresAutomationAuthority::new(
        input.pool.clone(),
        input.deployment.clone(),
        input.tenant.clone(),
    );
    assemble_with_automation(input, Some(authority), None).await
}

async fn assemble_with_automation(
    input: PostgresApplicationAssemblyInput,
    automation_authority: Option<crate::automation::PostgresAutomationAuthority>,
    sdk_gateway: Option<DesktopSdkGatewayAssemblyInput>,
) -> Result<PostgresApplicationAssembly, PostgresApplicationAssemblyError> {
    let PostgresApplicationAssemblyInput {
        recovery_gate,
        pool,
        listener_database,
        deployment,
        tenant,
        single_user,
        admin_floor,
        model,
        credential_key_id,
        credential_vault,
        audit_key,
        remote_assertions,
        mcp_oauth_state_key,
        policy_store,
        ui_preferences,
        screen_sessions,
        artifacts,
        runtime_capabilities,
        remote_agent_probe,
        managed_slot_available,
        channel_routing_provider,
        stall_timeout,
        oauth_public_url,
        app_url,
        extra_provider_adapters,
        run_event_subscriber,
        delegation_authority,
    } = input;
    if !single_user
        && (!extra_provider_adapters.is_empty()
            || run_event_subscriber.is_some()
            || delegation_authority.is_some())
    {
        return Err(fail("delegated_single_user"));
    }
    let automation_enabled = automation_authority.is_some();
    let delegation_authority = automation_authority
        .map(|authority| Arc::new(authority) as Arc<dyn openmybot_application::DelegationAuthority>)
        .or(delegation_authority);
    if (automation_enabled || !single_user) && sdk_gateway.is_some() {
        return Err(fail("sdk_gateway_desktop_only"));
    }
    let provider_extensions =
        openmybot_application::ProviderExtensions::try_new(extra_provider_adapters)
            .map_err(|_| fail("provider_extensions"))?;
    if audit_key.is_empty() || mcp_oauth_state_key.is_empty() {
        return Err(fail("key_material"));
    }
    if !recovery_gate.matches_server_scope(&pool, deployment.as_str(), tenant.as_str()) {
        return Err(fail("recovery_gate"));
    }
    let audit_key = audit_key.expose();
    let agent_administration = Arc::new(
        PostgresAgentAdministration::new(
            pool.clone(),
            credential_vault.clone(),
            audit_key.to_vec(),
            remote_agent_probe,
            managed_slot_available,
        )
        .map_err(|_| fail("agent_administration"))?,
    );
    let owned_credentials = Arc::new(
        PostgresOwnedCredentialRetirer::new(
            pool.clone(),
            audit_key.to_vec(),
            recovery_gate.clone(),
        )
        .map_err(|_| fail("owned_credentials"))?,
    );
    let people = PostgresPeopleAdministration::new(pool.clone(), admin_floor, audit_key.to_vec())
        .map_err(|_| fail("people"))?
        .with_owned_credential_retirer(owned_credentials);
    let runtime_owner = format!(
        "runtime:{}",
        mint_thread_id(&deployment).map_err(|_| fail("runtime_owner"))?
    );
    let run_runtime = PostgresRunRuntime::new(
        pool.clone(),
        runtime_owner.clone(),
        DEFAULT_THREAD_LEASE_DURATION,
        DEFAULT_DISPATCH_CLAIM_DURATION,
        recovery_gate.clone(),
    )
    .map_err(|_| fail("run_runtime"))?;
    let remote_interrupts = Arc::new(
        PostgresRemoteInterruptCoordinator::new(
            pool.clone(),
            runtime_owner.clone(),
            audit_key.to_vec(),
        )
        .map_err(|_| fail("remote_interrupts"))?,
    );
    let desktop_local_egress = sdk_gateway.is_some();
    let (sdk_gateway_config, account_bridge_input, native_computer_input) = match sdk_gateway {
        Some(desktop) => (
            desktop.sdk_gateway,
            desktop.account_bridge,
            desktop.native_computer,
        ),
        None => (None, None, None),
    };
    let sdk_gateway_origin = match &sdk_gateway_config {
        Some(config) => crate::gateway_authority::normalize_gateway_origin(&config.origin)
            .map_err(|_| fail("sdk_gateway_origin"))?,
        None => crate::gateway_authority::normalize_gateway_origin(
            crate::gateway_authority::DEFAULT_SDK_GATEWAY_ORIGIN,
        )
        .map_err(|_| fail("sdk_gateway_origin"))?,
    };
    let (sdk_gateway_accounts, sdk_gateway_journal_runtime, sdk_gateway_authorization_journal) =
        match sdk_gateway_config {
            Some(config) => {
                let accounts = Arc::new(
                    crate::gateway_authority::PostgresGatewayAccounts::new(
                        pool.clone(),
                        credential_vault.clone(),
                        deployment.clone(),
                        tenant.clone(),
                        SecretBytes::new(audit_key.to_vec()),
                        config.dialer,
                        &sdk_gateway_origin,
                        recovery_gate.clone(),
                    )
                    .map_err(|_| fail("sdk_gateway_accounts"))?
                    .with_desktop_keep_alive_slot(),
                );
                let journal_runtime = Arc::new(
                    crate::gateway_authorization::journal::GatewayAuthorizationJournalRuntimeOwner::new(
                        pool.clone(),
                        deployment.clone(),
                        tenant.clone(),
                        &config.installation_id,
                    )
                    .map_err(|_| fail("sdk_gateway_journal_runtime"))?,
                );
                let journal = Arc::new(
                    crate::gateway_authorization::journal::GatewayAuthorizationJournal::new(
                        pool.clone(),
                        deployment.clone(),
                        tenant.clone(),
                        SecretBytes::new(audit_key.to_vec()),
                        &journal_runtime,
                    )
                    .map_err(|_| fail("sdk_gateway_authorization_journal"))?,
                );
                (Some(accounts), Some(journal_runtime), Some(journal))
            }
            None => (None, None, None),
        };
    let (account_bridge_store, account_bridge_admin): (
        Option<Arc<crate::account_bridge::PostgresAccountBridgeStore>>,
        Option<Arc<dyn openmybot_application::account_bridge::AccountBridgeAdministration>>,
    ) = match account_bridge_input {
        Some(config) => {
            let store = Arc::new(
                crate::account_bridge::PostgresAccountBridgeStore::new(
                    pool.clone(),
                    credential_vault.clone(),
                    deployment.clone(),
                    tenant.clone(),
                    SecretBytes::new(audit_key.to_vec()),
                )
                .map_err(|_| fail("account_bridge_store"))?,
            );
            let coordinator: Arc<
                dyn openmybot_application::account_bridge::AccountBridgeAdministration,
            > = Arc::new(
                openmybot_application::account_bridge::AccountBridgeCoordinator::new(
                    Arc::clone(&store)
                        as Arc<dyn openmybot_application::account_bridge::AccountBridgeAuthority>,
                    config.plugin,
                    config.browser_opener,
                ),
            );
            (Some(store), Some(coordinator))
        }
        None => (None, None),
    };
    let model_dataset_binding = Arc::new(
        PostgresModelDatasetBinding::unbound(pool.clone(), deployment.clone(), tenant.clone())
            .map_err(|_| fail("model_dataset_binding"))?,
    );
    let thread_directory = PostgresThreadDirectory::with_runtime(
        pool.clone(),
        listener_database
            .clone()
            .with_application_name("openbot-thread-events"),
        runtime_owner,
        DEFAULT_THREAD_LEASE_DURATION,
        recovery_gate.clone(),
    )
    .map_err(|_| fail("thread_directory"))?
    .with_model_dataset_binding(model_dataset_binding.clone())
    .map_err(|_| fail("thread_directory_model_dataset"))?;
    let thread_directory = match &sdk_gateway_accounts {
        Some(accounts) => thread_directory
            .with_sdk_gateway_accounts(Arc::clone(accounts), &sdk_gateway_origin)
            .map_err(|_| fail("thread_directory_sdk_gateway"))?,
        None => thread_directory,
    };
    let thread_directory = if account_bridge_store.is_some() {
        thread_directory
            .with_account_bridge_enabled()
            .map_err(|_| fail("thread_directory_account_bridge"))?
    } else {
        thread_directory
    };
    let pending_inputs = Arc::new(openmybot_application::PendingInputDispatcher::new(
        Arc::new(thread_directory.clone()),
        artifacts
            .clone()
            .unwrap_or_else(|| Arc::new(openmybot_application::NoArtifactAdministration)),
    ));
    let run_runtime = run_runtime.with_pending_input_dispatcher(pending_inputs);
    let delegation_store = delegation_authority.as_ref().map(|_| {
        Arc::new(crate::delegation::PostgresDelegatedRunStore::new(
            pool.clone(),
            thread_directory.clone(),
            deployment.clone(),
            tenant.clone(),
        ))
    });
    let delegation_runtime =
        delegation_authority
            .zip(delegation_store.as_ref())
            .map(|(authority, store)| {
                Arc::new(openmybot_application::DelegationRuntime::new(
                    deployment.clone(),
                    tenant.clone(),
                    single_user,
                    authority,
                    store.clone(),
                ))
            });
    let delegated_entry = delegation_runtime
        .as_ref()
        .map(|runtime| openmybot_application::DelegatedRunEntry::new(runtime.clone()));
    let run_runtime = match &delegation_runtime {
        Some(runtime) => run_runtime.with_delegation_runtime(Arc::downgrade(runtime)),
        None => run_runtime,
    };
    let terminal_enabled = run_event_subscriber.is_some();
    let run_runtime = Arc::new(match run_event_subscriber {
        Some(subscriber) => run_runtime.with_terminal_subscriber(subscriber),
        None => run_runtime,
    });
    if let Some(store) = &delegation_store {
        store
            .bind_callback_runtime(&run_runtime)
            .map_err(|_| fail("delegated_callback_runtime"))?;
    }
    let memory = PostgresMemoryAdministration::new(pool.clone())
        .with_effect_audit_key(audit_key.to_vec())
        .map_err(|_| fail("memory_effect_audit"))?;

    let default_egress =
        || EgressPolicy::default().with_desktop_dns_benchmarking_tls_only(desktop_local_egress);
    let mcp_client = SafeRmcpClient::new(
        SafeDialer::new(default_egress()),
        SchemePolicy::HttpsOnly,
        stall_timeout,
    );
    let mcp_catalog = Arc::new(
        PostgresMcpCatalog::new(pool.clone(), mcp_client.clone(), audit_key.to_vec())
            .map_err(|_| fail("mcp_catalog"))?,
    );
    let drive_oauth = GoogleDriveOAuthClient::new(SafeDialer::new(default_egress()))
        .map_err(|_| fail("drive_oauth"))?;
    let drive_transport = GoogleDriveRestTransport::new(SafeDialer::new(default_egress()))
        .map_err(|_| fail("drive_transport"))?;
    let mcp_credentials = Arc::new(
        PostgresMcpCredentialBroker::new(
            pool.clone(),
            credential_vault.clone(),
            recovery_gate.clone(),
        )
        .with_user_oauth(
            SafeDialer::new(default_egress()),
            SchemePolicy::HttpsOnly,
            audit_key.to_vec(),
        )
        .map_err(|_| fail("mcp_user_oauth"))?
        .with_google_drive_oauth(drive_oauth.clone()),
    );
    match tokio::time::timeout(
        Duration::from_secs(30),
        mcp_catalog.refresh_startup_servers(&mcp_credentials),
    )
    .await
    {
        Ok(Ok(report)) => tracing::info!(
            refreshed = report.refreshed,
            failed = report.failed,
            authenticated_deferred = report.authenticated_deferred,
            "MCP startup catalog sweep completed"
        ),
        Ok(Err(_)) => return Err(fail("mcp_startup_sweep")),
        Err(_) => tracing::warn!(
            code = "mcp_startup_sweep_timeout",
            "MCP startup catalog sweep exceeded 30 second aggregate budget"
        ),
    }
    let mcp_connections = Arc::new(
        PostgresMcpConnections::new(
            pool.clone(),
            credential_vault.clone(),
            McpOAuthClient::new(SafeDialer::new(default_egress()), SchemePolicy::HttpsOnly),
            mcp_catalog.clone(),
            deployment.clone(),
            tenant.clone(),
            mcp_oauth_state_key.expose().to_vec(),
            audit_key.to_vec(),
            oauth_public_url.as_deref(),
            app_url.as_deref(),
            SchemePolicy::HttpsOnly,
            recovery_gate.clone(),
        )
        .map_err(|_| fail("mcp_connections"))?
        .with_mcp_credentials(mcp_credentials.clone())
        .with_google_drive_oauth(drive_oauth),
    );
    let tool_approvals = Arc::new(
        PostgresToolApprovalCoordinator::new(
            pool.clone(),
            deployment.clone(),
            tenant.clone(),
            audit_key.to_vec(),
            recovery_gate.clone(),
        )
        .map_err(|_| fail("tool_approvals"))?,
    );
    let tool_cancellations = Arc::new(ToolCancellationRegistry::default());
    let tool_control = PostgresBuiltInToolControlPlane::new(
        pool.clone(),
        deployment.clone(),
        tenant.clone(),
        policy_store.clone(),
        Arc::new(memory.clone()),
        recovery_gate.clone(),
    )
    .with_mcp(mcp_catalog.clone(), mcp_client)
    .with_google_drive(drive_transport)
    .with_tool_approvals(tool_approvals.clone())
    .with_tool_cancellations(tool_cancellations.clone())
    .with_mcp_credentials(mcp_credentials);
    let tool_control = match &native_computer_input {
        Some(native) if native.expose_tools => {
            tool_control.with_native_computer(Arc::clone(&native.port))
        }
        _ => tool_control,
    };
    let tool_journal = PostgresToolJournal::new(pool.clone(), audit_key.to_vec())
        .map_err(|_| fail("tool_journal"))?;
    let callback_tokens = PostgresAgentCallbackTokens::new(
        pool.clone(),
        deployment.clone(),
        tenant.clone(),
        audit_key.to_vec(),
    )
    .map_err(|_| fail("callback_tokens"))?;
    let remote_callback_auth = Arc::new(
        PostgresRemoteCallbackAuthenticator::new(
            pool.clone(),
            deployment.clone(),
            tenant.clone(),
            single_user,
            remote_assertions,
            audit_key.to_vec(),
            recovery_gate.clone(),
        )
        .map_err(|_| fail("remote_callback_auth"))?
        .with_mcp_catalog(mcp_catalog.clone())
        .with_delegation_runtime(delegation_runtime.clone(), run_runtime.clone()),
    );
    let credentials = Arc::new(
        PostgresCredentialAdministration::new(
            pool.clone(),
            credential_vault.clone(),
            deployment.clone(),
            tenant.clone(),
            SecretBytes::new(audit_key.to_vec()),
            mcp_connections.clone(),
        )
        .map_err(|_| fail("credential_administration"))?
        .with_model_reference("openai".to_owned(), credential_key_id.clone())
        .map_err(|_| fail("credential_model_reference"))?,
    );
    let model_connections = Arc::new(
        crate::model_connections::PostgresModelConnections::new(
            pool.clone(),
            credential_vault.clone(),
            deployment.clone(),
            tenant.clone(),
            SecretBytes::new(audit_key.to_vec()),
        )
        .map_err(|_| fail("model_connections"))?
        .with_probe_dialer(SafeDialer::new(default_egress())),
    );
    let thread_history_authority = Arc::new(
        PostgresThreadHistoryAuthority::new(pool.clone(), deployment.clone(), tenant.clone())
            .map_err(|_| fail("thread_history_authority"))?,
    );
    thread_history_authority
        .enroll_clear_audit_checkpoint_key(SecretBytes::new(audit_key.to_vec()))
        .map_err(|_| fail("thread_history_authority"))?;
    let custom_model_catalog_inventory = Arc::new(
        PostgresCustomModelCatalogInventory::new(pool.clone(), deployment.clone(), tenant.clone())
            .map_err(|_| fail("custom_model_catalog"))?,
    );
    let sdk_gateway_model_catalog = match &sdk_gateway_accounts {
        Some(accounts) => Some(Arc::new(
            crate::sdk_gateway_model_catalog::PostgresSdkGatewayModelCatalog::new(
                pool.clone(),
                deployment.clone(),
                tenant.clone(),
                Arc::clone(accounts),
                &sdk_gateway_origin,
                recovery_gate.clone(),
            )
            .map_err(|_| fail("sdk_gateway_model_catalog"))?,
        )),
        None => None,
    };
    let sdk_gateway_login = match (
        &sdk_gateway_accounts,
        &sdk_gateway_authorization_journal,
        &sdk_gateway_model_catalog,
    ) {
        (Some(accounts), Some(journal), Some(catalog)) => Some(Arc::new(
            crate::sdk_gateway_login::PostgresSdkGatewayLoginService::new(
                deployment.clone(),
                tenant.clone(),
                Arc::clone(accounts),
                Arc::clone(journal),
                Arc::clone(catalog)
                    as Arc<
                        dyn openmybot_application::sdk_gateway_model_catalog::SdkGatewayModelCatalog,
                    >,
            ),
        )),
        _ => None,
    };
    let channels = ChannelRepo::new(pool.clone());
    let runtime_capability_facts = runtime_capabilities
        .as_ref()
        .map(|_| {
            PostgresRuntimeCapabilityFacts::from_assembly(RuntimeCapabilityAssemblyFactsInput {
                pool: pool.clone(),
                deployment: deployment.clone(),
                tenant: tenant.clone(),
                policy: policy_store.clone(),
                vault: credential_vault.clone(),
                default_key_id: credential_key_id.clone(),
                environment_key: channel_routing_provider
                    .environment_api_key
                    .as_ref()
                    .map(|key| Arc::new(SecretBytes::new(key.expose().to_vec()))),
                sdk_gateway_origin: sdk_gateway_origin.clone(),
                channels: channels.clone(),
                people: people.clone(),
                threads: thread_directory.clone(),
                tools: tool_control.clone(),
                models: model_connections.clone(),
                native_computer: native_computer_input
                    .as_ref()
                    .map(|native| Arc::clone(&native.port)),
            })
            .map(Arc::new)
        })
        .transpose()
        .map_err(|_| fail("runtime_capability_dependencies"))?;
    let runtime_capability_collector = match (&runtime_capabilities, &runtime_capability_facts) {
        (Some(factory), Some(facts)) => Some(
            factory
                .build(Arc::clone(facts))
                .map_err(|_| fail("runtime_capability_host"))?,
        ),
        _ => None,
    };
    let channel_routing = build_channel_routing(
        pool.clone(),
        model,
        credential_key_id,
        credential_vault.clone(),
        audit_key.to_vec(),
        stall_timeout,
        channel_routing_provider,
        desktop_local_egress,
    )?;
    let components = Arc::new(
        PostgresComponentAdministration::new(pool.clone(), audit_key.to_vec())
            .map_err(|_| fail("components"))?
            .with_policy(policy_store.clone()),
    );
    let sandboxed_components = Arc::new(
        PostgresSandboxedComponentAdministration::new(pool.clone(), audit_key.to_vec())
            .map_err(|_| fail("sandboxed_components"))?,
    );
    #[cfg(all(feature = "server-runtime", target_os = "macos"))]
    let capture_screen = Arc::downgrade(&screen_sessions);
    let automations = automation_enabled
        .then(|| {
            crate::automation::PostgresAutomations::new(
                pool.clone(),
                deployment.clone(),
                tenant.clone(),
                SecretBytes::new(audit_key.to_vec()),
                credential_vault,
                recovery_gate.clone(),
            )
        })
        .transpose()
        .map_err(|_| fail("automations"))?
        .map(Arc::new);
    let automation_delivery = automations.as_ref().map(|automations| {
        openmybot_application::automation::AutomationDeliveryEntry::new(automations.clone())
    });
    let application = OpenMyBotApplication::new(channels.clone())
        .with_people(people)
        .with_audit(PostgresAuditReader::new(pool.clone()))
        .with_policy(policy_store)
        .with_tools(tool_control, tool_journal)
        .with_threads(thread_directory)
        .with_memory(memory)
        .with_agent_callback_tokens(callback_tokens)
        .with_channel_administration(Arc::new(channels))
        .with_channel_routing(Arc::new(channel_routing))
        .with_agent_directory(Arc::new(PostgresAgentDirectory::new(pool.clone())))
        .with_agent_administration(agent_administration)
        .with_component_administration(components.clone())
        .with_sandboxed_component_administration(sandboxed_components.clone())
        .with_mcp_connections(mcp_connections.clone())
        .with_credentials(credentials)
        .with_model_connections(model_connections)
        .with_custom_model_catalog_inventory(custom_model_catalog_inventory.clone())
        .with_tool_approvals(tool_approvals)
        .with_ui_preferences(ui_preferences)
        .with_run_cost_budgets(Arc::new(PostgresRunCostBudgetAdministration::new(
            pool.clone(),
        )))
        .with_remote_interrupts(remote_interrupts.clone())
        .with_screen_sessions(screen_sessions)
        .with_thread_history_deletion(thread_history_authority.clone());
    let application = match &automations {
        Some(automations) => application.with_automation_definitions(automations.clone()),
        None => application,
    };
    let application = match artifacts {
        Some(artifacts) => application.with_artifacts(artifacts),
        None => application,
    };
    let application = match sdk_gateway_model_catalog {
        Some(catalog) => application.with_sdk_gateway_model_catalog(catalog),
        None => application,
    };
    let application = match &sdk_gateway_login {
        Some(login) => application.with_sdk_gateway_login(Arc::clone(login)
            as Arc<dyn openmybot_application::sdk_gateway_login::SdkGatewayLoginAdministration>),
        None => application,
    };
    let application = match account_bridge_admin {
        Some(bridge) => application.with_account_bridge(bridge),
        None => application,
    };
    let application = match native_computer_input {
        Some(native) => application.with_native_computer(native.port),
        None => application,
    };
    let application = match runtime_capability_collector {
        Some(collector) => application.with_runtime_capabilities(collector),
        None => application,
    };
    let application = match delegation_runtime {
        Some(runtime) => application.with_delegation_runtime(runtime),
        None => application,
    };
    let application: Arc<dyn ApplicationService> = Arc::new(application);
    #[cfg(all(feature = "server-runtime", target_os = "macos"))]
    let capture_material_layout = CaptureAssemblyMaterialLayout {
        application: Arc::downgrade(&application),
        screen: capture_screen,
    };
    let mcp_revocation_reconciler = McpRevocationReconciler::start(mcp_connections.clone());
    Ok(PostgresApplicationAssembly {
        thread_history_authority,
        model_dataset_binding,
        custom_model_catalog_inventory,
        runtime_capability_facts,
        application,
        automations,
        terminal_runtime: terminal_enabled.then(|| run_runtime.clone()),
        run_runtime,
        provider_extensions,
        delegated_entry,
        automation_delivery,
        sdk_gateway_accounts: sdk_gateway_accounts.map(|accounts| (accounts, sdk_gateway_origin)),
        sdk_gateway_authorization_journal,
        sdk_gateway_journal_runtime,
        sdk_gateway_login,
        account_bridge_store,
        remote_interrupts,
        mcp_catalog,
        components,
        sandboxed_components,
        mcp_connections,
        remote_callback_auth,
        tool_cancellations,
        mcp_revocation_reconciler,
        capture_facts_closed: false,
        #[cfg(all(feature = "server-runtime", target_os = "macos"))]
        capture_material_layout,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_channel_routing(
    pool: Pool,
    model: String,
    credential_key_id: String,
    credential_vault: CredentialRecordVault,
    audit_key: Vec<u8>,
    stall_timeout: Option<Duration>,
    provider: ChannelRoutingProviderInput,
    desktop_local_egress: bool,
) -> Result<PostgresChannelRouting, PostgresApplicationAssemblyError> {
    let environment_fallback = provider
        .environment_api_key
        .map(|key| OpenAiApiKey::from_bytes(key.expose().to_vec()))
        .transpose()
        .map_err(|_| fail("channel_environment_key"))?;
    let credentials = Arc::new(
        PostgresOpenAiCredentialSource::new(
            pool.clone(),
            credential_vault,
            credential_key_id,
            environment_fallback,
        )
        .map_err(|_| fail("channel_credentials"))?,
    );
    let egress = EgressPolicy::new(
        CidrAllowlist::parse_exact(provider.egress_allow_cidrs.iter().map(String::as_str))
            .map_err(|_| fail("channel_egress"))?,
    )
    .with_desktop_dns_benchmarking_tls_only(desktop_local_egress);
    let adapter: Arc<dyn ProviderAdapter> = Arc::new(OpenAiProvider::new_with_credential_source(
        OpenAiProviderConfig::new_with_transport_policy(
            provider.endpoint,
            model,
            CHANNEL_ROUTING_PROTOCOL,
            SafeHttpBudget::new(16 * 1024 * 1024, Duration::from_secs(10))
                .map_err(|_| fail("channel_budget"))?,
            stall_timeout,
            if provider.allow_http {
                SchemePolicy::HttpOrHttps
            } else {
                SchemePolicy::HttpsOnly
            },
        )
        .map_err(|_| fail("channel_provider_config"))?,
        credentials,
        SafeDialer::new(egress),
    ));
    PostgresChannelRouting::new(pool, audit_key, adapter).map_err(|_| fail("channel_routing"))
}

fn fail(phase: &'static str) -> PostgresApplicationAssemblyError {
    tracing::error!(phase, "PostgreSQL application assembly failed");
    PostgresApplicationAssemblyError
}
