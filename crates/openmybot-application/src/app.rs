//! [`OpenMyBotApplication`] —— [`ApplicationService`] 的具体实现，把端口与 use case 接起来。
//!
//! # tracing 从第一个垂直切片就生效（v3 §24 G1 判据第四条）
//!
//! 两个入口各挂一个 `#[tracing::instrument]` span，字段取 §16.4 的关联字段。三条纪律
//! 在这里是**代码形态**不是注释：
//!
//! 1. `skip_all` —— 参数一个都不自动记录。没有它，`#[instrument]` 会把 `auth` 与
//!    `command` 用 `Debug` 打出去，于是 `AuthContext` 的角色集合与 auth generation、
//!    以及不透明游标，全都进了日志。contracts 刻意不给 `AuthContext` 实现 `Serialize`，
//!    而 `Debug` 是那道防线上的缺口 —— `skip_all` 把它堵上。
//! 2. 身份只取**需要的 ID 字段**（deployment / tenant / actor），逐个用 `Display` 写入。
//! 3. 字段名全集登记在 [`APPLICATION_SPAN_FIELDS`]，每一项都必须有基数裁决
//!    （见 [`crate::service::TRACE_ONLY_SPAN_FIELDS`]）。

use core::time::Duration;

use async_trait::async_trait;
use openmybot_contracts::auth::AuthContext;
use openmybot_contracts::command::{AppCommand, AppReply, SubscriptionRequest};
use openmybot_contracts::error::AppError;
use tracing::Span;

use crate::agent_admin::{
    AgentCallbackTokenAdministration, NoAgentCallbackTokenAdministration,
    issue_agent_callback_token, revoke_agent_callback_token,
};
use crate::approval_admin::{
    NoToolApprovalAdministration, ToolApprovalAdministration, decide_tool_approval,
    list_pending_tool_approvals, subscribe_tool_approval_activity,
};
use crate::artifacts::{
    ArtifactAdministration, NoArtifactAdministration, get_artifact_metadata,
    save_run_message_text_artifact,
};
use crate::components::{
    ComponentAdministration, NoComponentAdministration, await_component_human_decision,
    call_component_function, decide_component, list_component_data_functions, list_components,
    list_components_for_agent, list_pending_component_human_decisions,
    resolve_component_human_decision, sync_component_catalogue, update_component_governance,
};
use crate::mcp_connections::{
    McpConnectionAdministration, NoMcpConnectionAdministration, add_curated_mcp_server,
    add_custom_mcp_server, begin_mcp_oauth, disconnect_mcp_connection, grant_plugin,
    list_mcp_admin_page, list_mcp_connections, list_plugins_for_agent, refresh_mcp_server,
    register_mcp_oauth_client, remove_mcp_server, remove_plugin_skill, revoke_plugin,
    save_plugin_skill,
};
use crate::ports::{
    AgentAdministration, AgentDirectory, AuditReader, ChannelAdministration, ChannelReader,
    ChannelRoutingBackend, MemoryAdministration, NoAgentAdministration, NoAgentDirectory,
    NoAuditReader, NoChannelAdministration, NoChannelRoutingBackend, NoMemoryAdministration,
    NoPeopleAdministration, NoPolicyAdministration, NoThreadDirectory, NoThreadHistoryDeletion,
    PeopleAdministration, PolicyAdministration, ThreadDirectory, ThreadHistoryDeletion,
};
use crate::provider::{NoRemoteInterruptCoordinator, RemoteInterruptCoordinator};
use crate::remote_interrupt::{list_pending_remote_interrupts, resolve_remote_interrupt};
use crate::run_cost_budget::{
    NoRunCostBudgetAdministration, RunCostBudgetAdministration, get_run_cost_budget,
    replace_run_cost_budget,
};
use crate::sandboxed_components::{
    NoSandboxedComponentAdministration, SandboxedComponentAdministration,
    authorize_sandboxed_component, delete_sandboxed_component, list_published_sandboxed_components,
    list_sandboxed_components, publish_sandboxed_component, save_sandboxed_component,
};
use crate::screen_sessions::{
    NoScreenSessionAdministration, ScreenSessionAdministration, apply_screen_input,
    control_screen_session, get_thread_computer, issue_screen_session,
};
use crate::service::{AppEventStream, ApplicationService, command_kind, subscription_kind};
use crate::tool::{
    NoToolControlPlane, NoToolJournal, ToolControlPlane, ToolJournal, invoke_tool_guarded,
};
use crate::ui_preferences::{
    NoUiPreferenceAdministration, UiPreferenceAdministration, get_ui_preferences,
    update_ui_preferences,
};
use crate::use_cases::thread::{begin_thread_run_v2, delete_thread_history};
use crate::use_cases::{
    DEFAULT_HEARTBEAT_PERIOD, admin_status, begin_thread_run, cancel_thread_run,
    change_person_access, change_person_role, correct_memory, create_agent, create_channel,
    current_user, delete_agent, duplicate_agent, get_action_policy, get_memory_control,
    get_thread_conversation, get_thread_history, get_thread_status, get_visible_agent,
    get_visible_channel, health, health_stream, list_audit_events, list_memories, list_people,
    list_visible_agents, list_visible_channels, mint_thread_id, mutate_memory, recall_memories,
    remember_memory, route_channel_message, set_action_policy, set_agent_hidden,
    subscribe_channel_activity, subscribe_thread_events, test_agent_connection, update_agent,
    update_memory_control,
};

fn refuse_unbound_delegation(auth: &AuthContext) -> Result<(), AppError> {
    if auth.delegation().is_some() {
        return Err(AppError::PolicyRefused {
            rule: "delegated_authority_refused".into(),
            decision: None,
        });
    }
    Ok(())
}

/// [`ApplicationService`] 的生产实现。
///
/// 它对具体数据源一无所知：`R` 是任何满足 [`ChannelReader`] 的类型。`openmybot-server` 与
/// `openmybot-desktop` 各自注入 `openmybot-infra` 的实现，测试注入内存 fake —— 三条路径穿的
/// 是同一份业务代码，这正是 §24 G1「ApplicationService 经 Axum/Tauri 结果一致」的前提。
pub struct OpenMyBotApplication<
    R,
    P = NoPeopleAdministration,
    A = NoAuditReader,
    K = NoPolicyAdministration,
    C = NoToolControlPlane,
    J = NoToolJournal,
    T = NoThreadDirectory,
    M = NoMemoryAdministration,
    B = NoAgentCallbackTokenAdministration,
> {
    channels: R,
    people: P,
    audit: A,
    policies: K,
    tool_control: C,
    tool_journal: J,
    threads: T,
    memory: M,
    callback_tokens: B,
    agents: std::sync::Arc<dyn AgentDirectory>,
    agent_administration: std::sync::Arc<dyn AgentAdministration>,
    components: std::sync::Arc<dyn ComponentAdministration>,
    sandboxed_components: std::sync::Arc<dyn SandboxedComponentAdministration>,
    channel_administration: std::sync::Arc<dyn ChannelAdministration>,
    channel_routing: std::sync::Arc<dyn ChannelRoutingBackend>,
    mcp_connections: std::sync::Arc<dyn McpConnectionAdministration>,
    credentials: std::sync::Arc<dyn crate::credential_admin::CredentialAdministration>,
    model_connections: std::sync::Arc<dyn crate::model_connections::ModelConnectionAdministration>,
    custom_model_catalog: std::sync::Arc<dyn crate::CustomModelCatalogInventory>,
    custom_model_catalog_deliveries:
        std::sync::Arc<crate::custom_model_catalog_delivery::CustomModelCatalogRegistry>,
    tool_approvals: std::sync::Arc<dyn ToolApprovalAdministration>,
    ui_preferences: std::sync::Arc<dyn UiPreferenceAdministration>,
    run_cost_budgets: std::sync::Arc<dyn RunCostBudgetAdministration>,
    remote_interrupts: std::sync::Arc<dyn RemoteInterruptCoordinator>,
    screen_sessions: std::sync::Arc<dyn ScreenSessionAdministration>,
    artifacts: std::sync::Arc<dyn ArtifactAdministration>,
    thread_history_deletion: std::sync::Arc<dyn ThreadHistoryDeletion>,
    public_artifact_reads:
        std::sync::Arc<crate::artifact_read_protocol::PublicArtifactReadRegistry>,
    delegation_runtime: Option<std::sync::Arc<crate::DelegationRuntime>>,
    automation_definitions: Option<std::sync::Arc<dyn crate::automation::AutomationDefinitions>>,
    sdk_gateway_model_catalog:
        Option<std::sync::Arc<dyn crate::sdk_gateway_model_catalog::SdkGatewayModelCatalog>>,
    sdk_gateway_login:
        Option<std::sync::Arc<dyn crate::sdk_gateway_login::SdkGatewayLoginAdministration>>,
    account_bridge: Option<std::sync::Arc<dyn crate::account_bridge::AccountBridgeAdministration>>,
    native_computer: Option<std::sync::Arc<dyn crate::native::NativeComputer>>,
    runtime_capabilities:
        Option<std::sync::Arc<dyn crate::runtime_capabilities::RuntimeCapabilitiesCollector>>,
    heartbeat_period: Duration,
}

impl<R>
    OpenMyBotApplication<
        R,
        NoPeopleAdministration,
        NoAuditReader,
        NoPolicyAdministration,
        NoToolControlPlane,
        NoToolJournal,
        NoThreadDirectory,
        NoMemoryAdministration,
        NoAgentCallbackTokenAdministration,
    >
{
    /// 注入端口实现。
    pub fn new(channels: R) -> Self {
        Self {
            channels,
            people: NoPeopleAdministration,
            audit: NoAuditReader,
            policies: NoPolicyAdministration,
            tool_control: NoToolControlPlane,
            tool_journal: NoToolJournal,
            threads: NoThreadDirectory,
            memory: NoMemoryAdministration,
            callback_tokens: NoAgentCallbackTokenAdministration,
            agents: std::sync::Arc::new(NoAgentDirectory),
            agent_administration: std::sync::Arc::new(NoAgentAdministration),
            components: std::sync::Arc::new(NoComponentAdministration),
            sandboxed_components: std::sync::Arc::new(NoSandboxedComponentAdministration),
            channel_administration: std::sync::Arc::new(NoChannelAdministration),
            channel_routing: std::sync::Arc::new(NoChannelRoutingBackend),
            mcp_connections: std::sync::Arc::new(NoMcpConnectionAdministration),
            credentials: std::sync::Arc::new(crate::credential_admin::NoCredentialAdministration),
            model_connections: std::sync::Arc::new(
                crate::model_connections::NoModelConnectionAdministration,
            ),
            custom_model_catalog: std::sync::Arc::new(crate::NoCustomModelCatalogInventory),
            custom_model_catalog_deliveries: std::sync::Arc::new(
                crate::custom_model_catalog_delivery::CustomModelCatalogRegistry::new(),
            ),
            tool_approvals: std::sync::Arc::new(NoToolApprovalAdministration),
            ui_preferences: std::sync::Arc::new(NoUiPreferenceAdministration),
            run_cost_budgets: std::sync::Arc::new(NoRunCostBudgetAdministration),
            remote_interrupts: std::sync::Arc::new(NoRemoteInterruptCoordinator),
            screen_sessions: std::sync::Arc::new(NoScreenSessionAdministration),
            artifacts: std::sync::Arc::new(NoArtifactAdministration),
            thread_history_deletion: std::sync::Arc::new(NoThreadHistoryDeletion),
            public_artifact_reads: std::sync::Arc::new(
                crate::artifact_read_protocol::PublicArtifactReadRegistry::new(),
            ),
            delegation_runtime: None,
            automation_definitions: None,
            sdk_gateway_model_catalog: None,
            sdk_gateway_login: None,
            account_bridge: None,
            native_computer: None,
            runtime_capabilities: None,
            heartbeat_period: DEFAULT_HEARTBEAT_PERIOD,
        }
    }
}

impl<R, P, A, K, C, J, T, M, B> OpenMyBotApplication<R, P, A, K, C, J, T, M, B> {
    /// 注入 people/auth 原子端口。
    #[must_use]
    pub fn with_people<Q>(self, people: Q) -> OpenMyBotApplication<R, Q, A, K, C, J, T, M, B> {
        OpenMyBotApplication {
            channels: self.channels,
            people,
            audit: self.audit,
            policies: self.policies,
            tool_control: self.tool_control,
            tool_journal: self.tool_journal,
            threads: self.threads,
            memory: self.memory,
            callback_tokens: self.callback_tokens,
            agents: self.agents,
            agent_administration: self.agent_administration,
            components: self.components,
            sandboxed_components: self.sandboxed_components,
            channel_administration: self.channel_administration,
            channel_routing: self.channel_routing,
            mcp_connections: self.mcp_connections,
            credentials: self.credentials,
            model_connections: self.model_connections,
            custom_model_catalog: self.custom_model_catalog,
            custom_model_catalog_deliveries: self.custom_model_catalog_deliveries,
            tool_approvals: self.tool_approvals,
            ui_preferences: self.ui_preferences,
            run_cost_budgets: self.run_cost_budgets,
            remote_interrupts: self.remote_interrupts,
            screen_sessions: self.screen_sessions,
            artifacts: self.artifacts,
            thread_history_deletion: self.thread_history_deletion,
            public_artifact_reads: self.public_artifact_reads,
            delegation_runtime: self.delegation_runtime,
            automation_definitions: self.automation_definitions,
            sdk_gateway_model_catalog: self.sdk_gateway_model_catalog,
            sdk_gateway_login: self.sdk_gateway_login,
            account_bridge: self.account_bridge,
            native_computer: self.native_computer,
            runtime_capabilities: self.runtime_capabilities,
            heartbeat_period: self.heartbeat_period,
        }
    }

    /// 注入管理员 audit keyset reader。
    #[must_use]
    pub fn with_audit<Q>(self, audit: Q) -> OpenMyBotApplication<R, P, Q, K, C, J, T, M, B> {
        OpenMyBotApplication {
            channels: self.channels,
            people: self.people,
            audit,
            policies: self.policies,
            tool_control: self.tool_control,
            tool_journal: self.tool_journal,
            threads: self.threads,
            memory: self.memory,
            callback_tokens: self.callback_tokens,
            agents: self.agents,
            agent_administration: self.agent_administration,
            components: self.components,
            sandboxed_components: self.sandboxed_components,
            channel_administration: self.channel_administration,
            channel_routing: self.channel_routing,
            mcp_connections: self.mcp_connections,
            credentials: self.credentials,
            model_connections: self.model_connections,
            custom_model_catalog: self.custom_model_catalog,
            custom_model_catalog_deliveries: self.custom_model_catalog_deliveries,
            tool_approvals: self.tool_approvals,
            ui_preferences: self.ui_preferences,
            run_cost_budgets: self.run_cost_budgets,
            remote_interrupts: self.remote_interrupts,
            screen_sessions: self.screen_sessions,
            artifacts: self.artifacts,
            thread_history_deletion: self.thread_history_deletion,
            public_artifact_reads: self.public_artifact_reads,
            delegation_runtime: self.delegation_runtime,
            automation_definitions: self.automation_definitions,
            sdk_gateway_model_catalog: self.sdk_gateway_model_catalog,
            sdk_gateway_login: self.sdk_gateway_login,
            account_bridge: self.account_bridge,
            native_computer: self.native_computer,
            runtime_capabilities: self.runtime_capabilities,
            heartbeat_period: self.heartbeat_period,
        }
    }

    /// 注入 deployment-wide action policy 管理端口。
    #[must_use]
    pub fn with_policy<Q>(self, policies: Q) -> OpenMyBotApplication<R, P, A, Q, C, J, T, M, B> {
        OpenMyBotApplication {
            channels: self.channels,
            people: self.people,
            audit: self.audit,
            policies,
            tool_control: self.tool_control,
            tool_journal: self.tool_journal,
            threads: self.threads,
            memory: self.memory,
            callback_tokens: self.callback_tokens,
            agents: self.agents,
            agent_administration: self.agent_administration,
            components: self.components,
            sandboxed_components: self.sandboxed_components,
            channel_administration: self.channel_administration,
            channel_routing: self.channel_routing,
            mcp_connections: self.mcp_connections,
            credentials: self.credentials,
            model_connections: self.model_connections,
            custom_model_catalog: self.custom_model_catalog,
            custom_model_catalog_deliveries: self.custom_model_catalog_deliveries,
            tool_approvals: self.tool_approvals,
            ui_preferences: self.ui_preferences,
            run_cost_budgets: self.run_cost_budgets,
            remote_interrupts: self.remote_interrupts,
            screen_sessions: self.screen_sessions,
            artifacts: self.artifacts,
            thread_history_deletion: self.thread_history_deletion,
            public_artifact_reads: self.public_artifact_reads,
            delegation_runtime: self.delegation_runtime,
            automation_definitions: self.automation_definitions,
            sdk_gateway_model_catalog: self.sdk_gateway_model_catalog,
            sdk_gateway_login: self.sdk_gateway_login,
            account_bridge: self.account_bridge,
            native_computer: self.native_computer,
            runtime_capabilities: self.runtime_capabilities,
            heartbeat_period: self.heartbeat_period,
        }
    }

    /// 注入 tool control plane 与 durable journal；二者分开，application 才能掌握固定顺序。
    #[must_use]
    pub fn with_tools<Q, L>(
        self,
        control: Q,
        journal: L,
    ) -> OpenMyBotApplication<R, P, A, K, Q, L, T, M, B> {
        OpenMyBotApplication {
            channels: self.channels,
            people: self.people,
            audit: self.audit,
            policies: self.policies,
            tool_control: control,
            tool_journal: journal,
            threads: self.threads,
            memory: self.memory,
            callback_tokens: self.callback_tokens,
            agents: self.agents,
            agent_administration: self.agent_administration,
            components: self.components,
            sandboxed_components: self.sandboxed_components,
            channel_administration: self.channel_administration,
            channel_routing: self.channel_routing,
            mcp_connections: self.mcp_connections,
            credentials: self.credentials,
            model_connections: self.model_connections,
            custom_model_catalog: self.custom_model_catalog,
            custom_model_catalog_deliveries: self.custom_model_catalog_deliveries,
            tool_approvals: self.tool_approvals,
            ui_preferences: self.ui_preferences,
            run_cost_budgets: self.run_cost_budgets,
            remote_interrupts: self.remote_interrupts,
            screen_sessions: self.screen_sessions,
            artifacts: self.artifacts,
            thread_history_deletion: self.thread_history_deletion,
            public_artifact_reads: self.public_artifact_reads,
            delegation_runtime: self.delegation_runtime,
            automation_definitions: self.automation_definitions,
            sdk_gateway_model_catalog: self.sdk_gateway_model_catalog,
            sdk_gateway_login: self.sdk_gateway_login,
            account_bridge: self.account_bridge,
            native_computer: self.native_computer,
            runtime_capabilities: self.runtime_capabilities,
            heartbeat_period: self.heartbeat_period,
        }
    }

    /// 注入 native thread ID / scope-aware directory；未注入时绝不回退 Intelligence。
    #[must_use]
    pub fn with_threads<Q>(self, threads: Q) -> OpenMyBotApplication<R, P, A, K, C, J, Q, M, B> {
        OpenMyBotApplication {
            channels: self.channels,
            people: self.people,
            audit: self.audit,
            policies: self.policies,
            tool_control: self.tool_control,
            tool_journal: self.tool_journal,
            threads,
            memory: self.memory,
            callback_tokens: self.callback_tokens,
            agents: self.agents,
            agent_administration: self.agent_administration,
            components: self.components,
            sandboxed_components: self.sandboxed_components,
            channel_administration: self.channel_administration,
            channel_routing: self.channel_routing,
            mcp_connections: self.mcp_connections,
            credentials: self.credentials,
            model_connections: self.model_connections,
            custom_model_catalog: self.custom_model_catalog,
            custom_model_catalog_deliveries: self.custom_model_catalog_deliveries,
            tool_approvals: self.tool_approvals,
            ui_preferences: self.ui_preferences,
            run_cost_budgets: self.run_cost_budgets,
            remote_interrupts: self.remote_interrupts,
            screen_sessions: self.screen_sessions,
            artifacts: self.artifacts,
            thread_history_deletion: self.thread_history_deletion,
            public_artifact_reads: self.public_artifact_reads,
            delegation_runtime: self.delegation_runtime,
            automation_definitions: self.automation_definitions,
            sdk_gateway_model_catalog: self.sdk_gateway_model_catalog,
            sdk_gateway_login: self.sdk_gateway_login,
            account_bridge: self.account_bridge,
            native_computer: self.native_computer,
            runtime_capabilities: self.runtime_capabilities,
            heartbeat_period: self.heartbeat_period,
        }
    }

    /// 注入 explicit memory administration；未注入时 fail-closed。
    #[must_use]
    pub fn with_memory<Q>(self, memory: Q) -> OpenMyBotApplication<R, P, A, K, C, J, T, Q, B> {
        OpenMyBotApplication {
            channels: self.channels,
            people: self.people,
            audit: self.audit,
            policies: self.policies,
            tool_control: self.tool_control,
            tool_journal: self.tool_journal,
            threads: self.threads,
            memory,
            callback_tokens: self.callback_tokens,
            agents: self.agents,
            agent_administration: self.agent_administration,
            components: self.components,
            sandboxed_components: self.sandboxed_components,
            channel_administration: self.channel_administration,
            channel_routing: self.channel_routing,
            mcp_connections: self.mcp_connections,
            credentials: self.credentials,
            model_connections: self.model_connections,
            custom_model_catalog: self.custom_model_catalog,
            custom_model_catalog_deliveries: self.custom_model_catalog_deliveries,
            tool_approvals: self.tool_approvals,
            ui_preferences: self.ui_preferences,
            run_cost_budgets: self.run_cost_budgets,
            remote_interrupts: self.remote_interrupts,
            screen_sessions: self.screen_sessions,
            artifacts: self.artifacts,
            thread_history_deletion: self.thread_history_deletion,
            public_artifact_reads: self.public_artifact_reads,
            delegation_runtime: self.delegation_runtime,
            automation_definitions: self.automation_definitions,
            sdk_gateway_model_catalog: self.sdk_gateway_model_catalog,
            sdk_gateway_login: self.sdk_gateway_login,
            account_bridge: self.account_bridge,
            native_computer: self.native_computer,
            runtime_capabilities: self.runtime_capabilities,
            heartbeat_period: self.heartbeat_period,
        }
    }

    /// Inject callback-token administration; absence remains fail-closed.
    #[must_use]
    pub fn with_agent_callback_tokens<Q>(
        self,
        callback_tokens: Q,
    ) -> OpenMyBotApplication<R, P, A, K, C, J, T, M, Q> {
        OpenMyBotApplication {
            channels: self.channels,
            people: self.people,
            audit: self.audit,
            policies: self.policies,
            tool_control: self.tool_control,
            tool_journal: self.tool_journal,
            threads: self.threads,
            memory: self.memory,
            callback_tokens,
            agents: self.agents,
            agent_administration: self.agent_administration,
            components: self.components,
            sandboxed_components: self.sandboxed_components,
            channel_administration: self.channel_administration,
            channel_routing: self.channel_routing,
            mcp_connections: self.mcp_connections,
            credentials: self.credentials,
            model_connections: self.model_connections,
            custom_model_catalog: self.custom_model_catalog,
            custom_model_catalog_deliveries: self.custom_model_catalog_deliveries,
            tool_approvals: self.tool_approvals,
            ui_preferences: self.ui_preferences,
            run_cost_budgets: self.run_cost_budgets,
            remote_interrupts: self.remote_interrupts,
            screen_sessions: self.screen_sessions,
            artifacts: self.artifacts,
            thread_history_deletion: self.thread_history_deletion,
            public_artifact_reads: self.public_artifact_reads,
            delegation_runtime: self.delegation_runtime,
            automation_definitions: self.automation_definitions,
            sdk_gateway_model_catalog: self.sdk_gateway_model_catalog,
            sdk_gateway_login: self.sdk_gateway_login,
            account_bridge: self.account_bridge,
            native_computer: self.native_computer,
            runtime_capabilities: self.runtime_capabilities,
            heartbeat_period: self.heartbeat_period,
        }
    }

    /// Attach current-schema Agent roster/detail reads.
    #[must_use]
    pub fn with_agent_directory(mut self, agents: std::sync::Arc<dyn AgentDirectory>) -> Self {
        self.agents = agents;
        self
    }

    /// Attach Agent lifecycle, credential, audit, and connection-probe administration.
    #[must_use]
    pub fn with_agent_administration(
        mut self,
        administration: std::sync::Arc<dyn AgentAdministration>,
    ) -> Self {
        self.agent_administration = administration;
        self
    }

    /// Attach authenticated component governance reads and additive build catalogue sync.
    #[must_use]
    pub fn with_component_administration(
        mut self,
        components: std::sync::Arc<dyn ComponentAdministration>,
    ) -> Self {
        self.components = components;
        self
    }

    /// Attach sandboxed source lifecycle governance; the port exposes no data-function channel.
    #[must_use]
    pub fn with_sandboxed_component_administration(
        mut self,
        components: std::sync::Arc<dyn SandboxedComponentAdministration>,
    ) -> Self {
        self.sandboxed_components = components;
        self
    }

    /// Attach the atomic user-channel creation transaction.
    #[must_use]
    pub fn with_channel_administration(
        mut self,
        administration: std::sync::Arc<dyn ChannelAdministration>,
    ) -> Self {
        self.channel_administration = administration;
        self
    }

    /// Attach deployment-model completion, reach hints, and hash-chained routing audit.
    #[must_use]
    pub fn with_channel_routing(
        mut self,
        routing: std::sync::Arc<dyn ChannelRoutingBackend>,
    ) -> Self {
        self.channel_routing = routing;
        self
    }

    /// Attach the authenticated MCP connection service used by Server and Desktop.
    #[must_use]
    pub fn with_mcp_connections(
        mut self,
        connections: std::sync::Arc<dyn McpConnectionAdministration>,
    ) -> Self {
        self.mcp_connections = connections;
        self
    }

    /// Attach the durable human proof-of-intent administration surface.
    #[must_use]
    pub fn with_tool_approvals(
        mut self,
        approvals: std::sync::Arc<dyn ToolApprovalAdministration>,
    ) -> Self {
        self.tool_approvals = approvals;
        self
    }

    /// Attach authenticated UI preference storage shared by Server and Desktop.
    #[must_use]
    pub fn with_ui_preferences(
        mut self,
        preferences: std::sync::Arc<dyn UiPreferenceAdministration>,
    ) -> Self {
        self.ui_preferences = preferences;
        self
    }

    /// Attach the same credential administration and audit boundary to both transports.
    #[must_use]
    pub fn with_credentials(
        mut self,
        credentials: std::sync::Arc<dyn crate::credential_admin::CredentialAdministration>,
    ) -> Self {
        self.credentials = credentials;
        self
    }

    /// Attach personal custom-model connection authority.
    #[must_use]
    pub fn with_model_connections(
        mut self,
        connections: std::sync::Arc<dyn crate::model_connections::ModelConnectionAdministration>,
    ) -> Self {
        self.model_connections = connections;
        self
    }

    /// 注入原宿主已安装的 custom 库存；同 Application 保留同一个配额/交付 registry。
    #[must_use]
    pub fn with_custom_model_catalog_inventory(
        mut self,
        inventory: std::sync::Arc<dyn crate::CustomModelCatalogInventory>,
    ) -> Self {
        self.custom_model_catalog = inventory;
        self
    }

    /// Attach authenticated run-cost budget storage shared by Server and Desktop.
    #[must_use]
    pub fn with_run_cost_budgets(
        mut self,
        budgets: std::sync::Arc<dyn RunCostBudgetAdministration>,
    ) -> Self {
        self.run_cost_budgets = budgets;
        self
    }

    /// Attach durable remote AG-UI interrupt administration shared by runtime and transports.
    #[must_use]
    pub fn with_remote_interrupts(
        mut self,
        remote_interrupts: std::sync::Arc<dyn RemoteInterruptCoordinator>,
    ) -> Self {
        self.remote_interrupts = remote_interrupts;
        self
    }

    /// Attach the shared Computer-owned ScreenSession ticket authority.
    #[must_use]
    pub fn with_screen_sessions(
        mut self,
        screen_sessions: std::sync::Arc<dyn ScreenSessionAdministration>,
    ) -> Self {
        self.screen_sessions = screen_sessions;
        self
    }

    /// Attach the authoritative dataset-bound artifact repository.
    #[must_use]
    pub fn with_artifacts(mut self, artifacts: std::sync::Arc<dyn ArtifactAdministration>) -> Self {
        self.artifacts = artifacts;
        self
    }

    /// Assemble Server-owned automation without making it available on an unconfigured host.
    #[must_use]
    pub fn with_automation_definitions(
        mut self,
        definitions: std::sync::Arc<dyn crate::automation::AutomationDefinitions>,
    ) -> Self {
        self.automation_definitions = Some(definitions);
        self
    }

    fn automation_definitions(
        &self,
    ) -> Result<&dyn crate::automation::AutomationDefinitions, AppError> {
        self.automation_definitions
            .as_deref()
            .ok_or(AppError::DependencyUnavailable {
                dependency: "automations",
            })
    }

    /// Attach the public Thread history deletion of the shared history authority.
    #[must_use]
    pub fn with_thread_history_deletion(
        mut self,
        deletion: std::sync::Arc<dyn ThreadHistoryDeletion>,
    ) -> Self {
        self.thread_history_deletion = deletion;
        self
    }

    #[doc(hidden)]
    pub fn with_delegation_runtime(
        mut self,
        runtime: std::sync::Arc<crate::DelegationRuntime>,
    ) -> Self {
        self.delegation_runtime = Some(runtime);
        self
    }

    /// Attach Desktop Local SDK gateway model catalog authority; absence fails closed (503).
    #[must_use]
    pub fn with_sdk_gateway_model_catalog(
        mut self,
        catalog: std::sync::Arc<dyn crate::sdk_gateway_model_catalog::SdkGatewayModelCatalog>,
    ) -> Self {
        self.sdk_gateway_model_catalog = Some(catalog);
        self
    }

    /// Attach Desktop Local SDK gateway login administration; absence fails closed (503).
    #[must_use]
    pub fn with_sdk_gateway_login(
        mut self,
        service: std::sync::Arc<dyn crate::sdk_gateway_login::SdkGatewayLoginAdministration>,
    ) -> Self {
        self.sdk_gateway_login = Some(service);
        self
    }

    /// Attach Desktop Local built-in Account Bridge administration; absence fails closed (503).
    #[must_use]
    pub fn with_account_bridge(
        mut self,
        service: std::sync::Arc<dyn crate::account_bridge::AccountBridgeAdministration>,
    ) -> Self {
        self.account_bridge = Some(service);
        self
    }

    /// Attach Desktop Local macOS native accessibility control; absence fails closed (503).
    #[must_use]
    pub fn with_native_computer(
        mut self,
        port: std::sync::Arc<dyn crate::native::NativeComputer>,
    ) -> Self {
        self.native_computer = Some(port);
        self
    }

    /// Attach the real current host's non-Serde capability collector.
    #[must_use]
    pub fn with_runtime_capabilities(
        mut self,
        collector: std::sync::Arc<dyn crate::runtime_capabilities::RuntimeCapabilitiesCollector>,
    ) -> Self {
        self.runtime_capabilities = Some(collector);
        self
    }

    /// 覆盖心跳间隔。
    ///
    /// 存在的理由只有一个：让测试不必与 30 秒的默认节拍赛跑。生产侧应当用默认值 ——
    /// 改它会改变客户端与中间设备看到的保活频率，属于产品决定。
    #[must_use]
    pub const fn with_heartbeat_period(mut self, period: Duration) -> Self {
        self.heartbeat_period = period;
        self
    }
}

impl<R, P, A, K, C, J, T, M, B> OpenMyBotApplication<R, P, A, K, C, J, T, M, B>
where
    R: ChannelReader,
    P: PeopleAdministration,
    A: AuditReader,
    K: PolicyAdministration,
    C: ToolControlPlane,
    J: ToolJournal,
    T: ThreadDirectory,
    M: MemoryAdministration,
    B: AgentCallbackTokenAdministration,
{
    /// 命令派发。**穷举 match 无通配** —— 新增 `AppCommand` 变体会在这里编译失败，
    /// 而不是落进一个 `_ => Err(unknown_method)` 分支。那个分支正是 §5.2 逐字禁止的
    /// 「自由 method string」在 Rust 侧的形态。
    async fn dispatch(
        &self,
        auth: &AuthContext,
        command: AppCommand,
        delegated_guard: Option<&crate::delegation::DelegatedEffectGuard>,
    ) -> Result<AppReply, AppError> {
        match command {
            AppCommand::ListCustomModelCatalog(input) => Ok(AppReply::CustomModelCatalog(
                self.custom_model_catalog_deliveries
                    .list_current(self.custom_model_catalog.as_ref(), auth, input)
                    .await?,
            )),
            AppCommand::RefreshSdkGatewayModelCatalog(input) => {
                Ok(AppReply::SdkGatewayModelCatalogRefresh(
                    crate::sdk_gateway_model_catalog::refresh_sdk_gateway_model_catalog(
                        self.sdk_gateway_model_catalog.as_deref(),
                        auth,
                        input,
                    )
                    .await?,
                ))
            }
            AppCommand::ListSdkGatewayModelCatalog(input) => Ok(AppReply::SdkGatewayModelCatalog(
                crate::sdk_gateway_model_catalog::list_sdk_gateway_model_catalog(
                    self.sdk_gateway_model_catalog.as_deref(),
                    auth,
                    input,
                )
                .await?,
            )),
            AppCommand::GetSdkGatewayQuotaSummary(input) => Ok(AppReply::SdkGatewayQuotaSummary(
                crate::sdk_gateway_model_catalog::get_sdk_gateway_quota_summary(
                    self.sdk_gateway_model_catalog.as_deref(),
                    auth,
                    input,
                )
                .await?,
            )),
            AppCommand::SetSdkGatewayWindowContinuePreference(input) => {
                Ok(AppReply::SdkGatewayWindowContinuePreference(
                    crate::sdk_gateway_model_catalog::set_sdk_gateway_window_continue_preference(
                        self.sdk_gateway_model_catalog.as_deref(),
                        auth,
                        input,
                    )
                    .await?,
                ))
            }
            AppCommand::BeginSdkGatewayLogin(input) => Ok(AppReply::SdkGatewayLogin(
                crate::sdk_gateway_login::begin_sdk_gateway_login(
                    self.sdk_gateway_login.as_deref(),
                    auth,
                    input,
                )
                .await?,
            )),
            AppCommand::PrewarmSdkGatewayLogin => {
                crate::sdk_gateway_login::prewarm_sdk_gateway_login(
                    self.sdk_gateway_login.as_deref(),
                    auth,
                )
                .await?;
                Ok(AppReply::SdkGatewayLoginPrewarmed)
            }
            AppCommand::GetSdkGatewayLogin { login_id } => Ok(AppReply::SdkGatewayLogin(
                crate::sdk_gateway_login::get_sdk_gateway_login(
                    self.sdk_gateway_login.as_deref(),
                    auth,
                    login_id,
                )
                .await?,
            )),
            AppCommand::CancelSdkGatewayLogin { login_id } => Ok(AppReply::SdkGatewayLogin(
                crate::sdk_gateway_login::cancel_sdk_gateway_login(
                    self.sdk_gateway_login.as_deref(),
                    auth,
                    login_id,
                )
                .await?,
            )),
            AppCommand::ListSdkGatewayConnections => Ok(AppReply::SdkGatewayConnections(
                crate::sdk_gateway_login::list_sdk_gateway_connections(
                    self.sdk_gateway_login.as_deref(),
                    auth,
                )
                .await?,
            )),
            AppCommand::DisconnectSdkGatewayConnection(input) => {
                Ok(AppReply::SdkGatewayDisconnected(
                    crate::sdk_gateway_login::disconnect_sdk_gateway_connection(
                        self.sdk_gateway_login.as_deref(),
                        auth,
                        input,
                    )
                    .await?,
                ))
            }
            AppCommand::ListAccountBridgeConnections => Ok(AppReply::AccountBridgeConnections(
                crate::account_bridge::list_account_bridge_connections(
                    self.account_bridge.as_deref(),
                    auth,
                )
                .await?,
            )),
            AppCommand::BeginAccountBridgeLogin(input) => Ok(AppReply::AccountBridgeLoginAttempt(
                crate::account_bridge::begin_account_bridge_login(
                    self.account_bridge.as_deref(),
                    auth,
                    input,
                )
                .await?,
            )),
            AppCommand::GetAccountBridgeLogin { attempt_id } => {
                Ok(AppReply::AccountBridgeLoginAttempt(
                    crate::account_bridge::get_account_bridge_login(
                        self.account_bridge.as_deref(),
                        auth,
                        attempt_id,
                    )
                    .await?,
                ))
            }
            AppCommand::CancelAccountBridgeLogin { attempt_id } => {
                Ok(AppReply::AccountBridgeLoginAttempt(
                    crate::account_bridge::cancel_account_bridge_login(
                        self.account_bridge.as_deref(),
                        auth,
                        attempt_id,
                    )
                    .await?,
                ))
            }
            AppCommand::DisconnectAccountBridgeConnection(input) => {
                Ok(AppReply::AccountBridgeConnectionDisconnected(
                    crate::account_bridge::disconnect_account_bridge_connection(
                        self.account_bridge.as_deref(),
                        auth,
                        input,
                    )
                    .await?,
                ))
            }
            AppCommand::RefreshAccountBridgeModelCatalog(input) => {
                Ok(AppReply::AccountBridgeModelCatalogRefresh(
                    crate::account_bridge::refresh_account_bridge_model_catalog(
                        self.account_bridge.as_deref(),
                        auth,
                        input,
                    )
                    .await?,
                ))
            }
            AppCommand::ListAccountBridgeModelCatalog(input) => {
                Ok(AppReply::AccountBridgeModelCatalog(
                    crate::account_bridge::list_account_bridge_model_catalog(
                        self.account_bridge.as_deref(),
                        auth,
                        input,
                    )
                    .await?,
                ))
            }
            AppCommand::GetAccountBridgeUsageSummary(input) => {
                Ok(AppReply::AccountBridgeUsageSummary(
                    crate::account_bridge::get_account_bridge_usage_summary(
                        self.account_bridge.as_deref(),
                        auth,
                        input,
                    )
                    .await?,
                ))
            }
            AppCommand::GetNativeControlState { thread_id } => Ok(AppReply::NativeControlState(
                crate::use_cases::native::get_native_control_state(
                    self.native_computer.as_deref(),
                    &self.threads,
                    auth,
                    thread_id,
                )
                .await?,
            )),
            AppCommand::ListNativeTargetCandidates => Ok(AppReply::NativeTargetCandidates(
                crate::use_cases::native::list_native_target_candidates(
                    self.native_computer.as_deref(),
                    auth,
                )
                .await?,
            )),
            AppCommand::GrantNativeTarget {
                thread_id,
                candidate_id,
            } => Ok(AppReply::NativeControlState(
                crate::use_cases::native::grant_native_target(
                    self.native_computer.as_deref(),
                    &self.threads,
                    auth,
                    thread_id,
                    candidate_id,
                )
                .await?,
            )),
            AppCommand::RevokeNativeTarget { thread_id } => Ok(AppReply::NativeControlState(
                crate::use_cases::native::revoke_native_target(
                    self.native_computer.as_deref(),
                    &self.threads,
                    auth,
                    thread_id,
                )
                .await?,
            )),
            AppCommand::RequestNativeOsPermission { permission } => {
                Ok(AppReply::NativeOsPermissions(
                    crate::use_cases::native::request_native_os_permission(
                        self.native_computer.as_deref(),
                        auth,
                        permission,
                    )
                    .await?,
                ))
            }
            AppCommand::OpenArtifactRead(input) => Ok(AppReply::ArtifactReadOpened(
                self.public_artifact_reads
                    .open(self.artifacts.as_ref(), auth, input)
                    .await?,
            )),
            AppCommand::ReadArtifactReadBlock(input) => Ok(AppReply::ArtifactReadChunkDescriptor(
                self.public_artifact_reads.next(auth, input).await?,
            )),
            AppCommand::AcknowledgeArtifactReadBlock(input) => {
                Ok(AppReply::ArtifactReadAcknowledged(
                    self.public_artifact_reads.acknowledge(auth, input).await?,
                ))
            }
            AppCommand::CloseArtifactRead(input) => Ok(AppReply::ArtifactReadClosed(
                self.public_artifact_reads.close(auth, input).await?,
            )),
            AppCommand::GetRuntimeCapabilities => Ok(AppReply::RuntimeCapabilities(
                crate::runtime_capabilities::get_runtime_capabilities(
                    self.runtime_capabilities.as_deref(),
                    auth,
                )
                .await?,
            )),
            AppCommand::SaveRunMessageTextArtifact(input) => {
                Ok(AppReply::ArtifactRegistrationReceipt(
                    save_run_message_text_artifact(self.artifacts.as_ref(), auth, input).await?,
                ))
            }
            AppCommand::GetArtifactSaveReceipt(input) => Ok(AppReply::ArtifactRegistrationReceipt(
                crate::get_artifact_save_receipt(self.artifacts.as_ref(), auth, input).await?,
            )),
            AppCommand::GetSourceRunArtifactIds(input) => Ok(AppReply::SourceRunArtifactIds(
                crate::artifacts::get_source_run_artifact_ids(self.artifacts.as_ref(), auth, input)
                    .await?,
            )),
            AppCommand::GetArtifactMetadata(input) => Ok(AppReply::ArtifactMetadata(
                get_artifact_metadata(self.artifacts.as_ref(), auth, input).await?,
            )),
            // No Application check: the artifact id is canonicalized once, by the deletion.
            AppCommand::DeleteArtifact { artifact_id } => Ok(AppReply::ArtifactDeletion(
                std::sync::Arc::clone(&self.artifacts)
                    .delete_explicit_saved_artifact(auth, &artifact_id)
                    .await?,
            )),
            AppCommand::Health => Ok(AppReply::Health(health())),
            AppCommand::ListVisibleChannels { limit, cursor } => {
                let page =
                    list_visible_channels(&self.channels, auth, limit, cursor.as_deref()).await?;
                Ok(AppReply::Channels(page))
            }
            AppCommand::GetVisibleChannel { channel_id } => Ok(AppReply::Channel(
                get_visible_channel(&self.channels, auth, channel_id).await?,
            )),
            AppCommand::CreateChannel { agent_ids } => Ok(AppReply::Channel(
                create_channel(self.channel_administration.as_ref(), auth, agent_ids).await?,
            )),
            AppCommand::RouteChannelMessage { text, agent_id } => Ok(AppReply::ChannelRouting(
                route_channel_message(
                    self.agents.as_ref(),
                    self.channel_routing.as_ref(),
                    auth,
                    text,
                    agent_id,
                )
                .await?,
            )),
            AppCommand::ListVisibleAgents { hidden } => Ok(AppReply::Agents(
                list_visible_agents(self.agents.as_ref(), auth, hidden).await?,
            )),
            AppCommand::GetVisibleAgent { agent_id } => Ok(AppReply::Agent(
                get_visible_agent(self.agents.as_ref(), auth, agent_id).await?,
            )),
            AppCommand::CreateAgent(request) => Ok(AppReply::Agent(
                create_agent(self.agent_administration.as_ref(), auth, request).await?,
            )),
            AppCommand::UpdateAgent { agent_id, request } => Ok(AppReply::Agent(
                update_agent(self.agent_administration.as_ref(), auth, agent_id, request).await?,
            )),
            AppCommand::DuplicateAgent { agent_id } => Ok(AppReply::Agent(
                duplicate_agent(self.agent_administration.as_ref(), auth, agent_id).await?,
            )),
            AppCommand::SetAgentHidden { agent_id, hidden } => Ok(AppReply::AgentLifecycle(
                set_agent_hidden(self.agent_administration.as_ref(), auth, agent_id, hidden)
                    .await?,
            )),
            AppCommand::DeleteAgent { agent_id } => Ok(AppReply::AgentLifecycle(
                delete_agent(self.agent_administration.as_ref(), auth, agent_id).await?,
            )),
            AppCommand::TestAgentConnection(request) => Ok(AppReply::AgentConnectionVerdict(
                test_agent_connection(self.agent_administration.as_ref(), auth, request).await?,
            )),
            AppCommand::ListComponents => Ok(AppReply::Components(
                list_components(self.components.as_ref(), auth).await?,
            )),
            AppCommand::SyncComponentCatalogue(request) => Ok(AppReply::ComponentCatalogueAdded(
                sync_component_catalogue(self.components.as_ref(), auth, request).await?,
            )),
            AppCommand::UpdateComponentGovernance(mutation) => {
                Ok(AppReply::ComponentGovernanceUpdated(
                    update_component_governance(self.components.as_ref(), auth, mutation).await?,
                ))
            }
            AppCommand::ListComponentsForAgent { agent_id } => Ok(AppReply::GrantedComponents(
                list_components_for_agent(self.components.as_ref(), auth, agent_id).await?,
            )),
            AppCommand::DecideComponent {
                component_name,
                request,
            } => Ok(AppReply::ComponentDecision(
                decide_component(self.components.as_ref(), auth, component_name, request).await?,
            )),
            AppCommand::ListComponentDataFunctions => Ok(AppReply::ComponentDataFunctions(
                list_component_data_functions(),
            )),
            AppCommand::CallComponentFunction {
                component_name,
                request,
            } => Ok(AppReply::ComponentFunctionCall(
                call_component_function(self.components.as_ref(), auth, component_name, request)
                    .await?,
            )),
            AppCommand::AwaitComponentHumanDecision(request) => {
                Ok(AppReply::ComponentHumanDecisionResolved(
                    await_component_human_decision(self.components.as_ref(), auth, request).await?,
                ))
            }
            AppCommand::ListPendingComponentHumanDecisions => {
                Ok(AppReply::PendingComponentHumanDecisions(
                    list_pending_component_human_decisions(self.components.as_ref(), auth).await?,
                ))
            }
            AppCommand::ResolveComponentHumanDecision {
                decision_id,
                answer,
            } => Ok(AppReply::ComponentHumanDecisionResolved(
                resolve_component_human_decision(
                    self.components.as_ref(),
                    auth,
                    decision_id,
                    answer,
                )
                .await?,
            )),
            AppCommand::ListSandboxedComponents => Ok(AppReply::SandboxedComponents(
                list_sandboxed_components(self.sandboxed_components.as_ref(), auth).await?,
            )),
            AppCommand::ListPublishedSandboxedComponents => {
                Ok(AppReply::PublishedSandboxedComponents(
                    list_published_sandboxed_components(self.sandboxed_components.as_ref(), auth)
                        .await?,
                ))
            }
            AppCommand::SaveSandboxedComponent(request) => Ok(AppReply::SandboxedComponent(
                save_sandboxed_component(self.sandboxed_components.as_ref(), auth, request).await?,
            )),
            AppCommand::PublishSandboxedComponent {
                component_name,
                expected_revision,
            } => Ok(AppReply::SandboxedComponent(
                publish_sandboxed_component(
                    self.sandboxed_components.as_ref(),
                    auth,
                    component_name,
                    expected_revision,
                )
                .await?,
            )),
            AppCommand::DeleteSandboxedComponent {
                component_name,
                expected_revision,
            } => Ok(AppReply::SandboxedComponentDeleted(
                delete_sandboxed_component(
                    self.sandboxed_components.as_ref(),
                    auth,
                    component_name,
                    expected_revision,
                )
                .await?,
            )),
            AppCommand::AuthorizeSandboxedComponent {
                component_name,
                agent_id,
                arguments,
            } => Ok(AppReply::ComponentDecision(
                authorize_sandboxed_component(
                    self.sandboxed_components.as_ref(),
                    auth,
                    component_name,
                    agent_id,
                    arguments,
                )
                .await?,
            )),
            AppCommand::GetCurrentUser => Ok(AppReply::CurrentUser(
                current_user(&self.people, auth).await?,
            )),
            AppCommand::AdminStatus => Ok(AppReply::AdminStatus(admin_status(auth)?)),
            AppCommand::ListPeople {
                search,
                cursor,
                limit,
            } => Ok(AppReply::People(
                list_people(&self.people, auth, search, cursor, limit).await?,
            )),
            AppCommand::ChangePersonRole { user_id, role } => Ok(AppReply::Person(
                change_person_role(&self.people, auth, &user_id, role).await?,
            )),
            AppCommand::ChangePersonAccess { user_id, revoked } => Ok(AppReply::Person(
                change_person_access(&self.people, auth, &user_id, revoked).await?,
            )),
            AppCommand::ListAuditEvents {
                cursor,
                event_type,
                actor_user_id,
                target_type,
                target_id,
                from,
                to,
                limit,
            } => Ok(AppReply::AuditEvents(
                list_audit_events(
                    &self.audit,
                    auth,
                    cursor,
                    event_type,
                    actor_user_id,
                    target_type,
                    target_id,
                    from,
                    to,
                    limit,
                )
                .await?,
            )),
            AppCommand::GetActionPolicy => Ok(AppReply::ActionPolicy {
                policy: get_action_policy(&self.policies, auth).await?,
            }),
            AppCommand::SetActionPolicy { policy } => Ok(AppReply::ActionPolicy {
                policy: Some(set_action_policy(&self.policies, auth, policy).await?),
            }),
            AppCommand::InvokeTool(invocation) => {
                let automation = auth.delegation().is_some_and(|delegation| {
                    matches!(
                        delegation.source(),
                        openmybot_contracts::auth::DelegationSource::AutomationDefinition { .. }
                    )
                });
                let result = if automation {
                    crate::automation::invoke_automation_tool(
                        &self.tool_control,
                        &self.tool_journal,
                        self.automation_definitions()?,
                        auth,
                        invocation,
                        delegated_guard,
                    )
                    .await?
                } else {
                    invoke_tool_guarded(
                        &self.tool_control,
                        &self.tool_journal,
                        auth,
                        invocation,
                        delegated_guard,
                    )
                    .await?
                };
                Ok(AppReply::Tool(result))
            }
            AppCommand::ListAutomationDefinitions(input) => Ok(AppReply::AutomationDefinitions(
                self.automation_definitions()?
                    .list(auth, input.try_into()?)
                    .await?,
            )),
            AppCommand::CreateAutomationDefinition(input) => {
                let definitions = self.automation_definitions()?;
                let config =
                    openmybot_domain::automation::AutomationConfig::try_from(input.config)?;
                Ok(
                    match definitions
                        .create(auth, input.automation_id, config)
                        .await?
                    {
                        crate::automation::AutomationCreation::Created(row) => {
                            AppReply::AutomationDefinitionCreated(row)
                        }
                        crate::automation::AutomationCreation::Replayed(row) => {
                            AppReply::AutomationDefinition(row)
                        }
                    },
                )
            }
            AppCommand::GetAutomationDefinition { automation_id } => {
                Ok(AppReply::AutomationDefinition(
                    self.automation_definitions()?
                        .get(auth, automation_id)
                        .await?,
                ))
            }
            AppCommand::UpdateAutomationDefinition {
                automation_id,
                input,
            } => Ok(AppReply::AutomationDefinition(
                self.automation_definitions()?
                    .update(auth, automation_id, input.try_into()?)
                    .await?,
            )),
            AppCommand::TombstoneAutomationDefinition {
                automation_id,
                input,
            } => Ok(AppReply::AutomationDefinition(
                self.automation_definitions()?
                    .tombstone(auth, automation_id, input.expected_revision)
                    .await?,
            )),
            AppCommand::TriggerAutomationDefinition {
                automation_id,
                input,
            } => Ok(
                match self
                    .automation_definitions()?
                    .trigger(auth, automation_id, input)
                    .await?
                {
                    crate::automation::AutomationAcceptance::Accepted(row) => {
                        AppReply::AutomationReceiptAccepted(row)
                    }
                    crate::automation::AutomationAcceptance::Replayed(row) => {
                        AppReply::AutomationReceipt(row)
                    }
                },
            ),
            AppCommand::ListAutomationOccurrences {
                automation_id,
                query,
            } => Ok(AppReply::AutomationOccurrences(
                self.automation_definitions()?
                    .occurrences(auth, automation_id, query.try_into()?)
                    .await?,
            )),
            AppCommand::ListAutomationDeliveries {
                automation_id,
                query,
            } => Ok(AppReply::AutomationDeliveries(
                self.automation_definitions()?
                    .deliveries(auth, automation_id, query.try_into()?)
                    .await?,
            )),
            AppCommand::GetAutomationReceipt { receipt_id } => Ok(AppReply::AutomationReceipt(
                self.automation_definitions()?
                    .receipt(auth, receipt_id)
                    .await?,
            )),
            AppCommand::CreateAutomationReceiver {
                automation_id,
                input,
            } => {
                let definitions = self.automation_definitions()?;
                let openmybot_contracts::automation::AutomationReceiverSource::SenderKey(filter) =
                    input.source
                else {
                    return Err(AppError::EventAdapterUnavailable);
                };
                Ok(AppReply::AutomationReceiverSecret(
                    definitions
                        .create_receiver(
                            auth,
                            automation_id,
                            input.receiver_id,
                            input.expected_revision,
                            filter,
                        )
                        .await?,
                ))
            }
            AppCommand::RotateAutomationReceiverKey { receiver_id, input } => {
                Ok(AppReply::AutomationReceiverSecret(
                    self.automation_definitions()?
                        .rotate_receiver_key(auth, receiver_id, input.expected_key_revision)
                        .await?,
                ))
            }
            AppCommand::RevokeAutomationReceiver { receiver_id, input } => {
                Ok(AppReply::AutomationReceiver(
                    self.automation_definitions()?
                        .revoke_receiver(auth, receiver_id, input.expected_key_revision)
                        .await?,
                ))
            }
            AppCommand::MintThreadId => Ok(AppReply::ThreadMinted(
                mint_thread_id(&self.threads, auth).await?,
            )),
            AppCommand::SubmitThreadInput(command) => Ok(AppReply::ThreadInputOutcome(
                crate::use_cases::thread::submit_thread_input(
                    &self.threads,
                    self.artifacts.as_ref(),
                    auth,
                    command,
                )
                .await?,
            )),
            AppCommand::ListPendingInputs { thread_id } => Ok(AppReply::PendingInputs(
                crate::use_cases::thread::list_pending_inputs(&self.threads, auth, thread_id)
                    .await?,
            )),
            AppCommand::WithdrawPendingInput { thread_id, run_id } => {
                Ok(AppReply::PendingInputState(
                    crate::use_cases::thread::withdraw_pending_input(
                        &self.threads,
                        auth,
                        thread_id,
                        run_id,
                    )
                    .await?,
                ))
            }
            AppCommand::StopThreadWork { thread_id, run_id } => Ok(AppReply::ThreadWorkStopped(
                crate::use_cases::thread::stop_thread_work(&self.threads, auth, thread_id, run_id)
                    .await?,
            )),
            AppCommand::CompleteThread { thread_id } => Ok(AppReply::ThreadCompleted(
                crate::use_cases::thread::complete_thread(&self.threads, auth, thread_id).await?,
            )),
            AppCommand::ReleasePendingInput { thread_id, run_id } => {
                let receipt = crate::use_cases::thread::release_pending_input(
                    &self.threads,
                    auth,
                    thread_id.clone(),
                    run_id,
                )
                .await?;
                let dispatcher = crate::PendingInputDispatcher::new(
                    &self.threads,
                    std::sync::Arc::clone(&self.artifacts),
                );
                if let Err(error) = crate::PendingInputWake::wake(&dispatcher, &thread_id).await {
                    tracing::warn!(
                        code = error.code().as_str(),
                        "released input wake unavailable"
                    );
                }
                Ok(AppReply::PendingInputState(receipt))
            }
            AppCommand::ListBotThreads {
                bot_id,
                status,
                cursor,
                limit,
            } => Ok(AppReply::BotThreadPage(
                crate::use_cases::thread::list_bot_threads(
                    &self.threads,
                    auth,
                    bot_id,
                    status,
                    cursor,
                    limit,
                )
                .await?,
            )),
            AppCommand::SetThreadTitle { thread_id, title } => Ok(AppReply::ThreadTitleSet(
                crate::use_cases::thread::set_thread_title(&self.threads, auth, thread_id, title)
                    .await?,
            )),
            AppCommand::GetThreadStatus { thread_id } => Ok(AppReply::ThreadStatus(
                get_thread_status(&self.threads, auth, &thread_id).await?,
            )),
            AppCommand::BeginThreadRun(command) => Ok(AppReply::ThreadRunStarted(
                begin_thread_run(&self.threads, self.artifacts.as_ref(), auth, command).await?,
            )),
            AppCommand::BeginThreadRunV2(command) => Ok(AppReply::ThreadRunStarted(
                begin_thread_run_v2(&self.threads, self.artifacts.as_ref(), auth, command).await?,
            )),
            AppCommand::CancelThreadRun(command) => Ok(AppReply::ThreadRunCancellation(
                cancel_thread_run(&self.threads, auth, command).await?,
            )),
            AppCommand::DeleteThreadHistory {
                thread_id,
                request_id,
            } => Ok(AppReply::ThreadHistoryDeletion(
                delete_thread_history(
                    std::sync::Arc::clone(&self.thread_history_deletion),
                    auth,
                    &thread_id,
                    &request_id,
                )
                .await?,
            )),
            AppCommand::GetThreadHistory { thread_id } => Ok(AppReply::ThreadHistory(
                get_thread_history(&self.threads, auth, thread_id).await?,
            )),
            AppCommand::GetThreadConversation { thread_id } => Ok(AppReply::ThreadConversation(
                get_thread_conversation(&self.threads, auth, thread_id).await?,
            )),
            AppCommand::GetRunReconciliation {
                thread_id,
                run_id,
                after,
                limit,
            } => Ok(AppReply::RunReconciliation(
                crate::use_cases::thread::get_run_reconciliation(
                    &self.threads,
                    auth,
                    thread_id,
                    run_id,
                    after,
                    limit,
                )
                .await?,
            )),
            AppCommand::GetRunEffectReceipts {
                thread_id,
                run_id,
                after,
                limit,
            } => Ok(AppReply::RunEffectReceipts(
                crate::use_cases::thread::get_run_effect_receipts(
                    &self.threads,
                    auth,
                    thread_id,
                    run_id,
                    after,
                    limit,
                )
                .await?,
            )),
            AppCommand::ListPendingRemoteInterrupts => Ok(AppReply::PendingRemoteInterrupts(
                list_pending_remote_interrupts(self.remote_interrupts.as_ref(), auth).await?,
            )),
            AppCommand::ResolveRemoteInterrupt { request_id, answer } => {
                Ok(AppReply::RemoteInterruptResolved(
                    resolve_remote_interrupt(
                        self.remote_interrupts.as_ref(),
                        auth,
                        request_id,
                        answer,
                    )
                    .await?,
                ))
            }
            AppCommand::RememberMemory(input) => Ok(AppReply::Memory(
                remember_memory(&self.memory, auth, input).await?,
            )),
            AppCommand::GetMemoryControl => Ok(AppReply::MemoryControl(
                get_memory_control(&self.memory, auth).await?,
            )),
            AppCommand::UpdateMemoryControl(update) => Ok(AppReply::MemoryControl(
                update_memory_control(&self.memory, auth, update).await?,
            )),
            AppCommand::ListMemories { cursor, limit } => Ok(AppReply::Memories(
                list_memories(&self.memory, auth, cursor, limit).await?,
            )),
            AppCommand::CorrectMemory {
                memory_id,
                correction,
            } => Ok(AppReply::Memory(
                correct_memory(&self.memory, auth, memory_id, correction).await?,
            )),
            AppCommand::MutateMemory {
                memory_id,
                mutation,
            } => Ok(AppReply::Memory(
                mutate_memory(&self.memory, auth, memory_id, mutation).await?,
            )),
            AppCommand::RecallMemories(input) => Ok(AppReply::MemoryRecall(
                recall_memories(&self.memory, auth, input).await?,
            )),
            AppCommand::IssueAgentCallbackToken { agent_id } => Ok(AppReply::AgentCallbackToken(
                issue_agent_callback_token(&self.callback_tokens, auth, &agent_id).await?,
            )),
            AppCommand::RevokeAgentCallbackToken { agent_id } => {
                Ok(AppReply::AgentCallbackTokenRevoked(
                    revoke_agent_callback_token(&self.callback_tokens, auth, &agent_id).await?,
                ))
            }
            AppCommand::ListModelConnections(request) => {
                crate::model_connections::require_model_connection_actor(auth)?;
                Ok(AppReply::ModelConnections(
                    self.model_connections
                        .list(auth, &request)
                        .await
                        .map_err(crate::model_connections::ModelConnectionError::into_app_error)?,
                ))
            }
            AppCommand::GetModelConnection { connection_id } => {
                crate::model_connections::require_model_connection_actor(auth)?;
                Ok(AppReply::ModelConnection(
                    self.model_connections
                        .get(auth, &connection_id)
                        .await
                        .map_err(crate::model_connections::ModelConnectionError::into_app_error)?,
                ))
            }
            AppCommand::CreateModelConnection(input) => {
                crate::model_connections::require_model_connection_actor(auth)?;
                crate::model_connections::normalize_model_configuration(
                    &input.name,
                    input.protocol,
                    &input.endpoint,
                    &input.model,
                    input.enabled,
                )
                .map_err(crate::model_connections::ModelConnectionError::into_app_error)?;
                Ok(AppReply::ModelConnection(
                    self.model_connections
                        .create(auth, &input)
                        .await
                        .map_err(crate::model_connections::ModelConnectionError::into_app_error)?,
                ))
            }
            AppCommand::UpdateModelConnection {
                connection_id,
                input,
            } => {
                crate::model_connections::require_model_connection_actor(auth)?;
                if input.expected_revision <= 0 {
                    return Err(AppError::MalformedPayload {
                        field: "expectedRevision",
                    });
                }
                crate::model_connections::normalize_model_configuration(
                    &input.name,
                    input.protocol,
                    &input.endpoint,
                    &input.model,
                    input.enabled,
                )
                .map_err(crate::model_connections::ModelConnectionError::into_app_error)?;
                Ok(AppReply::ModelConnection(
                    self.model_connections
                        .update(auth, &connection_id, &input)
                        .await
                        .map_err(crate::model_connections::ModelConnectionError::into_app_error)?,
                ))
            }
            AppCommand::DeleteModelConnection {
                connection_id,
                input,
            } => {
                crate::model_connections::require_model_connection_actor(auth)?;
                if input.expected_revision <= 0 {
                    return Err(AppError::MalformedPayload {
                        field: "expectedRevision",
                    });
                }
                Ok(AppReply::ModelConnectionDeleted(
                    self.model_connections
                        .delete(auth, &connection_id, &input)
                        .await
                        .map_err(crate::model_connections::ModelConnectionError::into_app_error)?,
                ))
            }
            AppCommand::TestModelConnection {
                connection_id,
                input,
            } => {
                crate::model_connections::require_model_connection_actor(auth)?;
                if input.expected_revision <= 0 {
                    return Err(AppError::MalformedPayload {
                        field: "expectedRevision",
                    });
                }
                Ok(AppReply::ModelConnectionProbe(
                    self.model_connections
                        .test_connection(auth, &connection_id, &input)
                        .await
                        .map_err(crate::model_connections::ModelConnectionError::into_app_error)?,
                ))
            }
            AppCommand::ListCredentials(request) => Ok(AppReply::Credentials(
                crate::credential_admin::list_credentials(
                    self.credentials.as_ref(),
                    auth,
                    &request,
                )
                .await?,
            )),
            AppCommand::CreateCredential(input) => Ok(AppReply::CredentialWritten(
                crate::credential_admin::create_credential(self.credentials.as_ref(), auth, &input)
                    .await?,
            )),
            AppCommand::RotateCredential {
                credential_id,
                input,
            } => Ok(AppReply::CredentialWritten(
                crate::credential_admin::rotate_credential(
                    self.credentials.as_ref(),
                    auth,
                    &credential_id,
                    &input,
                )
                .await?,
            )),
            AppCommand::RevokeCredential { credential_id } => Ok(AppReply::CredentialRevoked(
                crate::credential_admin::revoke_credential(
                    self.credentials.as_ref(),
                    auth,
                    &credential_id,
                )
                .await?,
            )),
            AppCommand::ListMcpConnections => Ok(AppReply::McpConnections(
                list_mcp_connections(self.mcp_connections.as_ref(), auth).await?,
            )),
            AppCommand::ListMcpAdminPage => Ok(AppReply::McpAdminPage(
                list_mcp_admin_page(self.mcp_connections.as_ref(), auth).await?,
            )),
            AppCommand::BeginMcpOAuth {
                server_id,
                return_to,
            } => Ok(AppReply::McpOAuthAuthorization(
                begin_mcp_oauth(self.mcp_connections.as_ref(), auth, &server_id, return_to).await?,
            )),
            AppCommand::DisconnectMcpConnection { server_id } => {
                Ok(AppReply::McpConnectionDisconnected(
                    disconnect_mcp_connection(self.mcp_connections.as_ref(), auth, &server_id)
                        .await?,
                ))
            }
            AppCommand::RegisterMcpOAuthClient {
                server_id,
                registration,
            } => Ok(AppReply::McpOAuthClientRegistered(
                register_mcp_oauth_client(
                    self.mcp_connections.as_ref(),
                    auth,
                    &server_id,
                    &registration,
                )
                .await?,
            )),
            AppCommand::AddCuratedMcpServer { key } => Ok(AppReply::McpServerMutation(
                add_curated_mcp_server(self.mcp_connections.as_ref(), auth, &key).await?,
            )),
            AppCommand::AddCustomMcpServer(registration) => Ok(AppReply::McpServerMutation(
                add_custom_mcp_server(self.mcp_connections.as_ref(), auth, &registration).await?,
            )),
            AppCommand::RemoveMcpServer { server_id } => Ok(AppReply::McpServerRemoved(
                remove_mcp_server(self.mcp_connections.as_ref(), auth, &server_id).await?,
            )),
            AppCommand::RefreshMcpServer { server_id } => Ok(AppReply::McpServerMutation(
                refresh_mcp_server(self.mcp_connections.as_ref(), auth, &server_id).await?,
            )),
            AppCommand::SavePluginSkill(mutation) => Ok(AppReply::PluginSkills(
                save_plugin_skill(self.mcp_connections.as_ref(), auth, &mutation).await?,
            )),
            AppCommand::RemovePluginSkill {
                slug,
                expected_revision,
            } => Ok(AppReply::PluginMutationAcknowledged(
                remove_plugin_skill(
                    self.mcp_connections.as_ref(),
                    auth,
                    &slug,
                    expected_revision,
                )
                .await?,
            )),
            AppCommand::GrantPlugin(mutation) => Ok(AppReply::PluginMutationAcknowledged(
                grant_plugin(self.mcp_connections.as_ref(), auth, &mutation).await?,
            )),
            AppCommand::RevokePlugin(mutation) => Ok(AppReply::PluginMutationAcknowledged(
                revoke_plugin(self.mcp_connections.as_ref(), auth, &mutation).await?,
            )),
            AppCommand::ListPluginsForAgent { agent_id } => Ok(AppReply::GrantedPlugins(
                list_plugins_for_agent(self.mcp_connections.as_ref(), auth, &agent_id).await?,
            )),
            AppCommand::ListPendingToolApprovals => Ok(AppReply::PendingToolApprovals(
                list_pending_tool_approvals(self.tool_approvals.as_ref(), auth).await?,
            )),
            AppCommand::DecideToolApproval {
                approval_id,
                decision,
            } => Ok(AppReply::ToolApprovalResolved(
                decide_tool_approval(self.tool_approvals.as_ref(), auth, &approval_id, decision)
                    .await?,
            )),
            AppCommand::GetUiPreferences => Ok(AppReply::UiPreferences(
                get_ui_preferences(self.ui_preferences.as_ref(), auth).await?,
            )),
            AppCommand::UpdateUiPreferences(update) => Ok(AppReply::UiPreferences(
                update_ui_preferences(self.ui_preferences.as_ref(), auth, update).await?,
            )),
            AppCommand::GetRunCostBudget => Ok(AppReply::RunCostBudget(
                get_run_cost_budget(self.run_cost_budgets.as_ref(), auth).await?,
            )),
            AppCommand::ReplaceRunCostBudget(preference) => Ok(AppReply::RunCostBudget(
                replace_run_cost_budget(self.run_cost_budgets.as_ref(), auth, preference).await?,
            )),
            AppCommand::IssueScreenSession(request) => Ok(AppReply::ScreenSession(
                issue_screen_session(self.screen_sessions.as_ref(), auth, request).await?,
            )),
            AppCommand::ControlScreenSession(request) => Ok(AppReply::ScreenControl(
                control_screen_session(self.screen_sessions.as_ref(), auth, request).await?,
            )),
            AppCommand::ApplyScreenInput(request) => Ok(AppReply::ScreenInputAccepted(
                apply_screen_input(self.screen_sessions.as_ref(), auth, request).await?,
            )),
            AppCommand::GetThreadComputer { thread_id } => Ok(AppReply::ThreadComputer(
                get_thread_computer(
                    self.screen_sessions.as_ref(),
                    &self.threads,
                    auth,
                    &thread_id,
                )
                .await?,
            )),
        }
    }
}

#[async_trait]
impl<R, P, A, K, C, J, T, M, B> ApplicationService
    for OpenMyBotApplication<R, P, A, K, C, J, T, M, B>
where
    R: ChannelReader + 'static,
    P: PeopleAdministration + 'static,
    A: AuditReader + 'static,
    K: PolicyAdministration + 'static,
    C: ToolControlPlane + 'static,
    J: ToolJournal + 'static,
    T: ThreadDirectory + 'static,
    M: MemoryAdministration + 'static,
    B: AgentCallbackTokenAdministration + 'static,
{
    fn take_custom_model_catalog_delivery(
        &self,
        auth: AuthContext,
        reply: AppReply,
    ) -> Result<crate::PublicCustomModelCatalogDelivery, AppError> {
        self.custom_model_catalog_deliveries.take(auth, reply)
    }

    fn take_artifact_read_delivery(
        &self,
        auth: AuthContext,
        input: openmybot_contracts::artifact_read_protocol::ReadArtifactReadBlock,
    ) -> Result<crate::PublicArtifactReadDelivery, AppError> {
        self.public_artifact_reads.take_delivery(&auth, input)
    }
    fn take_artifact_read_control_delivery(
        &self,
        auth: AuthContext,
        reply: AppReply,
    ) -> Result<crate::PublicArtifactReadControlDelivery, AppError> {
        self.public_artifact_reads.take_control(&auth, reply)
    }
    fn close_public_artifact_reads(&self) -> Result<(), AppError> {
        self.public_artifact_reads.close_all()
    }
    fn close_public_artifact_reads_for_issuer(
        &self,
        issuer: &openmybot_contracts::request_binding::RequestBindingIssuer,
    ) -> Result<(), AppError> {
        self.public_artifact_reads.close_for_issuer(issuer)
    }
    fn close_public_artifact_reads_for_binding(
        &self,
        binding: &openmybot_contracts::request_binding::HostRequestBindingIdentity,
    ) -> Result<(), AppError> {
        self.public_artifact_reads.close_for_binding(binding)
    }
    async fn read_current_artifact_chunk(
        &self,
        auth: AuthContext,
        artifact_id: String,
    ) -> Result<crate::artifacts::CurrentArtifactReadChunk, AppError> {
        let artifact_id = openmybot_contracts::artifacts::canonical_artifact_uuid_v7(&artifact_id)
            .ok_or(AppError::MalformedPayload {
                field: "artifactId",
            })?;
        if auth.request_binding().is_none() {
            return Err(AppError::DependencyUnavailable {
                dependency: "host_request_binding",
            });
        }
        // The final own-Pool joint predicate checks the current role/source, host first.
        // Do not add an early role response or return an older separate auth observation.
        let chunk = self
            .artifacts
            .read_host_bound_chunk(&auth, &artifact_id)
            .await?;
        chunk.verify_current(&auth)?;
        Ok(chunk)
    }
    async fn open_current_artifact_read(
        &self,
        auth: AuthContext,
        artifact_id: String,
    ) -> Result<crate::CurrentArtifactReadOperation, AppError> {
        let artifact_id = openmybot_contracts::artifacts::canonical_artifact_uuid_v7(&artifact_id)
            .ok_or(AppError::MalformedPayload {
                field: "artifactId",
            })?;
        if auth.request_binding().is_none() {
            return Err(AppError::DependencyUnavailable {
                dependency: "host_request_binding",
            });
        }
        self.artifacts
            .open_host_bound_read_operation(&auth, &artifact_id)
            .await
    }
    #[tracing::instrument(
        name = "application.execute",
        skip_all,
        fields(
            deployment_id = %auth.deployment(),
            tenant_id = %auth.tenant(),
            actor_id = %auth.actor(),
            operation = command_kind(&command),
            error.code = tracing::field::Empty,
        )
    )]
    async fn execute(&self, auth: AuthContext, command: AppCommand) -> Result<AppReply, AppError> {
        let result = if auth.delegation().is_some() {
            match &self.delegation_runtime {
                Some(runtime) => match runtime.admit_command(&auth, &command).await {
                    Ok(guard) => self.dispatch(&auth, command, Some(&guard)).await,
                    Err(error) => Err(error),
                },
                None => Err(AppError::PolicyRefused {
                    rule: "delegated_authority_refused".into(),
                    decision: None,
                }),
            }
        } else {
            self.dispatch(&auth, command, None).await
        };
        if let Err(error) = &result {
            // 只记**稳定码**，不记 `Display`：`AppError` 的 Display 会带上 policy rule id
            // 与 lease holder 这类上下文，那些属于受控诊断，不该由一条恒开的 span 字段
            // 无差别带出去。code 是 §15.3 定死的、与文案解耦的那一样东西。
            Span::current().record("error.code", error.code().as_str());
        }
        result
    }

    #[tracing::instrument(
        name = "application.subscribe",
        skip_all,
        fields(
            deployment_id = %auth.deployment(),
            tenant_id = %auth.tenant(),
            actor_id = %auth.actor(),
            operation = subscription_kind(&request),
            error.code = tracing::field::Empty,
        )
    )]
    async fn subscribe(
        &self,
        auth: AuthContext,
        request: SubscriptionRequest,
    ) -> Result<AppEventStream, AppError> {
        refuse_unbound_delegation(&auth)?;
        // 穷举 match，理由同 `dispatch`。
        match request {
            SubscriptionRequest::Health => Ok(health_stream(self.heartbeat_period)),
            SubscriptionRequest::ThreadEvents {
                thread_id,
                after_event_sequence,
            } => {
                subscribe_thread_events(&self.threads, &auth, thread_id, after_event_sequence).await
            }
            SubscriptionRequest::ChannelActivity => {
                subscribe_channel_activity(&self.threads, &auth).await
            }
            SubscriptionRequest::ToolApprovalActivity => {
                subscribe_tool_approval_activity(self.tool_approvals.as_ref(), &auth).await
            }
        }
    }
}

#[cfg(test)]
#[path = "delegated_authority_tests.rs"]
mod delegated_authority_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fakes::{
        FakeChannelReader, FakePeopleAdministration, SENTINEL_AUTH_GENERATION, auth_for,
        sample_person, summary_at,
    };
    use crate::service::{APPLICATION_SPAN_FIELDS, EXECUTE_SPAN_NAME, SUBSCRIBE_SPAN_NAME};
    use core::fmt;
    use core::future::Future;
    use openmybot_contracts::auth::{AuthContext, Role};
    use openmybot_contracts::command::{
        AppEvent, BeginThreadRun, ThreadRunAnchor, ThreadRunStarted,
    };
    use openmybot_contracts::error::ErrorCode;
    use openmybot_contracts::ids::{
        ActorId, BotId, DeploymentId, RunId, TenantId, ThreadId, ToolCallId,
    };
    use openmybot_contracts::memory::{
        CorrectMemory, MemoryKind, MemoryMutation, MemoryScope, MemorySensitivity, RecallMemories,
        RememberMemory,
    };
    use openmybot_contracts::policy::{ActionPolicyDocument, ActionPolicyMode};
    use openmybot_contracts::tool::ToolInvocation;
    use serde_json::json;
    use std::sync::{Arc, Mutex};
    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing_subscriber::layer::{Context, Layer, SubscriberExt};
    use tracing_subscriber::registry::Registry;

    // -----------------------------------------------------------------------
    // span 捕获层
    // -----------------------------------------------------------------------

    /// 捕获到的 span：名字 + 全部被记录的字段。
    #[derive(Clone, Debug, Default)]
    struct Captured {
        names: Vec<String>,
        fields: Vec<(String, String)>,
    }

    impl Captured {
        fn names_of_fields(&self) -> Vec<&str> {
            self.fields.iter().map(|(k, _)| k.as_str()).collect()
        }

        fn value_of(&self, key: &str) -> Option<&str> {
            self.fields
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.as_str())
        }
    }

    /// 把 span 字段收进一个 `Vec`。
    ///
    /// `record_str` 与 `record_debug` 都实现：`Display` 值（`%expr`）走 `record_debug`，
    /// `&'static str` 值走 `record_str`。只实现一个会漏掉另一半 —— 那会让"span 里没有
    /// 敏感字段"这条断言在"我根本没看见任何字段"的情况下也成立。
    struct Collector<'a>(&'a mut Vec<(String, String)>);

    impl Visit for Collector<'_> {
        fn record_str(&mut self, field: &Field, value: &str) {
            self.0.push((field.name().to_owned(), value.to_owned()));
        }

        fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
            self.0.push((field.name().to_owned(), format!("{value:?}")));
        }
    }

    #[derive(Clone, Default)]
    struct CaptureLayer(Arc<Mutex<Captured>>);

    impl<S: tracing::Subscriber> Layer<S> for CaptureLayer {
        fn on_new_span(&self, attrs: &Attributes<'_>, _id: &Id, _ctx: Context<'_, S>) {
            let mut captured = self.0.lock().expect("捕获层的互斥锁不会中毒");
            captured.names.push(attrs.metadata().name().to_owned());
            let mut fields = core::mem::take(&mut captured.fields);
            attrs.record(&mut Collector(&mut fields));
            captured.fields = fields;
        }

        fn on_record(&self, _id: &Id, values: &Record<'_>, _ctx: Context<'_, S>) {
            let mut captured = self.0.lock().expect("捕获层的互斥锁不会中毒");
            let mut fields = core::mem::take(&mut captured.fields);
            values.record(&mut Collector(&mut fields));
            captured.fields = fields;
        }
    }

    /// 在捕获层下跑一段 async 工作，返回工作结果与捕获到的 span。
    fn capture<F, T>(work: F) -> (T, Captured)
    where
        F: Future<Output = T>,
    {
        let layer = CaptureLayer::default();
        let sink = Arc::clone(&layer.0);
        let subscriber = Registry::default().with(layer);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("构建当前线程运行时");
        let out = tracing::subscriber::with_default(subscriber, || runtime.block_on(work));
        let captured = sink.lock().expect("捕获层的互斥锁不会中毒").clone();
        (out, captured)
    }

    fn app() -> OpenMyBotApplication<FakeChannelReader, FakePeopleAdministration> {
        OpenMyBotApplication::new(
            FakeChannelReader::empty()
                .with_visible("actor-1", vec![summary_at("c-1", "2026-08-22T04:00:00Z")]),
        )
        .with_people(FakePeopleAdministration::seeded([
            sample_person("actor-1", Role::Admin),
            sample_person("actor-2", Role::User),
        ]))
        .with_heartbeat_period(Duration::from_millis(1))
    }

    // -----------------------------------------------------------------------
    // 派发
    // -----------------------------------------------------------------------

    #[test]
    fn execute_dispatches_every_command_variant() {
        let service = app();
        let auth = auth_for("actor-1");

        let (health_reply, _) = capture(service.execute(auth.clone(), AppCommand::Health));
        assert_eq!(
            health_reply.expect("探活必须成功"),
            AppReply::Health(openmybot_contracts::command::HealthReport { ok: true })
        );

        let (channels_reply, _) = capture(service.execute(
            auth.clone(),
            AppCommand::ListVisibleChannels {
                limit: None,
                cursor: None,
            },
        ));
        match channels_reply.expect("列表必须成功") {
            AppReply::Channels(page) => {
                assert_eq!(page.channels.len(), 1);
                assert!(page.next_cursor.is_none());
            }
            other => panic!("命令与应答必须一一对应，拿到 {other:?}"),
        }

        let (channel_reply, _) = capture(service.execute(
            auth.clone(),
            AppCommand::GetVisibleChannel {
                channel_id: openmybot_contracts::ids::ChannelId::new("c-1"),
            },
        ));
        assert!(matches!(channel_reply, Ok(AppReply::Channel(_))));

        let (me, _) = capture(service.execute(auth.clone(), AppCommand::GetCurrentUser));
        assert!(matches!(me, Ok(AppReply::CurrentUser(_))));

        let (status, _) = capture(service.execute(auth.clone(), AppCommand::AdminStatus));
        assert!(matches!(status, Ok(AppReply::AdminStatus(_))));

        let (people, _) = capture(service.execute(
            auth.clone(),
            AppCommand::ListPeople {
                search: None,
                cursor: None,
                limit: None,
            },
        ));
        assert!(matches!(people, Ok(AppReply::People(_))));

        let (role, _) = capture(service.execute(
            auth.clone(),
            AppCommand::ChangePersonRole {
                user_id: ActorId::new("actor-2"),
                role: Role::Admin,
            },
        ));
        assert!(matches!(role, Ok(AppReply::Person(_))));

        let (access, _) = capture(service.execute(
            auth.clone(),
            AppCommand::ChangePersonAccess {
                user_id: ActorId::new("actor-2"),
                revoked: true,
            },
        ));
        assert!(matches!(access, Ok(AppReply::Person(_))));

        let (audit, _) = capture(service.execute(
            auth.clone(),
            AppCommand::ListAuditEvents {
                cursor: None,
                event_type: None,
                actor_user_id: None,
                target_type: None,
                target_id: None,
                from: None,
                to: None,
                limit: None,
            },
        ));
        assert!(matches!(
            audit,
            Err(AppError::DependencyUnavailable {
                dependency: "database"
            })
        ));

        let (get_policy, _) = capture(service.execute(auth.clone(), AppCommand::GetActionPolicy));
        assert!(matches!(
            get_policy,
            Err(AppError::DependencyUnavailable {
                dependency: "policy_store"
            })
        ));
        let (set_policy, _) = capture(service.execute(
            auth.clone(),
            AppCommand::SetActionPolicy {
                policy: ActionPolicyDocument {
                    mode: ActionPolicyMode::Enforce,
                    deny: Vec::new(),
                    allow: vec!["true".to_owned()],
                },
            },
        ));
        assert!(matches!(
            set_policy,
            Err(AppError::DependencyUnavailable {
                dependency: "policy_store"
            })
        ));

        let (tool, _) = capture(service.execute(
            auth.clone(),
            AppCommand::InvokeTool(ToolInvocation {
                call_id: ToolCallId::new("call-1"),
                run_id: RunId::new("run-1"),
                bot_id: BotId::new("bot-1"),
                call_seq: 0,
                tool_name: "computer.write".to_owned(),
                arguments: json!({}),
            }),
        ));
        assert!(matches!(
            tool,
            Err(AppError::DependencyUnavailable {
                dependency: "tool_catalog"
            })
        ));

        for command in [
            AppCommand::MintThreadId,
            AppCommand::GetThreadStatus {
                thread_id: ThreadId::new("550e8400-e29b-41d4-a716-446655440000"),
            },
            AppCommand::BeginThreadRun(BeginThreadRun {
                model_selection: None,
                selected_skill_slugs: Vec::new(),
                artifact_refs: Vec::new(),
                thread_id: ThreadId::new("550e8400-e29b-81d4-a716-446655440000"),
                run_id: RunId::new("run-thread"),
                bot_id: BotId::new("bot-1"),
                anchor: ThreadRunAnchor::DirectBot,
                message: "hello".to_owned(),
                thinking_effort: None,
            }),
            AppCommand::GetThreadHistory {
                thread_id: ThreadId::new("550e8400-e29b-41d4-a716-446655440000"),
            },
        ] {
            let (reply, _) = capture(service.execute(auth.clone(), command));
            assert!(matches!(
                reply,
                Err(AppError::DependencyUnavailable {
                    dependency: "thread_directory"
                })
            ));
        }

        for command in [
            AppCommand::RememberMemory(RememberMemory {
                memory_kind: MemoryKind::Preference,
                scope: MemoryScope::User,
                content: "tea".to_owned(),
                tags: Vec::new(),
                sensitivity: MemorySensitivity::Normal,
                source: None,
                expires_at: None,
            }),
            AppCommand::ListMemories {
                cursor: None,
                limit: None,
            },
            AppCommand::CorrectMemory {
                memory_id: "memory-1".to_owned(),
                correction: CorrectMemory {
                    content: "coffee".to_owned(),
                    tags: Vec::new(),
                    sensitivity: MemorySensitivity::Normal,
                    expires_at: None,
                },
            },
            AppCommand::MutateMemory {
                memory_id: "memory-1".to_owned(),
                mutation: MemoryMutation::Delete,
            },
            AppCommand::RecallMemories(RecallMemories {
                query: "office".to_owned(),
                tags: Vec::new(),
                bot_id: None,
                thread_id: None,
                limit: None,
            }),
        ] {
            let (reply, _) = capture(service.execute(auth.clone(), command));
            assert!(matches!(
                reply,
                Err(AppError::DependencyUnavailable {
                    dependency: "memory_store"
                })
            ));
        }

        for command in [
            AppCommand::IssueAgentCallbackToken {
                agent_id: BotId::new("remote-1"),
            },
            AppCommand::RevokeAgentCallbackToken {
                agent_id: BotId::new("remote-1"),
            },
        ] {
            let (reply, _) = capture(service.execute(auth.clone(), command));
            assert!(matches!(
                reply,
                Err(AppError::DependencyUnavailable {
                    dependency: "agent_callback_tokens"
                })
            ));
        }
    }

    /// 订阅回来的流是**活的**：拿到就能取到第一拍。
    ///
    /// 订阅与轮询必须在**同一个运行时**里完成 —— `tokio::time::Interval` 把定时器注册在
    /// 创建它的那个运行时上，换一个运行时去 poll 会撞上
    /// "A Tokio 1.x context was found, but it is being shutdown"。这不是测试技巧，
    /// 而是这条流对宿主的真实要求，transport 侧同样适用。
    #[test]
    fn subscribe_returns_a_live_heartbeat_stream() {
        let service = app();
        let (first, captured) = capture(async {
            let mut stream = service
                .subscribe(auth_for("actor-1"), SubscriptionRequest::Health)
                .await
                .expect("订阅必须成功");
            core::future::poll_fn(|cx| stream.as_mut().poll_next(cx)).await
        });
        assert_eq!(first, Some(AppEvent::Heartbeat { seq: 0 }));
        assert_eq!(captured.names, vec![SUBSCRIBE_SPAN_NAME.to_owned()]);
    }

    // -----------------------------------------------------------------------
    // tracing
    // -----------------------------------------------------------------------

    /// 正向对照（同时是 §16.4 关联字段确实落地的证据）：span 名与四个字段都在。
    ///
    /// 没有这一条，下面那条"没有敏感字段"的断言在"捕获层什么都没看见"的世界里恒真。
    #[test]
    fn execute_span_carries_the_declared_correlation_fields() {
        let service = app();
        let (_, captured) = capture(service.execute(
            auth_for("actor-1"),
            AppCommand::ListVisibleChannels {
                limit: None,
                cursor: None,
            },
        ));

        assert_eq!(captured.names, vec![EXECUTE_SPAN_NAME.to_owned()]);
        assert_eq!(captured.value_of("deployment_id"), Some("dep-g1"));
        assert_eq!(captured.value_of("tenant_id"), Some("tenant-g1"));
        assert_eq!(captured.value_of("actor_id"), Some("actor-1"));
        assert_eq!(
            captured.value_of("operation"),
            Some("list_visible_channels")
        );
    }

    /// 负向：`AuthContext` 整体、角色集合、auth generation 一个都不进 span。
    #[test]
    fn span_never_carries_the_auth_context_or_its_credentials() {
        let service = app();
        let (_, captured) = capture(service.execute(auth_for("actor-1"), AppCommand::Health));

        let tool_secret = "SENTINEL-TOOL-ARGUMENT-SECRET";
        let (_, tool_captured) = capture(service.execute(
            auth_for("actor-1"),
            AppCommand::InvokeTool(ToolInvocation {
                call_id: ToolCallId::new("call-secret"),
                run_id: RunId::new("run-1"),
                bot_id: BotId::new("bot-1"),
                call_seq: 0,
                tool_name: "computer.write".to_owned(),
                arguments: json!({"password":tool_secret}),
            }),
        ));

        let sentinel = SENTINEL_AUTH_GENERATION.to_string();
        for (name, value) in captured.fields.iter().chain(&tool_captured.fields) {
            assert!(
                !value.contains(&sentinel),
                "auth_generation 不得出现在 span 里：{name}={value}"
            );
            assert!(
                !value.contains(tool_secret),
                "tool arguments 不得出现在 span 里：{name}={value}"
            );
            for forbidden in ["AuthContext", "roles", "Admin", "single_user"] {
                assert!(
                    !value.contains(forbidden),
                    "span 字段 {name} 泄漏了 {forbidden}：{value}"
                );
                assert!(
                    !name.contains(forbidden),
                    "span 字段名本身就不该是 {forbidden}"
                );
            }
        }

        // 正向对照：捕获层确实看见了字段（否则上面的循环体一次都不执行）。
        assert!(!captured.fields.is_empty(), "捕获层必须真的看到字段");
        assert_eq!(captured.value_of("actor_id"), Some("actor-1"));
        assert_eq!(tool_captured.value_of("operation"), Some("invoke_tool"));
    }

    /// span 字段集合恰好是登记过的那些 —— 多记一个就判红，逼作者去做基数裁决。
    #[test]
    fn span_fields_are_exactly_the_declared_ledger() {
        let service = app();

        // 成功路径：`error.code` 是 Empty，不会被记录。
        let (_, ok) = capture(service.execute(auth_for("actor-1"), AppCommand::Health));
        for name in ok.names_of_fields() {
            assert!(
                APPLICATION_SPAN_FIELDS.contains(&name),
                "未登记的 span 字段：{name}"
            );
        }

        // 失败路径：`error.code` 被记录，于是并集恰好覆盖整份台账。
        let (_, err) = capture(service.execute(
            auth_for("actor-1"),
            AppCommand::ListVisibleChannels {
                limit: None,
                cursor: Some("@@@bad".to_owned()),
            },
        ));
        let mut union: Vec<&str> = ok.names_of_fields();
        union.extend(err.names_of_fields());
        union.sort_unstable();
        union.dedup();
        let mut expected: Vec<&str> = APPLICATION_SPAN_FIELDS.to_vec();
        expected.sort_unstable();
        assert_eq!(union, expected, "span 字段集合必须与台账逐项相等");
    }

    /// 失败时把**稳定码**记到 span 上（不是 Display，不是内部细节）。
    #[test]
    fn failed_execute_records_the_stable_error_code() {
        let service = app();
        let (result, captured) = capture(service.execute(
            auth_for("actor-1"),
            AppCommand::ListVisibleChannels {
                limit: None,
                cursor: Some("@@@bad".to_owned()),
            },
        ));

        let err = result.expect_err("坏游标必须失败");
        assert_eq!(err.code(), ErrorCode::MALFORMED_PAYLOAD);
        assert_eq!(captured.value_of("error.code"), Some("malformed_payload"));

        // 负向：policy rule / holder 这类 Display 上下文不得随之进来。
        assert!(
            captured.value_of("error").is_none(),
            "只记 code，不记整条 Display"
        );
    }

    #[test]
    fn subscribe_is_instrumented_too() {
        let service = app();
        let (_, captured) =
            capture(service.subscribe(auth_for("actor-1"), SubscriptionRequest::Health));
        assert_eq!(captured.names, vec![SUBSCRIBE_SPAN_NAME.to_owned()]);
        assert_eq!(captured.value_of("operation"), Some("health"));
        assert_eq!(captured.value_of("actor_id"), Some("actor-1"));
    }

    // -----------------------------------------------------------------------
    // G1 没有生产者的两个错误变体（见 crate 文档）
    // -----------------------------------------------------------------------

    /// 零角色的**已认证** actor 不被拒绝：G1 的两个用例都不设角色门（parity）。
    ///
    /// 同一个 roleless actor：普通读取不凭空加角色门，admin 用例则必须产出 403。
    #[test]
    fn a_roleless_authenticated_actor_is_not_rejected() {
        let roleless = AuthContext::for_test(
            DeploymentId::new("dep-g1"),
            TenantId::new("tenant-g1"),
            ActorId::new("actor-1"),
            [],
            openmybot_contracts::auth::AuthGeneration::new(1),
            false,
        );
        assert!(roleless.roles().is_empty());

        let service = app();
        let (health_reply, _) = capture(service.execute(roleless.clone(), AppCommand::Health));
        assert!(health_reply.is_ok(), "探活不看角色");

        let (list_reply, _) = capture(service.execute(
            roleless.clone(),
            AppCommand::ListVisibleChannels {
                limit: None,
                cursor: None,
            },
        ));
        assert!(list_reply.is_ok(), "列表只看 membership，不看角色");

        let (admin_reply, _) = capture(service.execute(roleless, AppCommand::AdminStatus));
        assert!(matches!(
            admin_reply,
            Err(AppError::ForbiddenRole {
                required: Role::Admin
            })
        ));
    }

    /// 正向对照：本 crate **确实**会返回错误 —— 上一条的 `is_ok()` 不是靠
    /// 「这个入口永远成功」成立的。
    #[test]
    fn the_service_does_produce_errors_on_other_paths() {
        let service = app();
        let (result, _) = capture(service.execute(
            auth_for("actor-1"),
            AppCommand::ListVisibleChannels {
                limit: None,
                cursor: Some("@@@bad".to_owned()),
            },
        ));
        assert!(result.is_err());
    }

    struct FixedThreadBegin;

    #[async_trait]
    impl ThreadDirectory for FixedThreadBegin {
        async fn mint_thread_id(
            &self,
            _deployment: &DeploymentId,
        ) -> Result<ThreadId, crate::ports::ThreadDirectoryError> {
            Err(crate::ports::ThreadDirectoryError::Unavailable)
        }

        async fn thread_known(
            &self,
            _deployment: &DeploymentId,
            _tenant: &TenantId,
            _actor: &ActorId,
            _thread: &ThreadId,
        ) -> Result<bool, crate::ports::ThreadDirectoryError> {
            Err(crate::ports::ThreadDirectoryError::Unavailable)
        }

        async fn begin_thread_run(
            &self,
            request: crate::ports::BeginThreadRunRequest,
        ) -> Result<ThreadRunStarted, crate::ports::ThreadDirectoryError> {
            Ok(ThreadRunStarted {
                thread_id: request.command.thread_id,
                run_id: request.command.run_id,
                message_sequence: 4,
                event_sequence: 9,
                replayed: false,
            })
        }

        async fn subscribe_thread_events(
            &self,
            _request: crate::ports::ThreadEventSubscription,
        ) -> Result<AppEventStream, crate::ports::ThreadDirectoryError> {
            Ok(health_stream(core::time::Duration::from_secs(1)))
        }

        async fn subscribe_channel_activity(
            &self,
            _request: crate::ports::ChannelActivitySubscription,
        ) -> Result<AppEventStream, crate::ports::ThreadDirectoryError> {
            Ok(health_stream(core::time::Duration::from_secs(1)))
        }
    }

    #[test]
    fn begin_thread_run_reaches_the_port_through_application_service_execute() {
        let service =
            OpenMyBotApplication::new(FakeChannelReader::empty()).with_threads(FixedThreadBegin);
        let thread_id = ThreadId::new("550e8400-e29b-81d4-a716-446655440000");
        let run_id = RunId::new("run-through-service");
        let (reply, _) = capture(service.execute(
            auth_for("actor-1"),
            AppCommand::BeginThreadRun(BeginThreadRun {
                model_selection: None,
                selected_skill_slugs: Vec::new(),
                artifact_refs: Vec::new(),
                thread_id: thread_id.clone(),
                run_id: run_id.clone(),
                bot_id: BotId::new("bot-1"),
                anchor: ThreadRunAnchor::DirectBot,
                message: "hello".to_owned(),
                thinking_effort: None,
            }),
        ));
        assert_eq!(
            reply,
            Ok(AppReply::ThreadRunStarted(ThreadRunStarted {
                thread_id,
                run_id,
                message_sequence: 4,
                event_sequence: 9,
                replayed: false,
            }))
        );
    }

    #[test]
    fn thread_subscription_reaches_the_port_through_application_service_subscribe() {
        let service =
            OpenMyBotApplication::new(FakeChannelReader::empty()).with_threads(FixedThreadBegin);
        let (result, captured) = capture(service.subscribe(
            auth_for("actor-1"),
            SubscriptionRequest::ThreadEvents {
                thread_id: ThreadId::new("550e8400-e29b-81d4-a716-446655440000"),
                after_event_sequence: Some(0),
            },
        ));
        assert!(result.is_ok());
        assert_eq!(captured.value_of("operation"), Some("thread_events"));
    }

    #[test]
    fn channel_subscription_reaches_the_port_through_application_service_subscribe() {
        let service =
            OpenMyBotApplication::new(FakeChannelReader::empty()).with_threads(FixedThreadBegin);
        let (result, captured) =
            capture(service.subscribe(auth_for("actor-1"), SubscriptionRequest::ChannelActivity));
        assert!(result.is_ok());
        assert_eq!(captured.value_of("operation"), Some("channel_activity"));
    }

    #[test]
    fn approval_subscription_is_typed_and_fail_closed_without_the_production_port() {
        let service = OpenMyBotApplication::new(FakeChannelReader::empty());
        let (result, captured) = capture(service.subscribe(
            auth_for("actor-1"),
            SubscriptionRequest::ToolApprovalActivity,
        ));
        assert!(matches!(
            result,
            Err(AppError::DependencyUnavailable {
                dependency: "tool_approval"
            })
        ));
        assert_eq!(
            captured.value_of("operation"),
            Some("tool_approval_activity")
        );
    }

    /// `dyn ApplicationService` 必须可用：transport 持有的是 trait 对象。
    #[test]
    fn the_service_is_object_safe() {
        let service: Box<dyn ApplicationService> = Box::new(app());
        let (reply, _) = capture(service.execute(auth_for("actor-1"), AppCommand::Health));
        assert!(reply.is_ok());
    }

    #[test]
    fn unassembled_sdk_gateway_model_catalog_commands_return_503_dependency_unavailable() {
        let service = OpenMyBotApplication::new(FakeChannelReader::empty());
        let (refresh_reply, refresh_span) = capture(service.execute(
            auth_for("actor-1"),
            AppCommand::RefreshSdkGatewayModelCatalog(
                openmybot_contracts::sdk_gateway_model_catalog::RefreshSdkGatewayModelCatalog {
                    connection_id: "01234567-89ab-4def-8123-456789abcdef".to_owned(),
                    expected_connection_revision: 1,
                },
            ),
        ));
        assert_eq!(
            refresh_reply,
            Err(AppError::DependencyUnavailable {
                dependency: "sdk_gateway_model_catalog",
            })
        );
        assert_eq!(
            refresh_span.value_of("operation"),
            Some("refresh_sdk_gateway_model_catalog")
        );

        let (list_reply, list_span) = capture(service.execute(
            auth_for("actor-1"),
            AppCommand::ListSdkGatewayModelCatalog(
                openmybot_contracts::sdk_gateway_model_catalog::SdkGatewayModelCatalogPageRequest {
                    cursor: None,
                },
            ),
        ));
        assert_eq!(
            list_reply,
            Err(AppError::DependencyUnavailable {
                dependency: "sdk_gateway_model_catalog",
            })
        );
        assert_eq!(
            list_span.value_of("operation"),
            Some("list_sdk_gateway_model_catalog")
        );

        let (quota_reply, quota_span) = capture(service.execute(
            auth_for("actor-1"),
            AppCommand::GetSdkGatewayQuotaSummary(
                openmybot_contracts::sdk_gateway_model_catalog::GetSdkGatewayQuotaSummary {
                    connection_id: "01234567-89ab-4def-8123-456789abcdef".to_owned(),
                },
            ),
        ));
        assert_eq!(
            quota_reply,
            Err(AppError::DependencyUnavailable {
                dependency: "sdk_gateway_model_catalog",
            })
        );
        assert_eq!(
            quota_span.value_of("operation"),
            Some("get_sdk_gateway_quota_summary")
        );

        let (pref_reply, pref_span) = capture(service.execute(
            auth_for("actor-1"),
            AppCommand::SetSdkGatewayWindowContinuePreference(
                openmybot_contracts::sdk_gateway_model_catalog::SetSdkGatewayWindowContinuePreferenceRequest {
                    connection_id: "01234567-89ab-4def-8123-456789abcdef".to_owned(),
                    enabled: false,
                },
            ),
        ));
        assert_eq!(
            pref_reply,
            Err(AppError::DependencyUnavailable {
                dependency: "sdk_gateway_model_catalog",
            })
        );
        assert_eq!(
            pref_span.value_of("operation"),
            Some("set_sdk_gateway_window_continue_preference")
        );
    }

    #[test]
    fn unassembled_account_bridge_commands_return_503_dependency_unavailable() {
        use openmybot_contracts::account_bridge::{
            AccountBridgeConnector, AccountBridgeModelCatalogPageRequest, BeginAccountBridgeLogin,
            DisconnectAccountBridgeConnection, GetAccountBridgeUsageSummary,
            RefreshAccountBridgeModelCatalog,
        };
        let service = OpenMyBotApplication::new(FakeChannelReader::empty());
        let id = "01234567-89ab-7def-8123-456789abcdef".to_owned();
        let cases = [
            (
                AppCommand::ListAccountBridgeConnections,
                "list_account_bridge_connections",
            ),
            (
                AppCommand::BeginAccountBridgeLogin(BeginAccountBridgeLogin {
                    connector: AccountBridgeConnector::Openai,
                    connection_id: None,
                    name: None,
                }),
                "begin_account_bridge_login",
            ),
            (
                AppCommand::GetAccountBridgeLogin {
                    attempt_id: id.clone(),
                },
                "get_account_bridge_login",
            ),
            (
                AppCommand::CancelAccountBridgeLogin {
                    attempt_id: id.clone(),
                },
                "cancel_account_bridge_login",
            ),
            (
                AppCommand::DisconnectAccountBridgeConnection(DisconnectAccountBridgeConnection {
                    connection_id: id.clone(),
                    expected_connection_revision: 1,
                }),
                "disconnect_account_bridge_connection",
            ),
            (
                AppCommand::RefreshAccountBridgeModelCatalog(RefreshAccountBridgeModelCatalog {
                    connection_id: id,
                    expected_connection_revision: 1,
                }),
                "refresh_account_bridge_model_catalog",
            ),
            (
                AppCommand::ListAccountBridgeModelCatalog(
                    AccountBridgeModelCatalogPageRequest::default(),
                ),
                "list_account_bridge_model_catalog",
            ),
            (
                AppCommand::GetAccountBridgeUsageSummary(GetAccountBridgeUsageSummary {
                    connection_id: "01234567-89ab-7def-8123-456789abcdef".to_owned(),
                }),
                "get_account_bridge_usage_summary",
            ),
        ];
        for (command, expected_op) in cases {
            let (reply, span) = capture(service.execute(auth_for("actor-1"), command));
            assert_eq!(
                reply,
                Err(AppError::DependencyUnavailable {
                    dependency: "account_bridge",
                })
            );
            assert_eq!(span.value_of("operation"), Some(expected_op));
        }
    }

    #[test]
    fn unassembled_sdk_gateway_login_commands_return_503_dependency_unavailable() {
        use openmybot_contracts::sdk_gateway_login::{
            BeginSdkGatewayLogin, DisconnectSdkGatewayConnection,
        };
        let service = OpenMyBotApplication::new(FakeChannelReader::empty());
        let id = "01234567-89ab-7def-8123-456789abcdef".to_owned();
        let cases = [
            (
                AppCommand::BeginSdkGatewayLogin(BeginSdkGatewayLogin {
                    name: "Work".to_owned(),
                }),
                "begin_sdk_gateway_login",
            ),
            (
                AppCommand::PrewarmSdkGatewayLogin,
                "prewarm_sdk_gateway_login",
            ),
            (
                AppCommand::GetSdkGatewayLogin {
                    login_id: id.clone(),
                },
                "get_sdk_gateway_login",
            ),
            (
                AppCommand::CancelSdkGatewayLogin {
                    login_id: id.clone(),
                },
                "cancel_sdk_gateway_login",
            ),
            (
                AppCommand::ListSdkGatewayConnections,
                "list_sdk_gateway_connections",
            ),
            (
                AppCommand::DisconnectSdkGatewayConnection(DisconnectSdkGatewayConnection {
                    connection_id: id,
                    expected_revision: 1,
                }),
                "disconnect_sdk_gateway_connection",
            ),
        ];
        for (command, expected_op) in cases {
            let (reply, span) = capture(service.execute(auth_for("actor-1"), command));
            assert_eq!(
                reply,
                Err(AppError::DependencyUnavailable {
                    dependency: "sdk_gateway_login",
                })
            );
            assert_eq!(span.value_of("operation"), Some(expected_op));
        }
    }

    #[test]
    fn unassembled_native_control_commands_return_503_dependency_unavailable() {
        use openmybot_contracts::ids::ThreadId;
        use openmybot_contracts::native_control::NativeOsPermission;

        let service = OpenMyBotApplication::new(FakeChannelReader::empty());
        let thread_id = ThreadId::new("550e8400-e29b-81d4-a716-446655440000");
        let cases = [
            (
                AppCommand::GetNativeControlState {
                    thread_id: thread_id.clone(),
                },
                "get_native_control_state",
            ),
            (
                AppCommand::ListNativeTargetCandidates,
                "list_native_target_candidates",
            ),
            (
                AppCommand::GrantNativeTarget {
                    thread_id: thread_id.clone(),
                    candidate_id: "nc-0123456789abcdef0123456789abcdef".to_owned(),
                },
                "grant_native_target",
            ),
            (
                AppCommand::RevokeNativeTarget { thread_id },
                "revoke_native_target",
            ),
            (
                AppCommand::RequestNativeOsPermission {
                    permission: NativeOsPermission::Accessibility,
                },
                "request_native_os_permission",
            ),
        ];
        for (command, expected_op) in cases {
            let (reply, span) = capture(service.execute(auth_for("actor-1"), command));
            assert_eq!(
                reply,
                Err(AppError::DependencyUnavailable {
                    dependency: "native_control",
                })
            );
            assert_eq!(span.value_of("operation"), Some(expected_op));
        }
    }

    #[test]
    fn assembled_native_control_enforces_input_validation_thread_visibility_and_dispatches() {
        use crate::native::{
            NativeComputer, NativeControlCommandError, NativeControlFact, NativeListTargetsRequest,
            NativeObservation, NativeObserveRequest, NativePerformOutcome, NativePerformRequest,
            NativeResolveActionRequest, NativeResolvedAction, NativeTargetSummary,
            NativeToolErrorCode,
        };
        use crate::ports::{ThreadDirectory, ThreadDirectoryError};
        use openmybot_contracts::ids::{ActorId, DeploymentId, RunId, TenantId, ThreadId};
        use openmybot_contracts::native_control::{
            NATIVE_CONTROL_SCHEMA_VERSION, NativeAccessibilityPermissionState, NativeControlMode,
            NativeControlStateResponse, NativeOsPermission, NativeOsPermissions,
            NativeOsPermissionsResponse, NativeTargetCandidatesResponse,
        };
        use openmybot_domain::runtime_capabilities::{PermissionFact, SourceFact};
        use openmybot_domain::tool::commit::CommitState;
        use std::sync::Arc;

        struct FakeThreads {
            visible: ThreadId,
        }
        #[async_trait]
        impl ThreadDirectory for FakeThreads {
            async fn mint_thread_id(
                &self,
                _deployment: &DeploymentId,
            ) -> Result<ThreadId, ThreadDirectoryError> {
                Ok(self.visible.clone())
            }
            async fn thread_known(
                &self,
                _deployment: &DeploymentId,
                _tenant: &TenantId,
                _actor: &ActorId,
                thread: &ThreadId,
            ) -> Result<bool, ThreadDirectoryError> {
                Ok(thread == &self.visible)
            }
        }

        struct FakeNative;
        #[async_trait]
        impl NativeComputer for FakeNative {
            async fn candidates(
                &self,
                _auth: &AuthContext,
            ) -> Result<NativeTargetCandidatesResponse, NativeControlCommandError> {
                Ok(NativeTargetCandidatesResponse {
                    schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
                    candidates: Vec::new(),
                    truncated: false,
                })
            }
            async fn grant(
                &self,
                _auth: &AuthContext,
                _thread_id: &ThreadId,
                _candidate_id: &str,
            ) -> Result<NativeControlStateResponse, NativeControlCommandError> {
                Ok(NativeControlStateResponse {
                    schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
                    permissions: NativeOsPermissions {
                        accessibility: NativeAccessibilityPermissionState::Granted,
                    },
                    target: None,
                    control: NativeControlMode::Idle,
                })
            }
            async fn revoke(
                &self,
                _auth: &AuthContext,
                _thread_id: &ThreadId,
            ) -> Result<NativeControlStateResponse, NativeControlCommandError> {
                Ok(NativeControlStateResponse {
                    schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
                    permissions: NativeOsPermissions {
                        accessibility: NativeAccessibilityPermissionState::Granted,
                    },
                    target: None,
                    control: NativeControlMode::Idle,
                })
            }
            async fn state(
                &self,
                _auth: &AuthContext,
                _thread_id: &ThreadId,
            ) -> Result<NativeControlStateResponse, NativeControlCommandError> {
                Ok(NativeControlStateResponse {
                    schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
                    permissions: NativeOsPermissions {
                        accessibility: NativeAccessibilityPermissionState::Required,
                    },
                    target: None,
                    control: NativeControlMode::Unavailable,
                })
            }
            async fn request_os_permission(
                &self,
                _auth: &AuthContext,
                _permission: NativeOsPermission,
            ) -> Result<NativeOsPermissionsResponse, NativeControlCommandError> {
                Ok(NativeOsPermissionsResponse {
                    schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
                    permissions: NativeOsPermissions {
                        accessibility: NativeAccessibilityPermissionState::Required,
                    },
                })
            }
            async fn facts(&self) -> NativeControlFact {
                NativeControlFact {
                    source: SourceFact::Present,
                    accessibility: PermissionFact::Denied,
                }
            }
            async fn list_targets(
                &self,
                _request: NativeListTargetsRequest,
            ) -> Result<Vec<NativeTargetSummary>, NativeToolErrorCode> {
                Ok(Vec::new())
            }
            async fn observe(
                &self,
                _request: NativeObserveRequest,
            ) -> Result<NativeObservation, NativeToolErrorCode> {
                Err(NativeToolErrorCode::NativeTargetNotGranted)
            }
            async fn resolve_action(
                &self,
                _request: NativeResolveActionRequest,
            ) -> Result<NativeResolvedAction, NativeToolErrorCode> {
                Err(NativeToolErrorCode::NativeTargetNotGranted)
            }
            async fn perform(&self, _request: NativePerformRequest) -> NativePerformOutcome {
                NativePerformOutcome {
                    commit_state: CommitState::NotCommitted,
                    code: Some(NativeToolErrorCode::NativeTargetNotGranted),
                    operation_id: None,
                    post_observation: None,
                }
            }
            async fn request_stop(&self, _run_id: &RunId) {}
        }

        let visible = ThreadId::new("550e8400-e29b-81d4-a716-446655440000");
        let invisible = ThreadId::new("550e8400-e29b-81d4-a716-446655440001");
        let service = OpenMyBotApplication::new(FakeChannelReader::empty())
            .with_threads(FakeThreads {
                visible: visible.clone(),
            })
            .with_native_computer(Arc::new(FakeNative));

        // Malformed candidateId rejected as 400 before port call.
        let (bad_cand, _) = capture(service.execute(
            auth_for("actor-1"),
            AppCommand::GrantNativeTarget {
                thread_id: visible.clone(),
                candidate_id: "not-valid".to_owned(),
            },
        ));
        assert_eq!(
            bad_cand,
            Err(AppError::MalformedPayload {
                field: "candidateId",
            })
        );

        // Invisible thread rejected as 404 before port call.
        let (hidden_state, _) = capture(service.execute(
            auth_for("actor-1"),
            AppCommand::GetNativeControlState {
                thread_id: invisible,
            },
        ));
        assert_eq!(hidden_state, Err(AppError::NotVisible));

        // Visible thread and non-thread commands succeed cleanly.
        let (candidates, _) =
            capture(service.execute(auth_for("actor-1"), AppCommand::ListNativeTargetCandidates));
        assert!(matches!(
            candidates,
            Ok(AppReply::NativeTargetCandidates(_))
        ));
        let (state, _) = capture(service.execute(
            auth_for("actor-1"),
            AppCommand::GetNativeControlState {
                thread_id: visible.clone(),
            },
        ));
        assert!(matches!(state, Ok(AppReply::NativeControlState(_))));
        let (granted, _) = capture(service.execute(
            auth_for("actor-1"),
            AppCommand::GrantNativeTarget {
                thread_id: visible.clone(),
                candidate_id: "nc-0123456789abcdef0123456789abcdef".to_owned(),
            },
        ));
        assert!(matches!(granted, Ok(AppReply::NativeControlState(_))));
        let (revoked, _) = capture(service.execute(
            auth_for("actor-1"),
            AppCommand::RevokeNativeTarget { thread_id: visible },
        ));
        assert!(matches!(revoked, Ok(AppReply::NativeControlState(_))));
        let (perms, _) = capture(service.execute(
            auth_for("actor-1"),
            AppCommand::RequestNativeOsPermission {
                permission: NativeOsPermission::Accessibility,
            },
        ));
        assert!(matches!(perms, Ok(AppReply::NativeOsPermissions(_))));
    }

    #[test]
    fn default_screen_port_returns_503_for_all_three_r487_commands_before_thread_lookup() {
        use openmybot_contracts::ids::{ComputerGeneration, ComputerId, TabId, ThreadId};
        use openmybot_contracts::screen::{
            ScreenControlAction, ScreenControlRequest, ScreenInputEvent, ScreenInputRequest,
            ScreenSessionTarget, ScreenViewerBindingRequest,
        };

        let service = OpenMyBotApplication::new(FakeChannelReader::empty());
        let target = ScreenSessionTarget {
            computer_id: ComputerId::new("comp-1"),
            computer_generation: ComputerGeneration::new(1),
            tab_id: TabId::new("tab-1"),
        };
        let binding = ScreenViewerBindingRequest::Server {
            origin: "https://example.invalid".to_owned(),
        };
        let cases = [
            (
                AppCommand::ControlScreenSession(ScreenControlRequest {
                    target: target.clone(),
                    action: ScreenControlAction::Take,
                    binding: binding.clone(),
                }),
                "control_screen_session",
            ),
            (
                AppCommand::ApplyScreenInput(
                    ScreenInputRequest::new(
                        target,
                        vec![ScreenInputEvent::Text {
                            text: "a".to_owned(),
                        }],
                        binding,
                    )
                    .expect("valid input"),
                ),
                "apply_screen_input",
            ),
            (
                AppCommand::GetThreadComputer {
                    // Deliberately non-UUID thread_id: default/Server port MUST still fail with
                    // 503 screen_sessions rather than 400 or 404.
                    thread_id: ThreadId::new("not-a-uuid"),
                },
                "get_thread_computer",
            ),
        ];

        for (command, expected_op) in cases {
            let (reply, span) = capture(service.execute(auth_for("actor-1"), command));
            assert_eq!(
                reply,
                Err(AppError::DependencyUnavailable {
                    dependency: "screen_sessions",
                })
            );
            assert_eq!(span.value_of("operation"), Some(expected_op));
        }
    }

    #[test]
    fn assembled_screen_port_maps_control_conflict_and_enforces_thread_visibility() {
        use crate::ports::{ThreadDirectory, ThreadDirectoryError};
        use crate::screen_sessions::{
            ScreenSessionAdministration, ScreenSessionAdministrationError,
        };
        use openmybot_contracts::ids::{
            ActorId, ComputerGeneration, ComputerId, DeploymentId, TabId, TenantId, ThreadId,
        };
        use openmybot_contracts::screen::{
            ScreenControlAction, ScreenControlMode, ScreenControlRequest, ScreenControlState,
            ScreenInputAccepted, ScreenInputEvent, ScreenInputRequest, ScreenSessionRequest,
            ScreenSessionTarget, ScreenSessionTicket, ScreenViewerBindingRequest,
            ThreadComputerView,
        };
        use std::sync::Arc;

        struct FakeThreads {
            visible: ThreadId,
        }
        #[async_trait]
        impl ThreadDirectory for FakeThreads {
            async fn mint_thread_id(
                &self,
                _deployment: &DeploymentId,
            ) -> Result<ThreadId, ThreadDirectoryError> {
                Ok(self.visible.clone())
            }
            async fn thread_known(
                &self,
                _deployment: &DeploymentId,
                _tenant: &TenantId,
                _actor: &ActorId,
                thread: &ThreadId,
            ) -> Result<bool, ThreadDirectoryError> {
                Ok(thread == &self.visible)
            }
        }

        struct FakeDesktopScreen;
        #[async_trait]
        impl ScreenSessionAdministration for FakeDesktopScreen {
            async fn issue(
                &self,
                _auth: &AuthContext,
                _request: ScreenSessionRequest,
            ) -> Result<ScreenSessionTicket, ScreenSessionAdministrationError> {
                Err(ScreenSessionAdministrationError::Unavailable)
            }
            async fn control(
                &self,
                _auth: &AuthContext,
                request: ScreenControlRequest,
            ) -> Result<ScreenControlState, ScreenSessionAdministrationError> {
                match request.action {
                    ScreenControlAction::Take => Ok(ScreenControlState {
                        control: ScreenControlMode::Human,
                    }),
                    ScreenControlAction::Release => {
                        Err(ScreenSessionAdministrationError::ControlConflict)
                    }
                    ScreenControlAction::Stop => Ok(ScreenControlState {
                        control: ScreenControlMode::None,
                    }),
                }
            }
            async fn apply_input(
                &self,
                _auth: &AuthContext,
                _request: ScreenInputRequest,
            ) -> Result<ScreenInputAccepted, ScreenSessionAdministrationError> {
                Ok(ScreenInputAccepted { accepted: true })
            }
            async fn thread_computer(
                &self,
                _auth: &AuthContext,
                _thread_id: &ThreadId,
            ) -> Result<ThreadComputerView, ScreenSessionAdministrationError> {
                Ok(ThreadComputerView {
                    target: None,
                    url: None,
                    title: None,
                    control: ScreenControlMode::None,
                })
            }
        }

        let visible = ThreadId::new("550e8400-e29b-81d4-a716-446655440000");
        let invisible = ThreadId::new("550e8400-e29b-81d4-a716-446655440001");
        let service = OpenMyBotApplication::new(FakeChannelReader::empty())
            .with_threads(FakeThreads {
                visible: visible.clone(),
            })
            .with_screen_sessions(Arc::new(FakeDesktopScreen));

        let target = ScreenSessionTarget {
            computer_id: ComputerId::new("comp-1"),
            computer_generation: ComputerGeneration::new(1),
            tab_id: TabId::new("tab-1"),
        };
        let binding = ScreenViewerBindingRequest::Desktop {
            origin: "wrokbot://localhost".to_owned(),
            window_label: "main".to_owned(),
            window_binding: 1,
        };

        let (take, _) = capture(service.execute(
            auth_for("actor-1"),
            AppCommand::ControlScreenSession(ScreenControlRequest {
                target: target.clone(),
                action: ScreenControlAction::Take,
                binding: binding.clone(),
            }),
        ));
        assert_eq!(
            take,
            Ok(AppReply::ScreenControl(ScreenControlState {
                control: ScreenControlMode::Human,
            }))
        );

        let (conflict, _) = capture(service.execute(
            auth_for("actor-1"),
            AppCommand::ControlScreenSession(ScreenControlRequest {
                target: target.clone(),
                action: ScreenControlAction::Release,
                binding: binding.clone(),
            }),
        ));
        assert_eq!(
            conflict,
            Err(AppError::RequestConflict {
                resource: "screen_control",
            })
        );

        let (input, _) = capture(
            service.execute(
                auth_for("actor-1"),
                AppCommand::ApplyScreenInput(
                    ScreenInputRequest::new(
                        target,
                        vec![ScreenInputEvent::Text {
                            text: "ok".to_owned(),
                        }],
                        binding,
                    )
                    .unwrap(),
                ),
            ),
        );
        assert_eq!(
            input,
            Ok(AppReply::ScreenInputAccepted(ScreenInputAccepted {
                accepted: true,
            }))
        );

        let (malformed_thread, _) = capture(service.execute(
            auth_for("actor-1"),
            AppCommand::GetThreadComputer {
                thread_id: ThreadId::new("not-a-uuid"),
            },
        ));
        assert_eq!(
            malformed_thread,
            Err(AppError::MalformedPayload { field: "thread_id" })
        );

        let (hidden_thread, _) = capture(service.execute(
            auth_for("actor-1"),
            AppCommand::GetThreadComputer {
                thread_id: invisible,
            },
        ));
        assert_eq!(hidden_thread, Err(AppError::NotVisible));

        let (visible_view, _) = capture(service.execute(
            auth_for("actor-1"),
            AppCommand::GetThreadComputer { thread_id: visible },
        ));
        assert_eq!(
            visible_view,
            Ok(AppReply::ThreadComputer(ThreadComputerView {
                target: None,
                url: None,
                title: None,
                control: ScreenControlMode::None,
            }))
        );
    }
}
