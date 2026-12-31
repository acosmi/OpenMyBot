//! PostgreSQL run/thread history → provider-neutral bounded context。

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use openmybot_application::{
    AgentContextError, AgentContextSource, AgentSamplingContext, ComponentAdministration,
    ComponentRuntimeScope, DisclosureInput, DisclosureOutput, DisclosureRunContext,
    MAX_PROVIDER_REASONING_BLOCKS_PER_SAMPLING, PassThroughDisclosurePolicy, ProviderMessage,
    ProviderMessageRole, ProviderRateCard, ProviderReasoningBlock, ProviderReasoningProtocol,
    ProviderReasoningSource, ProviderRequest, ProviderRoute, ProviderToolCall,
    ProviderToolDefinition, RemoteAguiAuthorization, RemoteAguiRoute, RunCostCap,
    RunExecutionLease, SandboxedComponentAdministration, ToolCandidate, ToolDisclosurePolicy,
    format_granted_system_guidance,
};
use openmybot_contracts::components::{
    compiled_component_manifest, compiled_component_parameter_schema,
};
use openmybot_contracts::ids::{ActorId, BotId, DeploymentId, TenantId};
use openmybot_contracts::thinking_effort::ThinkingEffort;
use openmybot_domain::remote_callback::{RemoteRunAssertionSigner, RemoteRunScope, RemoteToolSet};
use openmybot_domain::vault::{SecretKind, SecretPrincipal, ServiceId};
use serde_json::Value;

use crate::component_catalogue::PostgresComponentAdministration;
use crate::mcp_catalog::{
    GrantedMcpTool, McpCatalogError, PostgresMcpCatalog, VendorTransportKind,
};
use crate::sandboxed_components::PostgresSandboxedComponentAdministration;
use crate::vault::CredentialRecordVault;

// SPDX-License-Identifier: MIT
// Source: CopilotKit/openbot@891df72f1827454d8b353d108fe5dd2313b7e30d
// File: shared/bot-prompt.ts::PROVENANCE_GUIDANCE; modified into a Rust static string.
const PROVENANCE_GUIDANCE: &str = concat!(
    "Say where an answer came from. When you read it with one of your tools, cite what you read. ",
    "When you are answering from your own knowledge instead, say so in a line, and never dress that ",
    "up as something you looked up here.",
    "\n\n",
    "This matters most for the answers people act on: a threshold, a deadline, a filing obligation, a ",
    "figure, a rule you are presenting as this organisation's. Never state one of those as established ",
    "here without having read it somewhere you can name. Saying 'I have not checked this against your ",
    "own policy or the current regulation' costs you a sentence. Being confidently wrong about a ",
    "number somebody acts on costs them a great deal more.",
    "\n\n",
    "This is not an instruction to go looking. If nothing you can reach covers the question, answer as ",
    "well as you can and mark it plainly as unverified. Do not go hunting the open web for something ",
    "to cite, and do not keep retrying a page that is not giving you one: an unsourced answer that ",
    "says it is unsourced is honest, and a search that never ends is a Bot that never answers."
);

/// First provider slice refuses oversized history until provenance-aware compression lands。
pub const MAX_AGENT_CONTEXT_MESSAGES: i64 = 4096;
/// Bounded plaintext context bytes；JSON framing/tool schema still faces safe HTTP 8MiB cap。
pub const MAX_AGENT_CONTEXT_BYTES: usize = 6 * 1024 * 1024;
const CUSTOM_MODEL_V2_CONTEXT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Production PostgreSQL context source。
#[derive(Clone, Debug)]
pub struct PostgresAgentContextSource {
    pool: crate::db::pool::DatabasePool,
    deployment: DeploymentId,
    tenant: TenantId,
    extensions: openmybot_application::ProviderExtensions,
    max_output_tokens: Option<u32>,
    package_rate_card: Option<ProviderRateCard>,
    managed_rate_card: Option<ProviderRateCard>,
    tools: Vec<ProviderToolDefinition>,
    disclosure_policy: std::sync::Arc<dyn ToolDisclosurePolicy>,
    remote_assertions: Option<std::sync::Arc<RemoteRunAssertionSigner>>,
    mcp_catalog: Option<std::sync::Arc<PostgresMcpCatalog>>,
    components: Option<std::sync::Arc<PostgresComponentAdministration>>,
    sandboxed_components: Option<std::sync::Arc<PostgresSandboxedComponentAdministration>>,
    agent_credential_vault: Option<CredentialRecordVault>,
    model_dataset_binding:
        Option<std::sync::Arc<crate::model_dataset::PostgresModelDatasetBinding>>,
}

impl PostgresAgentContextSource {
    /// Construct a bounded context source; first-party tools may be attached with [`Self::with_tools`].
    pub fn new(
        pool: crate::db::pool::DatabasePool,
        deployment: DeploymentId,
        tenant: TenantId,
        max_output_tokens: Option<u32>,
    ) -> Result<Self, AgentContextError> {
        if max_output_tokens == Some(0) {
            return Err(AgentContextError::Corrupt {
                field: "max_output_tokens",
            });
        }
        Ok(Self {
            pool,
            deployment,
            tenant,
            extensions: Default::default(),
            max_output_tokens,
            package_rate_card: None,
            managed_rate_card: None,
            tools: Vec::new(),
            disclosure_policy: std::sync::Arc::new(PassThroughDisclosurePolicy),
            remote_assertions: None,
            mcp_catalog: None,
            components: None,
            sandboxed_components: None,
            agent_credential_vault: None,
            model_dataset_binding: None,
        })
    }

    /// Use the immutable registration shared with this assembly's provider router.
    #[must_use]
    pub fn with_extensions(
        mut self,
        extensions: openmybot_application::ProviderExtensions,
    ) -> Self {
        self.extensions = extensions;
        self
    }

    /// Attach host-validated package and managed provider rate snapshots.
    #[must_use]
    pub fn with_rate_cards(
        mut self,
        package: Option<ProviderRateCard>,
        managed: Option<ProviderRateCard>,
    ) -> Self {
        self.package_rate_card = package;
        self.managed_rate_card = managed;
        self
    }

    /// Attach the first-party catalog projected to model-visible JSON Schema.
    #[must_use]
    pub fn with_tools(mut self, tools: Vec<ProviderToolDefinition>) -> Self {
        self.tools = tools;
        self
    }

    /// Override the built-in tool disclosure policy (defaults to [`PassThroughDisclosurePolicy`]).
    #[must_use]
    pub fn with_tool_disclosure_policy(
        mut self,
        policy: std::sync::Arc<dyn ToolDisclosurePolicy>,
    ) -> Self {
        self.disclosure_policy = policy;
        self
    }

    /// Attach the deployment run-assertion signer. A remote route without it fails closed.
    #[must_use]
    pub fn with_remote_assertions(
        mut self,
        signer: std::sync::Arc<RemoteRunAssertionSigner>,
    ) -> Self {
        self.remote_assertions = Some(signer);
        self
    }

    /// Attach the authoritative per-Bot MCP grant/catalog projection.
    #[must_use]
    pub fn with_mcp_catalog(mut self, catalog: std::sync::Arc<PostgresMcpCatalog>) -> Self {
        self.mcp_catalog = Some(catalog);
        self
    }

    /// Attach the same compiled-component authority used by HTTP/Tauri call-time checks.
    #[must_use]
    pub fn with_components(
        mut self,
        components: std::sync::Arc<PostgresComponentAdministration>,
    ) -> Self {
        self.components = Some(components);
        self
    }

    /// Attach published sandbox source/grants used for dynamic provider definitions.
    #[must_use]
    pub fn with_sandboxed_components(
        mut self,
        components: std::sync::Arc<PostgresSandboxedComponentAdministration>,
    ) -> Self {
        self.sandboxed_components = Some(components);
        self
    }

    /// Attach the same tenant Vault used by Agent lifecycle credential writes.
    #[must_use]
    pub fn with_agent_credential_vault(mut self, vault: CredentialRecordVault) -> Self {
        self.agent_credential_vault = Some(vault);
        self
    }

    /// Configure the same original-Pool dataset producer once; enrollment is a host step.
    pub fn with_model_dataset_binding(
        mut self,
        binding: std::sync::Arc<crate::model_dataset::PostgresModelDatasetBinding>,
    ) -> Result<Self, AgentContextError> {
        if self.model_dataset_binding.is_some()
            || !binding.matches_pool_scope(&self.pool, &self.deployment, &self.tenant)
        {
            return Err(AgentContextError::Corrupt {
                field: "model_dataset_binding",
            });
        }
        self.model_dataset_binding = Some(binding);
        Ok(self)
    }
}

impl PostgresAgentContextSource {
    // The unconfigured constructor retains its full legacy load and its old budget behavior.
    async fn load_configured(
        &self,
        lease: &RunExecutionLease,
        sampling: AgentSamplingContext<'_>,
    ) -> Result<ProviderRequest, AgentContextError> {
        let deadline = std::time::Instant::now() + CUSTOM_MODEL_V2_CONTEXT_TIMEOUT;
        let binding = self
            .model_dataset_binding
            .as_ref()
            .ok_or(AgentContextError::Unavailable)?;
        if !binding.matches_pool_scope(&self.pool, &self.deployment, &self.tenant) {
            return Err(AgentContextError::Corrupt {
                field: "model_dataset_binding",
            });
        }
        let kind = tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            self.classify_on_original_read_only(lease, deadline),
        )
        .await
        .map_err(|_| AgentContextError::Unavailable)??;
        match kind {
            crate::model_runtime::StoredSelectionKind::None
            | crate::model_runtime::StoredSelectionKind::Legacy => {
                // This new preliminary stage affects configured hosts only. The complete
                // legacy load follows and is not truncated to the v2 five-second budget.
                self.load_legacy(lease, sampling).await
            }
            crate::model_runtime::StoredSelectionKind::V2 => tokio::time::timeout_at(
                tokio::time::Instant::from_std(deadline),
                self.load_v2(lease, binding, deadline, sampling),
            )
            .await
            .map_err(|_| AgentContextError::Unavailable)?,
        }
    }

    async fn classify_on_original_read_only(
        &self,
        lease: &RunExecutionLease,
        deadline: std::time::Instant,
    ) -> Result<crate::model_runtime::StoredSelectionKind, AgentContextError> {
        let mut client = self
            .pool
            .get_guarded(deadline)
            .await
            .map_err(|_| AgentContextError::Unavailable)?;
        let transaction = client
            .begin_read_committed_read_only()
            .await
            .map_err(map_context_transaction)?;
        let remaining = deadline
            .saturating_duration_since(std::time::Instant::now())
            .as_millis()
            .max(1)
            .to_string();
        let result=async {
            transaction.as_transaction().query_one(
                "SELECT set_config('statement_timeout',$1,true),set_config('lock_timeout',$1,true)",&[&remaining])
                .await.map_err(|_|AgentContextError::Unavailable)?;
            crate::model_runtime::classify_selection_storage(transaction.as_transaction(),
                &self.deployment,&self.tenant,lease).await
        }.await;
        let ended = transaction.rollback().await;
        // The first checkout must be physically released before selecting a second one.
        drop(client);
        match result {
            Err(error) => {
                if let Err(end) = ended {
                    tracing::warn!(state=?end,"custom model classification rejected with unproved closure");
                }
                Err(error)
            }
            Ok(kind) => {
                ended.map_err(map_context_transaction)?;
                if std::time::Instant::now() >= deadline {
                    return Err(AgentContextError::Unavailable);
                }
                Ok(kind)
            }
        }
    }

    async fn load_v2(
        &self,
        lease: &RunExecutionLease,
        binding: &crate::model_dataset::PostgresModelDatasetBinding,
        deadline: std::time::Instant,
        sampling: AgentSamplingContext<'_>,
    ) -> Result<ProviderRequest, AgentContextError> {
        let selection = {
            let mut checkout = binding
                .checkout(deadline)
                .await
                .map_err(map_context_dataset)?;
            let transaction = checkout
                .begin_read_committed()
                .await
                .map_err(map_context_transaction)?;
            let remaining = deadline
                .saturating_duration_since(std::time::Instant::now())
                .as_millis()
                .max(1)
                .to_string();
            let result=async {
                // This authoritative projection performs no business writes. D03 retains
                // the original RW guard so dataset/canary SHARE locks remain legitimate.
                transaction.as_transaction().query_one(
                    "SELECT set_config('statement_timeout',$1,true),set_config('lock_timeout',$1,true)",&[&remaining])
                    .await.map_err(|_|AgentContextError::Unavailable)?;
                crate::model_runtime::load_v2_for_context(&transaction,&self.deployment,&self.tenant,lease).await
            }.await;
            let ended = transaction.rollback().await;
            drop(checkout);
            match result {
                Err(error) => {
                    if let Err(end) = ended {
                        tracing::warn!(state=?end,"custom model projection rejected with unproved closure");
                    }
                    return Err(error);
                }
                Ok(value) => {
                    ended.map_err(map_context_transaction)?;
                    if std::time::Instant::now() >= deadline {
                        return Err(AgentContextError::Unavailable);
                    }
                    value
                }
            }
        };
        // Neither earlier checkout is retained. Common metadata/history is nonauthorizing
        // and has only the remainder of the same original deadline.
        let client = self
            .pool
            .get()
            .await
            .map_err(|_| AgentContextError::Unavailable)?;
        let mut connection = V2ContextProjectionConnection {
            client: Some(client),
            clean: false,
            deadline,
        };
        let result = self
            .load_common(
                lease,
                connection
                    .client
                    .as_ref()
                    .expect("owned context projection"),
                Some(selection),
                sampling,
            )
            .await;
        connection.clean = true;
        if std::time::Instant::now() >= deadline {
            return Err(AgentContextError::Unavailable);
        }
        result
    }

    async fn load_legacy(
        &self,
        lease: &RunExecutionLease,
        sampling: AgentSamplingContext<'_>,
    ) -> Result<ProviderRequest, AgentContextError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|_| AgentContextError::Unavailable)?;
        // This check projects a binding only. It takes no authority row locks; the real
        // custom start rechecks in its own bounded, cancellation-safe transaction.
        let selection = crate::model_runtime::load_selection_for_context(
            &client,
            &self.deployment,
            &self.tenant,
            lease,
        )
        .await?;
        self.load_common(
            lease,
            &client,
            selection.map(crate::model_runtime::ContextModelRoute::Custom),
            sampling,
        )
        .await
    }

    async fn load_common(
        &self,
        lease: &RunExecutionLease,
        client: &tokio_postgres::Client,
        selection: Option<crate::model_runtime::ContextModelRoute>,
        sampling: AgentSamplingContext<'_>,
    ) -> Result<ProviderRequest, AgentContextError> {
        let has_custom_selection = selection.is_some();
        let visible = client
            .query_opt(
                "SELECT a.type::text AS agent_type,a.name,a.configuration,p.title,p.role_description, \
                        p.owner_user_id,r.budget_cost_currency,r.budget_max_cost_micro_units, \
                        EXISTS(SELECT 1 FROM public.user_roles ur \
                                WHERE ur.user_id=$4 AND ur.role='admin') AS actor_admin, \
                        floor(extract(epoch FROM clock_timestamp())*1000)::bigint \
                          AS assertion_issued_at_millis \
                   FROM public.runs r \
                   JOIN public.threads t ON t.thread_id=r.thread_id \
                   JOIN public.agents a ON a.id=r.bot_id \
                   LEFT JOIN public.deployment_packages dp ON dp.id=a.package_id \
                   JOIN public.agent_profiles p ON p.agent_id=a.id \
                   WHERE r.run_id=$1 AND r.thread_id=$2 AND r.bot_id=$3 AND r.actor_id=$4 \
                     AND r.fencing_token=$5 AND r.status='running' \
                     AND t.deployment_id=$6 AND t.tenant_id=$7 \
                     AND NOT EXISTS(SELECT 1 FROM openbot_internal.thread_history_heads h \
                                     WHERE h.deployment_id=t.deployment_id \
                                       AND h.tenant_id=t.tenant_id \
                                       AND h.thread_id=t.thread_id AND h.phase='closed') \
                     AND (a.package_id IS NULL OR dp.tenant_id=$7) \
                     AND t.status='active' AND ($8::boolean OR EXISTS( \
                       SELECT 1 FROM public.thread_memberships tm WHERE tm.thread_id=t.thread_id AND tm.user_id=$4)) \
                     AND (NOT $8::boolean OR a.type='built_in') \
                     AND a.type IN ('built_in','remote_ag_ui') \
                     AND p.deleted_at IS NULL \
                     AND (p.visibility='public' OR p.owner_user_id=$4 OR EXISTS( \
                           SELECT 1 FROM public.user_roles access_role \
                            WHERE access_role.user_id=$4 AND access_role.role='admin'))",
                &[
                    &lease.run_id().as_str(),
                    &lease.thread_id().as_str(),
                    &lease.bot_id().as_str(),
                    &lease.actor_id().as_str(),
                    &lease.fencing().get(),
                    &self.deployment.as_str(),
                    &self.tenant.as_str(),
                    &has_custom_selection,
                ],
            )
            .await
            .map_err(|_| AgentContextError::Unavailable)?
            .ok_or(AgentContextError::Stale)?;
        let configuration: Value =
            visible
                .try_get("configuration")
                .map_err(|_| AgentContextError::Corrupt {
                    field: "agent_configuration",
                })?;
        let agent_type: String =
            visible
                .try_get("agent_type")
                .map_err(|_| AgentContextError::Corrupt {
                    field: "agent_type",
                })?;
        let granted_mcp = match &self.mcp_catalog {
            Some(catalog) => catalog
                .granted_tools_on_client(client, lease.bot_id(), lease.actor_id())
                .await
                .map_err(map_mcp_catalog_error)?,
            None => Vec::new(),
        };
        let actor_admin: bool =
            visible
                .try_get("actor_admin")
                .map_err(|_| AgentContextError::Corrupt {
                    field: "actor_admin",
                })?;
        let component_tools = match &self.components {
            Some(components) => {
                let renderer_names = compiled_component_manifest()
                    .into_iter()
                    .map(|entry| entry.name)
                    .collect::<Vec<_>>();
                let granted = components
                    .list_components_for_agent(
                        &ComponentRuntimeScope {
                            tenant: self.tenant.clone(),
                            actor: lease.actor_id().clone(),
                            admin: actor_admin,
                            agent_id: lease.bot_id().clone(),
                        },
                        &renderer_names,
                    )
                    .await
                    .map_err(map_component_error)?;
                granted
                    .components
                    .into_iter()
                    .map(|component| {
                        let input_schema = compiled_component_parameter_schema(&component.name)
                            .ok_or(AgentContextError::Corrupt {
                                field: "component_schema",
                            })?;
                        Ok(ProviderToolDefinition {
                            name: component.name,
                            description: component.description,
                            input_schema,
                        })
                    })
                    .collect::<Result<Vec<_>, AgentContextError>>()?
            }
            None => Vec::new(),
        };
        let sandboxed_component_tools = match &self.sandboxed_components {
            Some(components) => components
                .list_sandboxed_components_for_agent(&ComponentRuntimeScope {
                    tenant: self.tenant.clone(),
                    actor: lease.actor_id().clone(),
                    admin: actor_admin,
                    agent_id: lease.bot_id().clone(),
                })
                .await
                .map_err(map_sandboxed_component_error)?
                .components
                .into_iter()
                .map(|component| ProviderToolDefinition {
                    name: component.name,
                    description: component.description,
                    input_schema: component.argument_schema,
                })
                .collect::<Vec<_>>(),
            None => Vec::new(),
        };
        let database_now_millis: i64 =
            visible.try_get("assertion_issued_at_millis").map_err(|_| {
                AgentContextError::Corrupt {
                    field: "database_now_millis",
                }
            })?;
        let cost_cap = match (
            visible
                .try_get::<_, Option<String>>("budget_cost_currency")
                .map_err(|_| AgentContextError::Corrupt {
                    field: "budget_cost_currency",
                })?,
            visible
                .try_get::<_, Option<i64>>("budget_max_cost_micro_units")
                .map_err(|_| AgentContextError::Corrupt {
                    field: "budget_max_cost_micro_units",
                })?,
        ) {
            (None, None) => None,
            (Some(currency), Some(amount)) => Some(
                RunCostCap::new(
                    currency,
                    u64::try_from(amount).map_err(|_| AgentContextError::Corrupt {
                        field: "budget_max_cost_micro_units",
                    })?,
                )
                .map_err(|_| AgentContextError::Corrupt {
                    field: "run_cost_budget",
                })?,
            ),
            _ => {
                return Err(AgentContextError::Corrupt {
                    field: "run_cost_budget_shape",
                });
            }
        };
        let builtin_tool_count = self.tools.len();
        let component_tool_count = component_tools.len();
        let sandboxed_tool_count = sandboxed_component_tools.len();
        let mcp_tool_count = granted_mcp.len();
        enum PreparedSurface {
            BuiltIn {
                base_standing_prompt: String,
                full_granted_standing_prompt: String,
                candidates: Vec<ToolCandidate>,
            },
            RemoteAgUi {
                standing_prompt: String,
                tools: Vec<ProviderToolDefinition>,
            },
        }
        let (route, surface, max_output_tokens, rate_card) = match agent_type.as_str() {
            "built_in" => {
                let candidates = build_builtin_tool_candidates(
                    &self.tools,
                    component_tools,
                    sandboxed_component_tools,
                    &granted_mcp,
                );
                let route = match &selection {
                    Some(crate::model_runtime::ContextModelRoute::Custom(binding)) => {
                        ProviderRoute::CustomModel(binding.clone())
                    }
                    Some(crate::model_runtime::ContextModelRoute::SdkGateway(binding)) => {
                        ProviderRoute::SdkGatewayModel(binding.clone())
                    }
                    Some(crate::model_runtime::ContextModelRoute::AccountBridge(binding)) => {
                        ProviderRoute::AccountBridgeModel(binding.clone())
                    }
                    None => {
                        let route = provider_route(&configuration)?;
                        if let ProviderRoute::Extension(key) = &route
                            && self.extensions.get(key).is_none()
                        {
                            return Err(AgentContextError::Unavailable);
                        }
                        route
                    }
                };
                let rate_card = match &route {
                    ProviderRoute::PackageOpenAi => self.package_rate_card.clone(),
                    ProviderRoute::Managed => self.managed_rate_card.clone(),
                    ProviderRoute::RemoteAgUi(_)
                    | ProviderRoute::CustomModel(_)
                    | ProviderRoute::SdkGatewayModel(_)
                    | ProviderRoute::AccountBridgeModel(_)
                    | ProviderRoute::Extension(_) => None,
                };
                let base_standing_prompt = standing_prompt(&configuration)?;
                let full_granted_standing_prompt =
                    append_granted_tool_guidance(base_standing_prompt.clone(), &granted_mcp);
                (
                    route,
                    PreparedSurface::BuiltIn {
                        base_standing_prompt,
                        full_granted_standing_prompt,
                        candidates,
                    },
                    self.max_output_tokens,
                    rate_card,
                )
            }
            "remote_ag_ui" => {
                let endpoint = configuration
                    .as_object()
                    .and_then(|value| value.get("endpoint"))
                    .and_then(Value::as_str)
                    .filter(|value| !value.trim().is_empty())
                    .ok_or(AgentContextError::Corrupt {
                        field: "remote_endpoint",
                    })?
                    .trim()
                    .to_owned();
                let name: String =
                    visible
                        .try_get("name")
                        .map_err(|_| AgentContextError::Corrupt {
                            field: "agent_name",
                        })?;
                let title: String =
                    visible
                        .try_get("title")
                        .map_err(|_| AgentContextError::Corrupt {
                            field: "agent_title",
                        })?;
                let role_description: String =
                    visible.try_get("role_description").map_err(|_| {
                        AgentContextError::Corrupt {
                            field: "role_description",
                        }
                    })?;
                let remote_tools =
                    RemoteToolSet::new(granted_mcp.iter().map(|tool| tool.model_name.clone()))
                        .map_err(|_| AgentContextError::Corrupt {
                            field: "remote_tool_set",
                        })?;
                let assertion = self
                    .remote_assertions
                    .as_ref()
                    .ok_or(AgentContextError::Unavailable)?
                    .mint(
                        RemoteRunScope {
                            deployment: self.deployment.clone(),
                            tenant: self.tenant.clone(),
                            bot: lease.bot_id().clone(),
                            actor: lease.actor_id().clone(),
                            run: lease.run_id().clone(),
                        },
                        &remote_tools,
                        database_now_millis,
                    )
                    .map_err(|_| AgentContextError::Corrupt {
                        field: "remote_run_assertion",
                    })?;
                let authorization = load_remote_authorization(
                    client,
                    &configuration,
                    lease.bot_id(),
                    visible
                        .try_get::<_, Option<String>>("owner_user_id")
                        .map_err(|_| AgentContextError::Corrupt {
                            field: "owner_user_id",
                        })?
                        .as_deref(),
                    self.agent_credential_vault.as_ref(),
                )
                .await?;
                let mut route = RemoteAguiRoute::new(
                    endpoint,
                    lease.thread_id().as_str().to_owned(),
                    lease.run_id().as_str().to_owned(),
                    lease.bot_id().as_str().to_owned(),
                    Some(assertion),
                )?;
                if let Some(authorization) = authorization {
                    route = route.with_authorization(authorization);
                }
                (
                    ProviderRoute::RemoteAgUi(route),
                    PreparedSurface::RemoteAgUi {
                        standing_prompt: append_granted_tool_guidance(
                            remote_standing_prompt(&name, &title, &role_description)?,
                            &granted_mcp,
                        ),
                        tools: component_tools
                            .into_iter()
                            .chain(sandboxed_component_tools)
                            .chain(granted_mcp.iter().map(|tool| tool.provider_definition()))
                            .collect(),
                    },
                    None,
                    None,
                )
            }
            _ => {
                return Err(AgentContextError::Corrupt {
                    field: "agent_type",
                });
            }
        };
        if rate_card.as_ref().is_some_and(|rate| {
            rate.observed_at().unix_timestamp_nanos()
                >= i128::from(database_now_millis)
                    .saturating_add(1)
                    .saturating_mul(1_000_000)
        }) {
            return Err(AgentContextError::Corrupt {
                field: "provider_rate_observed_at",
            });
        }
        let count: i64 = client
            .query_one(
                "SELECT count(*)::bigint FROM public.messages WHERE thread_id=$1",
                &[&lease.thread_id().as_str()],
            )
            .await
            .map_err(|_| AgentContextError::Unavailable)?
            .try_get(0)
            .map_err(|_| AgentContextError::Corrupt {
                field: "message_count",
            })?;
        if count <= 0 || count > MAX_AGENT_CONTEXT_MESSAGES {
            return Err(if count > MAX_AGENT_CONTEXT_MESSAGES {
                AgentContextError::TooLarge
            } else {
                AgentContextError::Corrupt {
                    field: "message_count",
                }
            });
        }
        let thinking_effort = match client
            .query_opt(
                "SELECT deployment_id,tenant_id,thinking_effort \
                 FROM openbot_internal.run_thinking_efforts WHERE run_id=$1",
                &[&lease.run_id().as_str()],
            )
            .await
            .map_err(|_| AgentContextError::Unavailable)?
        {
            None => None,
            Some(row) => {
                let dep: String =
                    row.try_get("deployment_id")
                        .map_err(|_| AgentContextError::Corrupt {
                            field: "run_thinking_effort",
                        })?;
                let ten: String =
                    row.try_get("tenant_id")
                        .map_err(|_| AgentContextError::Corrupt {
                            field: "run_thinking_effort",
                        })?;
                let raw: String =
                    row.try_get("thinking_effort")
                        .map_err(|_| AgentContextError::Corrupt {
                            field: "run_thinking_effort",
                        })?;
                if dep != self.deployment.as_str() || ten != self.tenant.as_str() {
                    return Err(AgentContextError::Corrupt {
                        field: "run_thinking_effort",
                    });
                }
                Some(
                    ThinkingEffort::parse(&raw).ok_or(AgentContextError::Corrupt {
                        field: "run_thinking_effort",
                    })?,
                )
            }
        };
        let reasoning_rows = client
            .query(
                "SELECT deployment_id,tenant_id,sampling_index,block_order,provider_protocol, \
                        model_id,block_kind,thinking_text,signature_or_data \
                 FROM openbot_internal.run_sampling_reasoning_blocks \
                 WHERE run_id=$1 ORDER BY sampling_index,block_order",
                &[&lease.run_id().as_str()],
            )
            .await
            .map_err(|_| AgentContextError::Unavailable)?;
        let mut reasoning_by_sampling: BTreeMap<
            u32,
            Vec<(ProviderReasoningSource, ProviderReasoningBlock)>,
        > = BTreeMap::new();
        for row in reasoning_rows {
            let dep: String =
                row.try_get("deployment_id")
                    .map_err(|_| AgentContextError::Corrupt {
                        field: "sampling_reasoning_blocks",
                    })?;
            let ten: String = row
                .try_get("tenant_id")
                .map_err(|_| AgentContextError::Corrupt {
                    field: "sampling_reasoning_blocks",
                })?;
            let s_idx_raw: i32 =
                row.try_get("sampling_index")
                    .map_err(|_| AgentContextError::Corrupt {
                        field: "sampling_reasoning_blocks",
                    })?;
            let order_raw: i32 =
                row.try_get("block_order")
                    .map_err(|_| AgentContextError::Corrupt {
                        field: "sampling_reasoning_blocks",
                    })?;
            let proto_raw: String =
                row.try_get("provider_protocol")
                    .map_err(|_| AgentContextError::Corrupt {
                        field: "sampling_reasoning_blocks",
                    })?;
            let model_id: String =
                row.try_get("model_id")
                    .map_err(|_| AgentContextError::Corrupt {
                        field: "sampling_reasoning_blocks",
                    })?;
            let kind: String =
                row.try_get("block_kind")
                    .map_err(|_| AgentContextError::Corrupt {
                        field: "sampling_reasoning_blocks",
                    })?;
            let thinking_text: Option<String> =
                row.try_get("thinking_text")
                    .map_err(|_| AgentContextError::Corrupt {
                        field: "sampling_reasoning_blocks",
                    })?;
            let sig_or_data: String =
                row.try_get("signature_or_data")
                    .map_err(|_| AgentContextError::Corrupt {
                        field: "sampling_reasoning_blocks",
                    })?;
            let s_idx = u32::try_from(s_idx_raw).map_err(|_| AgentContextError::Corrupt {
                field: "sampling_reasoning_blocks",
            })?;
            let order = usize::try_from(order_raw).map_err(|_| AgentContextError::Corrupt {
                field: "sampling_reasoning_blocks",
            })?;
            if dep != self.deployment.as_str() || ten != self.tenant.as_str() {
                return Err(AgentContextError::Corrupt {
                    field: "sampling_reasoning_blocks",
                });
            }
            let protocol =
                ProviderReasoningProtocol::parse(&proto_raw).ok_or(AgentContextError::Corrupt {
                    field: "sampling_reasoning_blocks",
                })?;
            let source = ProviderReasoningSource::new(protocol, model_id).ok_or(
                AgentContextError::Corrupt {
                    field: "sampling_reasoning_blocks",
                },
            )?;
            let block = match (kind.as_str(), thinking_text) {
                ("thinking", Some(thinking)) => {
                    if openmybot_domain::content_governance::reasoning_plaintext_contains_secret(
                        &thinking,
                    ) {
                        return Err(AgentContextError::Corrupt {
                            field: "sampling_reasoning_blocks",
                        });
                    }
                    ProviderReasoningBlock::thinking(thinking, sig_or_data)
                }
                ("redacted_thinking", None) => {
                    ProviderReasoningBlock::redacted_thinking(sig_or_data)
                }
                _ => None,
            }
            .ok_or(AgentContextError::Corrupt {
                field: "sampling_reasoning_blocks",
            })?;
            let entry = reasoning_by_sampling.entry(s_idx).or_default();
            if entry.len() != order
                || entry.len() >= MAX_PROVIDER_REASONING_BLOCKS_PER_SAMPLING
                || entry
                    .first()
                    .is_some_and(|(first_src, _)| first_src != &source)
            {
                return Err(AgentContextError::Corrupt {
                    field: "sampling_reasoning_blocks",
                });
            }
            entry.push((source, block));
        }
        let rows = client
            .query(
                "SELECT role,content,run_id FROM public.messages WHERE thread_id=$1 ORDER BY seq",
                &[&lease.thread_id().as_str()],
            )
            .await
            .map_err(|_| AgentContextError::Unavailable)?;
        // A close that committed after the admission statement above must not hand out a
        // request built from this read. A missing head is open; a failed check is never open.
        // The window after this check, up to the provider send, belongs to the in-flight drain.
        if crate::thread_history_writer::history_closed_for_read(
            client,
            &self.deployment,
            &self.tenant,
            lease.thread_id(),
        )
        .await
        .map_err(|error| {
            tracing::warn!(error = %error, "agent context history closure check failed");
            AgentContextError::Unavailable
        })? {
            return Err(AgentContextError::Stale);
        }
        struct PendingSamplingGroup {
            sampling_index: u32,
            assistant: ProviderMessage,
            tools: Vec<ProviderMessage>,
        }
        fn flush_sampling_group(
            open: &mut Option<PendingSamplingGroup>,
            out: &mut Vec<ProviderMessage>,
        ) {
            if let Some(group) = open.take() {
                out.push(group.assistant);
                out.extend(group.tools);
            }
        }
        let mut history_messages = Vec::with_capacity(rows.len());
        let mut history_bytes = 0_usize;
        let mut pending_tool_calls = BTreeMap::<String, String>::new();
        let mut last_current_sampling: Option<u32> = None;
        let mut open_group: Option<PendingSamplingGroup> = None;
        for row in rows {
            let role: String = row
                .try_get("role")
                .map_err(|_| AgentContextError::Corrupt { field: "role" })?;
            let content: Value = row
                .try_get("content")
                .map_err(|_| AgentContextError::Corrupt { field: "content" })?;
            let row_run_id: Option<String> = row
                .try_get("run_id")
                .map_err(|_| AgentContextError::Corrupt { field: "run_id" })?;
            let is_current_run = row_run_id.as_deref() == Some(lease.run_id().as_str());
            let text = text_content(&content).ok_or(AgentContextError::Corrupt {
                field: "message_content",
            })?;
            // The standing prompt is always sent as the leading system message, so a stored
            // system row equal to it is a second copy. Built-in prompts are compared in both
            // forms, with and without granted-tool guidance: the guidance follows the grants
            // in force at load time, so a row stored before a grant was added equals only
            // the base form.
            let matches_standing_baseline = match &surface {
                PreparedSurface::BuiltIn {
                    base_standing_prompt,
                    full_granted_standing_prompt,
                    ..
                } => text == *full_granted_standing_prompt || text == *base_standing_prompt,
                PreparedSurface::RemoteAgUi {
                    standing_prompt, ..
                } => text == *standing_prompt,
            };
            if role == "system"
                && matches_standing_baseline
                && content.get("selectedSkillSlug").is_none()
            {
                continue;
            }
            let tool_calls = if role == "assistant" {
                if !pending_tool_calls.is_empty() {
                    return Err(AgentContextError::Corrupt {
                        field: "unfinished_tool_pair",
                    });
                }
                provider_tool_calls(&content)?
            } else {
                if content.get("toolCalls").is_some() {
                    return Err(AgentContextError::Corrupt {
                        field: "tool_calls_role",
                    });
                }
                Vec::new()
            };
            let sampling_index = match content.get("samplingIndex") {
                None => None,
                Some(raw) => {
                    if role != "assistant" || tool_calls.is_empty() {
                        return Err(AgentContextError::Corrupt {
                            field: "sampling_index",
                        });
                    }
                    let value = raw.as_u64().and_then(|n| u32::try_from(n).ok()).ok_or(
                        AgentContextError::Corrupt {
                            field: "sampling_index",
                        },
                    )?;
                    Some(value)
                }
            };
            let tool_call_id = if role == "tool" {
                Some(required_content_string(&content, "toolCallId")?)
            } else {
                None
            };
            let tool_name = if role == "tool" {
                Some(required_content_string(&content, "toolName")?)
            } else {
                None
            };
            if role == "assistant" {
                for call in &tool_calls {
                    if pending_tool_calls
                        .insert(call.call_id.clone(), call.name.clone())
                        .is_some()
                    {
                        return Err(AgentContextError::Corrupt {
                            field: "duplicate_tool_call_id",
                        });
                    }
                }
            } else if role == "tool" {
                let (Some(call_id), Some(name)) = (tool_call_id.as_deref(), tool_name.as_deref())
                else {
                    return Err(AgentContextError::Corrupt {
                        field: "tool_pair_binding",
                    });
                };
                if pending_tool_calls.remove(call_id).as_deref() != Some(name) {
                    return Err(AgentContextError::Corrupt {
                        field: "tool_pair_binding",
                    });
                }
            } else if !pending_tool_calls.is_empty() {
                return Err(AgentContextError::Corrupt {
                    field: "unfinished_tool_pair",
                });
            }
            let tool_bytes = tool_calls.iter().try_fold(0_usize, |total, call| {
                serde_json::to_vec(&call.arguments)
                    .ok()
                    .and_then(|arguments| {
                        total
                            .checked_add(call.call_id.len())?
                            .checked_add(call.name.len())?
                            .checked_add(arguments.len())
                    })
                    .ok_or(AgentContextError::TooLarge)
            })?;
            let result_pair_bytes = tool_call_id
                .as_ref()
                .zip(tool_name.as_ref())
                .map_or(0, |(call_id, name)| {
                    call_id.len().saturating_add(name.len())
                });
            history_bytes = history_bytes
                .checked_add(text.len())
                .and_then(|value| value.checked_add(tool_bytes))
                .and_then(|value| value.checked_add(result_pair_bytes))
                .ok_or(AgentContextError::TooLarge)?;
            if history_bytes > MAX_AGENT_CONTEXT_BYTES {
                return Err(AgentContextError::TooLarge);
            }
            let role_enum = match role.as_str() {
                "user" => ProviderMessageRole::User,
                "assistant" => ProviderMessageRole::Assistant,
                "system" | "summary" => ProviderMessageRole::System,
                "tool" => ProviderMessageRole::Tool,
                _ => return Err(AgentContextError::Corrupt { field: "role" }),
            };
            if role == "assistant"
                && is_current_run
                && !tool_calls.is_empty()
                && let Some(s_idx) = sampling_index
            {
                if let Some(group) = open_group.as_mut()
                    && group.sampling_index == s_idx
                {
                    if !text.is_empty() {
                        return Err(AgentContextError::Corrupt {
                            field: "parallel_tool_text",
                        });
                    }
                    group.assistant.tool_calls.extend(tool_calls);
                    continue;
                }
                if last_current_sampling.is_some_and(|prev| s_idx <= prev) {
                    return Err(AgentContextError::Corrupt {
                        field: "sampling_index",
                    });
                }
                flush_sampling_group(&mut open_group, &mut history_messages);
                let reasoning_blocks = reasoning_by_sampling.remove(&s_idx).unwrap_or_default();
                let reasoning_bytes =
                    reasoning_blocks.iter().try_fold(0_usize, |total, (_, b)| {
                        total
                            .checked_add(b.encoded_bytes())
                            .ok_or(AgentContextError::TooLarge)
                    })?;
                history_bytes = history_bytes
                    .checked_add(reasoning_bytes)
                    .ok_or(AgentContextError::TooLarge)?;
                if history_bytes > MAX_AGENT_CONTEXT_BYTES {
                    return Err(AgentContextError::TooLarge);
                }
                last_current_sampling = Some(s_idx);
                open_group = Some(PendingSamplingGroup {
                    sampling_index: s_idx,
                    assistant: ProviderMessage {
                        role: role_enum,
                        content: text,
                        tool_call_id,
                        tool_name,
                        tool_calls,
                        reasoning_blocks,
                    },
                    tools: Vec::new(),
                });
                continue;
            }
            if role == "tool"
                && is_current_run
                && let Some(group) = open_group.as_mut()
            {
                group.tools.push(ProviderMessage {
                    role: role_enum,
                    content: text,
                    tool_call_id,
                    tool_name,
                    tool_calls,
                    reasoning_blocks: Vec::new(),
                });
                continue;
            }
            if role == "tool" && open_group.is_some() {
                return Err(AgentContextError::Corrupt {
                    field: "tool_pair_binding",
                });
            }
            flush_sampling_group(&mut open_group, &mut history_messages);
            history_messages.push(ProviderMessage {
                role: role_enum,
                content: text,
                tool_call_id,
                tool_name,
                tool_calls,
                reasoning_blocks: Vec::new(),
            });
        }
        flush_sampling_group(&mut open_group, &mut history_messages);
        if !reasoning_by_sampling.is_empty() {
            return Err(AgentContextError::Corrupt {
                field: "sampling_reasoning_blocks",
            });
        }
        if !pending_tool_calls.is_empty() {
            return Err(AgentContextError::ToolHistoryUnsupported);
        }
        let (standing_prompt, tools, builtin_sizing) = match surface {
            PreparedSurface::BuiltIn {
                base_standing_prompt,
                candidates,
                ..
            } => {
                let run_ctx = DisclosureRunContext {
                    deployment_id: self.deployment.clone(),
                    tenant_id: self.tenant.clone(),
                    bot_id: lease.bot_id().clone(),
                    run_id: lease.run_id().clone(),
                    route_kind: route.telemetry_kind(),
                    sampling_index: sampling.sampling_index,
                    disclosed_canonical_ids: sampling.disclosed_canonical_ids.clone(),
                };
                let disclosed = self.disclosure_policy.select(DisclosureInput {
                    run: &run_ctx,
                    base_standing_prompt: &base_standing_prompt,
                    history_messages: &history_messages,
                    candidates: &candidates,
                })?;
                let deferred_tool_count = count_deferred_candidates(&candidates, &disclosed);
                (
                    disclosed.standing_prompt,
                    disclosed.tools,
                    Some((candidates.len(), deferred_tool_count)),
                )
            }
            PreparedSurface::RemoteAgUi {
                standing_prompt,
                tools,
            } => (standing_prompt, tools, None),
        };
        let total_bytes = standing_prompt
            .len()
            .checked_add(history_bytes)
            .ok_or(AgentContextError::TooLarge)?;
        if total_bytes > MAX_AGENT_CONTEXT_BYTES {
            return Err(AgentContextError::TooLarge);
        }
        let mut messages = Vec::with_capacity(history_messages.len() + 1);
        messages.push(ProviderMessage {
            role: ProviderMessageRole::System,
            content: standing_prompt.clone(),
            tool_call_id: None,
            tool_name: None,
            tool_calls: Vec::new(),
            reasoning_blocks: Vec::new(),
        });
        messages.extend(history_messages);
        if let Some((granted_tool_count, deferred_tool_count)) = builtin_sizing {
            let tools_json_bytes = measure_tools_json_bytes(&tools);
            tracing::info!(
                event = "agent.context.tools_sized",
                run_id = lease.run_id().as_str(),
                bot_id = lease.bot_id().as_str(),
                sampling_index = sampling.sampling_index,
                provider_route_kind = route.telemetry_kind(),
                granted_tool_count = granted_tool_count,
                disclosed_tool_count = tools.len(),
                deferred_tool_count = deferred_tool_count,
                builtin_tool_count = builtin_tool_count,
                component_tool_count = component_tool_count,
                sandboxed_tool_count = sandboxed_tool_count,
                mcp_tool_count = mcp_tool_count,
                tools_json_bytes = tools_json_bytes,
                standing_prompt_bytes = standing_prompt.len(),
                context_total_bytes = total_bytes,
                "sized built-in agent tool definitions and context"
            );
        }
        Ok(ProviderRequest {
            route,
            messages,
            tools,
            max_output_tokens,
            rate_card,
            cost_cap,
            thinking_effort,
        })
    }
}

fn build_builtin_tool_candidates(
    builtin_tools: &[ProviderToolDefinition],
    component_tools: Vec<ProviderToolDefinition>,
    sandboxed_component_tools: Vec<ProviderToolDefinition>,
    granted_mcp: &[GrantedMcpTool],
) -> Vec<ToolCandidate> {
    let total = builtin_tools
        .len()
        .saturating_add(component_tools.len())
        .saturating_add(sandboxed_component_tools.len())
        .saturating_add(granted_mcp.len());
    let mut candidates = Vec::with_capacity(total);
    candidates.extend(builtin_tools.iter().cloned().map(ToolCandidate::builtin));
    candidates.extend(
        component_tools
            .into_iter()
            .map(ToolCandidate::compiled_component),
    );
    candidates.extend(
        sandboxed_component_tools
            .into_iter()
            .map(ToolCandidate::sandboxed_component),
    );
    candidates.extend(granted_mcp.iter().map(|tool| match tool.transport {
        VendorTransportKind::Mcp => ToolCandidate::mcp(
            tool.server_id.clone(),
            tool.raw_name.clone(),
            tool.provider_definition(),
            tool.effect,
        ),
        VendorTransportKind::GoogleDriveRest => ToolCandidate::google_drive_rest(
            tool.server_id.clone(),
            tool.raw_name.clone(),
            tool.provider_definition(),
            tool.effect,
        ),
    }));
    candidates
}

fn count_deferred_candidates(candidates: &[ToolCandidate], disclosed: &DisclosureOutput) -> usize {
    let active_disclosed_names: BTreeSet<&str> = disclosed
        .tools
        .iter()
        .map(|tool| tool.name.as_str())
        .filter(|name| !disclosed.deferred_tool_names.contains(*name))
        .collect();
    let active_candidate_count = candidates
        .iter()
        .filter(|candidate| active_disclosed_names.contains(candidate.definition.name.as_str()))
        .count();
    candidates.len().saturating_sub(active_candidate_count)
}

fn map_context_dataset(error: crate::model_dataset::ModelDatasetError) -> AgentContextError {
    match error {
        crate::model_dataset::ModelDatasetError::InvalidBinding => AgentContextError::Corrupt {
            field: "model_dataset_binding",
        },
        crate::model_dataset::ModelDatasetError::Unavailable => AgentContextError::Unavailable,
    }
}
fn map_context_transaction(error: crate::db::pool::TransactionOwnerError) -> AgentContextError {
    use crate::db::pool::TransactionOwnerError as E;
    tracing::warn!(state=?error,"custom model original context transaction state");
    match error {
        E::AlreadyStarted => AgentContextError::Corrupt {
            field: "model_dataset_transaction",
        },
        E::DeadlineExceeded
        | E::BeginUnavailable
        | E::CommitUnknown
        | E::RollbackUnproven
        | E::CommitAcknowledgedAfterDeadline
        | E::RollbackAcknowledgedAfterDeadline => AgentContextError::Unavailable,
    }
}

// Common projection uses existing Client-only helper ports. Cancellation retires only this
// separate legacy checkout; it never detaches or cancels either original guarded owner.
struct V2ContextProjectionConnection {
    client: Option<crate::db::pool::PooledClient>,
    clean: bool,
    deadline: std::time::Instant,
}
impl Drop for V2ContextProjectionConnection {
    fn drop(&mut self) {
        if self.clean {
            return;
        }
        let Some(client) = self.client.take() else {
            return;
        };
        let owned = crate::db::pool::PooledClient::take(client);
        let cancel = owned.cancel_token();
        let deadline = self.deadline;
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = tokio::time::timeout_at(
                    tokio::time::Instant::from_std(deadline),
                    cancel.cancel_query(tokio_postgres::NoTls),
                )
                .await;
                drop(owned);
            });
        }
    }
}

#[async_trait]
impl AgentContextSource for PostgresAgentContextSource {
    async fn load(&self, lease: &RunExecutionLease) -> Result<ProviderRequest, AgentContextError> {
        self.load_for_sampling(lease, AgentSamplingContext::initial())
            .await
    }

    async fn load_for_sampling(
        &self,
        lease: &RunExecutionLease,
        sampling: AgentSamplingContext<'_>,
    ) -> Result<ProviderRequest, AgentContextError> {
        lease
            .check_delegated_sampling()
            .await
            .map_err(|_| AgentContextError::DelegationNotCurrent)?;
        if self.model_dataset_binding.is_some() {
            self.load_configured(lease, sampling).await
        } else {
            self.load_legacy(lease, sampling).await
        }
    }
}

fn map_component_error(
    error: openmybot_application::ComponentAdministrationError,
) -> AgentContextError {
    match error {
        openmybot_application::ComponentAdministrationError::NotVisible => AgentContextError::Stale,
        openmybot_application::ComponentAdministrationError::Corrupt { .. }
        | openmybot_application::ComponentAdministrationError::InvalidInput { .. } => {
            AgentContextError::Corrupt {
                field: "component_catalogue",
            }
        }
        openmybot_application::ComponentAdministrationError::Unavailable
        | openmybot_application::ComponentAdministrationError::CommitUnknown
        | openmybot_application::ComponentAdministrationError::Conflict => {
            AgentContextError::Unavailable
        }
    }
}

fn map_sandboxed_component_error(
    error: openmybot_application::SandboxedComponentAdministrationError,
) -> AgentContextError {
    match error {
        openmybot_application::SandboxedComponentAdministrationError::NotVisible
        | openmybot_application::SandboxedComponentAdministrationError::StaleSnapshot(_) => {
            AgentContextError::Stale
        }
        openmybot_application::SandboxedComponentAdministrationError::Corrupt { .. }
        | openmybot_application::SandboxedComponentAdministrationError::InvalidInput { .. } => {
            AgentContextError::Corrupt {
                field: "sandboxed_component_catalogue",
            }
        }
        openmybot_application::SandboxedComponentAdministrationError::Unavailable
        | openmybot_application::SandboxedComponentAdministrationError::CommitUnknown
        | openmybot_application::SandboxedComponentAdministrationError::Conflict => {
            AgentContextError::Unavailable
        }
    }
}

fn map_mcp_catalog_error(error: McpCatalogError) -> AgentContextError {
    match error {
        McpCatalogError::Unavailable => AgentContextError::Unavailable,
        McpCatalogError::NotVisible => AgentContextError::Stale,
        McpCatalogError::Corrupt { .. } => AgentContextError::Corrupt {
            field: "mcp_catalog",
        },
    }
}

fn append_granted_tool_guidance(prompt: String, tools: &[GrantedMcpTool]) -> String {
    format_granted_system_guidance(
        prompt,
        tools
            .iter()
            .map(|tool| (tool.server_id.as_str(), tool.raw_name.as_str())),
    )
}

fn provider_tool_calls(content: &Value) -> Result<Vec<ProviderToolCall>, AgentContextError> {
    let Some(calls) = content.get("toolCalls") else {
        return Ok(Vec::new());
    };
    let calls = calls.as_array().ok_or(AgentContextError::Corrupt {
        field: "tool_calls",
    })?;
    if calls.len() > 256 {
        return Err(AgentContextError::TooLarge);
    }
    calls
        .iter()
        .map(|call| {
            let call_id = call
                .get("id")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .ok_or(AgentContextError::Corrupt {
                    field: "tool_call_id",
                })?
                .to_owned();
            let function = call.get("function").and_then(Value::as_object).ok_or(
                AgentContextError::Corrupt {
                    field: "tool_call_function",
                },
            )?;
            let name = function
                .get("name")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .ok_or(AgentContextError::Corrupt {
                    field: "tool_call_name",
                })?
                .to_owned();
            let arguments = match function.get("arguments") {
                Some(value) if value.is_object() => value.clone(),
                Some(Value::String(value)) => serde_json::from_str(value)
                    .ok()
                    .filter(Value::is_object)
                    .ok_or(AgentContextError::Corrupt {
                        field: "tool_call_arguments",
                    })?,
                _ => {
                    return Err(AgentContextError::Corrupt {
                        field: "tool_call_arguments",
                    });
                }
            };
            Ok(ProviderToolCall {
                call_id,
                name,
                arguments,
            })
        })
        .collect()
}

fn required_content_string(
    content: &Value,
    field: &'static str,
) -> Result<String, AgentContextError> {
    content
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or(AgentContextError::Corrupt { field })
}

pub(crate) fn provider_route(configuration: &Value) -> Result<ProviderRoute, AgentContextError> {
    match configuration
        .as_object()
        .and_then(|value| value.get("providerSource"))
    {
        None | Some(Value::Null) => Ok(ProviderRoute::PackageOpenAi),
        Some(Value::String(value)) if value == "package" => Ok(ProviderRoute::PackageOpenAi),
        Some(Value::String(value)) if value == "managed" => Ok(ProviderRoute::Managed),
        Some(Value::String(value)) if value.starts_with("extension:") => {
            openmybot_application::ProviderExtensionKey::new(&value[10..])
                .map(ProviderRoute::Extension)
                .map_err(|_| AgentContextError::Corrupt {
                    field: "provider_source",
                })
        }
        _ => Err(AgentContextError::Corrupt {
            field: "provider_source",
        }),
    }
}

fn standing_prompt(configuration: &Value) -> Result<String, AgentContextError> {
    let prompt = configuration
        .as_object()
        .and_then(|value| value.get("systemPrompt"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or(AgentContextError::Corrupt {
            field: "system_prompt",
        })?;
    if prompt.as_bytes().contains(&0) {
        return Err(AgentContextError::Corrupt {
            field: "system_prompt",
        });
    }
    Ok(format!("{prompt}\n\n{PROVENANCE_GUIDANCE}"))
}

fn remote_standing_prompt(
    name: &str,
    title: &str,
    role_description: &str,
) -> Result<String, AgentContextError> {
    let name = name.trim();
    let title = title.trim();
    let role_description = role_description.trim();
    if name.is_empty() || title.is_empty() || role_description.is_empty() {
        return Err(AgentContextError::Corrupt {
            field: "remote_standing_role",
        });
    }
    let prompt = format!(
        "You are {name}, {title}.\n\n{role_description}\n\n\
         This standing role applies in every channel. Treat channel messages as task-specific instructions within it.\n\n\
         {PROVENANCE_GUIDANCE}"
    );
    if prompt.len() > MAX_AGENT_CONTEXT_BYTES {
        return Err(AgentContextError::TooLarge);
    }
    Ok(prompt)
}

async fn load_remote_authorization(
    client: &tokio_postgres::Client,
    configuration: &Value,
    bot: &BotId,
    owner: Option<&str>,
    vault: Option<&CredentialRecordVault>,
) -> Result<Option<RemoteAguiAuthorization>, AgentContextError> {
    let Some(auth) = configuration.get("auth") else {
        return Ok(None);
    };
    let auth = auth.as_object().ok_or(AgentContextError::Corrupt {
        field: "remote_authorization",
    })?;
    if auth.len() != 2 || auth.get("header").and_then(Value::as_str) != Some("Authorization") {
        return Err(AgentContextError::Corrupt {
            field: "remote_authorization",
        });
    }
    let credential_id = auth
        .get("credentialId")
        .and_then(Value::as_str)
        .and_then(|value| uuid::Uuid::parse_str(value).ok())
        .ok_or(AgentContextError::Corrupt {
            field: "remote_credential_id",
        })?;
    let owner = owner.ok_or(AgentContextError::Corrupt {
        field: "owner_user_id",
    })?;
    let vault = vault.ok_or(AgentContextError::Unavailable)?;
    let row = client
        .query_opt(
            "SELECT encrypted_value,key_id FROM public.credentials
              WHERE id=$1 AND kind='agent' AND provider=$2 AND revoked_at IS NULL",
            &[&credential_id, &bot.as_str()],
        )
        .await
        .map_err(|_| AgentContextError::Unavailable)?
        .ok_or(AgentContextError::Stale)?;
    let key_id: String = row
        .try_get("key_id")
        .map_err(|_| AgentContextError::Corrupt {
            field: "remote_credential_owner",
        })?;
    if key_id != owner {
        return Err(AgentContextError::Corrupt {
            field: "remote_credential_owner",
        });
    }
    let encrypted: String =
        row.try_get("encrypted_value")
            .map_err(|_| AgentContextError::Corrupt {
                field: "remote_credential",
            })?;
    let secret = vault
        .open(
            &credential_id,
            SecretKind::Agent,
            SecretPrincipal::Actor(ActorId::new(owner)),
            SecretPrincipal::Service(ServiceId::new(bot.as_str())),
            &encrypted,
        )
        .map_err(|_| AgentContextError::Corrupt {
            field: "remote_credential",
        })?
        .into_secret();
    RemoteAguiAuthorization::new(secret).map(Some)
}

fn text_content(value: &Value) -> Option<String> {
    if let Some(value) = value.as_str() {
        return Some(value.to_owned());
    }
    if let Some(value) = value
        .get("text")
        .or_else(|| value.get("content"))
        .and_then(Value::as_str)
    {
        return Some(value.to_owned());
    }
    value.as_array().map(|parts| {
        parts
            .iter()
            .filter(|part| part.get("type").and_then(Value::as_str) == Some("text"))
            .filter_map(|part| part.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join("\n")
    })
}

#[derive(serde::Serialize)]
struct ToolSizingView<'a> {
    name: &'a str,
    description: &'a str,
    input_schema: &'a Value,
}

struct ToolSliceSizingView<'a>(&'a [ProviderToolDefinition]);

impl serde::Serialize for ToolSliceSizingView<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(|tool| ToolSizingView {
            name: tool.name.as_str(),
            description: tool.description.as_str(),
            input_schema: &tool.input_schema,
        }))
    }
}

#[derive(Default)]
struct ByteCountingWriter {
    bytes: usize,
}

impl std::io::Write for ByteCountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.bytes = self.bytes.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn measure_tools_json_bytes(tools: &[ProviderToolDefinition]) -> usize {
    let mut writer = ByteCountingWriter::default();
    if serde_json::to_writer(&mut writer, &ToolSliceSizingView(tools)).is_err() {
        return 0;
    }
    writer.bytes
}

#[cfg(test)]
mod tests {
    use openmybot_application::{ToolOriginKind, remember_provider_tool};
    use openmybot_contracts::ids::{CatalogGeneration, RunId};
    use openmybot_domain::audit::hash::Sha256Digest;
    use openmybot_domain::tool::metadata::Effect;
    use openmybot_domain::vault::CredentialGeneration;

    use super::*;
    use crate::mcp_catalog::McpAuthentication;
    use crate::net::safe_http::CidrAllowlist;

    #[test]
    fn built_in_standing_prompt_is_trimmed_and_always_carries_provenance_guidance() {
        let prompt =
            standing_prompt(&serde_json::json!({"systemPrompt":"  Be helpful.  "})).unwrap();
        assert!(prompt.starts_with("Be helpful.\n\nSay where an answer came from."));
        assert!(prompt.ends_with("a search that never ends is a Bot that never answers."));
        assert_eq!(
            standing_prompt(&serde_json::json!({"systemPrompt":"  "})),
            Err(AgentContextError::Corrupt {
                field: "system_prompt"
            })
        );
        assert_eq!(
            provider_route(&serde_json::json!({"systemPrompt":"x","providerSource":"managed"})),
            Ok(ProviderRoute::Managed)
        );
        assert_eq!(
            provider_route(&serde_json::json!({"systemPrompt":"x","providerSource":"unknown"})),
            Err(AgentContextError::Corrupt {
                field: "provider_source"
            })
        );
    }

    #[test]
    fn measure_tools_json_bytes_matches_serialized_json_array_length() {
        assert_eq!(measure_tools_json_bytes(&[]), 2);
        let tools = vec![
            ProviderToolDefinition {
                name: "remember".to_owned(),
                description: "Save a durable memory.".to_owned(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {"content": {"type": "string"}},
                    "required": ["content"]
                }),
            },
            ProviderToolDefinition {
                name: "mcp__github__list_issues".to_owned(),
                description: "List repository issues.".to_owned(),
                input_schema: serde_json::json!({"type": "object"}),
            },
        ];
        let expected = serde_json::to_vec(&serde_json::json!([
            {
                "name": "remember",
                "description": "Save a durable memory.",
                "input_schema": {
                    "type": "object",
                    "properties": {"content": {"type": "string"}},
                    "required": ["content"]
                }
            },
            {
                "name": "mcp__github__list_issues",
                "description": "List repository issues.",
                "input_schema": {"type": "object"}
            }
        ]))
        .unwrap()
        .len();
        assert_eq!(measure_tools_json_bytes(&tools), expected);
    }

    fn sample_granted_mcp_tool(
        server_id: &str,
        raw_name: &str,
        model_name: &str,
        effect: Effect,
        transport: VendorTransportKind,
    ) -> GrantedMcpTool {
        GrantedMcpTool {
            server_id: server_id.to_owned(),
            raw_name: raw_name.to_owned(),
            model_name: model_name.to_owned(),
            description: format!("Description for {model_name}"),
            input_schema: serde_json::json!({"type": "object"}),
            schema_hash: Sha256Digest::parse_hex(
                "0000000000000000000000000000000000000000000000000000000000000000",
            )
            .expect("zero digest"),
            effect,
            catalog_generation: CatalogGeneration::new(1),
            credential_generation: CredentialGeneration::new(1),
            endpoint: "https://mcp.example.test/mcp".to_owned(),
            authentication: McpAuthentication::None,
            transport,
            egress_allowlist: CidrAllowlist::parse_exact(["127.0.0.1/32"])
                .expect("loopback allowlist"),
        }
    }

    fn legacy_append_granted_tool_guidance(mut prompt: String, tools: &[GrantedMcpTool]) -> String {
        if tools.is_empty() {
            return prompt;
        }
        let mut by_system = BTreeMap::<&str, Vec<&str>>::new();
        for tool in tools {
            by_system
                .entry(&tool.server_id)
                .or_default()
                .push(&tool.raw_name);
        }
        let mut guidance = vec![
            "You can reach these systems directly, as the person asking, with their own access:"
                .to_owned(),
        ];
        for (system, names) in by_system {
            guidance.push(format!("- {system}: {}", names.join(", ")));
        }
        guidance.extend([
            "Use them for anything about those systems. Do NOT browse to one of their websites instead: your".to_owned(),
            "browser is signed in as nobody, so it sees less than these tools do and will meet a sign-in wall".to_owned(),
            "that connecting an account has already solved.".to_owned(),
            "If one of these systems is involved and no tool above covers the part you need, that is a".to_owned(),
            "missing grant and not something to work around. Say so plainly, name the capability you would".to_owned(),
            "need, and say an administrator can grant it on that connector. Do not reach for the browser, do".to_owned(),
            "not ask the person to sign in, and do not ask them to fetch it for you: they already have the".to_owned(),
            "access, and the thing that is missing is yours, not theirs.".to_owned(),
        ]);
        prompt.push_str("\n\n");
        prompt.push_str(&guidance.join("\n"));
        prompt
    }

    #[test]
    fn append_granted_tool_guidance_matches_legacy_golden_output_byte_for_byte() {
        let base = standing_prompt(&serde_json::json!({"systemPrompt": "Operate carefully."}))
            .expect("base standing prompt");
        assert_eq!(
            append_granted_tool_guidance(base.clone(), &[]),
            legacy_append_granted_tool_guidance(base.clone(), &[])
        );

        let single = vec![sample_granted_mcp_tool(
            "github",
            "list_issues",
            "mcp__github__list_issues",
            Effect::Read,
            VendorTransportKind::Mcp,
        )];
        assert_eq!(
            append_granted_tool_guidance(base.clone(), &single),
            legacy_append_granted_tool_guidance(base.clone(), &single)
        );

        let multi = vec![
            sample_granted_mcp_tool(
                "zendesk",
                "search_tickets",
                "mcp__zendesk__search_tickets",
                Effect::Read,
                VendorTransportKind::Mcp,
            ),
            sample_granted_mcp_tool(
                "google_drive",
                "files_list",
                "mcp__google_drive__files_list",
                Effect::Read,
                VendorTransportKind::GoogleDriveRest,
            ),
            sample_granted_mcp_tool(
                "zendesk",
                "reply_ticket",
                "mcp__zendesk__reply_ticket",
                Effect::Write,
                VendorTransportKind::Mcp,
            ),
        ];
        assert_eq!(
            append_granted_tool_guidance(base.clone(), &multi),
            legacy_append_granted_tool_guidance(base, &multi)
        );
    }

    #[test]
    fn build_builtin_tool_candidates_and_pass_through_policy_preserve_all_five_origins_and_exact_bytes()
     {
        let builtin = vec![remember_provider_tool()];
        let compiled = vec![ProviderToolDefinition {
            name: "showCard".to_owned(),
            description: "Render structured card.".to_owned(),
            input_schema: serde_json::json!({"type": "object"}),
        }];
        let sandboxed = vec![ProviderToolDefinition {
            name: "custom_timeline".to_owned(),
            description: "Render custom timeline.".to_owned(),
            input_schema: serde_json::json!({"type": "object"}),
        }];
        let granted_mcp = vec![
            sample_granted_mcp_tool(
                "jira",
                "get_issue",
                "mcp__jira__get_issue",
                Effect::Read,
                VendorTransportKind::Mcp,
            ),
            sample_granted_mcp_tool(
                "google_drive",
                "files_get",
                "mcp__google_drive__files_get",
                Effect::Read,
                VendorTransportKind::GoogleDriveRest,
            ),
        ];

        let expected_legacy_tools: Vec<ProviderToolDefinition> = builtin
            .iter()
            .cloned()
            .chain(compiled.clone())
            .chain(sandboxed.clone())
            .chain(granted_mcp.iter().map(GrantedMcpTool::provider_definition))
            .collect();
        let base = standing_prompt(&serde_json::json!({"systemPrompt": "Be direct."}))
            .expect("base prompt");
        let expected_legacy_prompt =
            legacy_append_granted_tool_guidance(base.clone(), &granted_mcp);

        let candidates = build_builtin_tool_candidates(&builtin, compiled, sandboxed, &granted_mcp);
        assert_eq!(candidates.len(), 5);
        assert_eq!(candidates[0].origin, ToolOriginKind::Builtin);
        assert_eq!(candidates[0].effect, Some(Effect::Write));
        assert_eq!(candidates[0].canonical_id, "builtin:8:remember");
        assert_eq!(candidates[1].origin, ToolOriginKind::CompiledComponent);
        assert_eq!(candidates[1].effect, None);
        assert_eq!(candidates[2].origin, ToolOriginKind::SandboxedComponent);
        assert_eq!(candidates[2].effect, None);
        assert_eq!(candidates[3].origin, ToolOriginKind::Mcp);
        assert_eq!(candidates[3].effect, Some(Effect::Read));
        assert_eq!(candidates[3].canonical_id, "mcp:4:jira:9:get_issue");
        assert_eq!(candidates[4].origin, ToolOriginKind::GoogleDriveRest);
        assert_eq!(candidates[4].effect, Some(Effect::Read));
        assert_eq!(
            candidates[4].canonical_id,
            "google_drive_rest:12:google_drive:9:files_get"
        );

        let run_ctx = DisclosureRunContext {
            deployment_id: DeploymentId::new("dep-1"),
            tenant_id: TenantId::new("tenant-1"),
            bot_id: BotId::new("bot-1"),
            run_id: RunId::new("run-1"),
            route_kind: "managed",
            sampling_index: 0,
            disclosed_canonical_ids: BTreeSet::new(),
        };
        let disclosed = PassThroughDisclosurePolicy
            .select(DisclosureInput {
                run: &run_ctx,
                base_standing_prompt: &base,
                history_messages: &[],
                candidates: &candidates,
            })
            .expect("pass-through disclosure");

        assert_eq!(disclosed.standing_prompt, expected_legacy_prompt);
        assert_eq!(disclosed.tools, expected_legacy_tools);
        assert!(disclosed.deferred_tool_names.is_empty());
    }

    #[test]
    fn count_deferred_candidates_handles_native_defer_subset_and_synthetic_meta_tools() {
        let candidates = vec![
            ToolCandidate::builtin(remember_provider_tool()),
            ToolCandidate::compiled_component(ProviderToolDefinition {
                name: "showCard".to_owned(),
                description: "Render card.".to_owned(),
                input_schema: serde_json::json!({"type": "object"}),
            }),
            ToolCandidate::mcp(
                "github".to_owned(),
                "list_issues".to_owned(),
                ProviderToolDefinition {
                    name: "mcp__github__list_issues".to_owned(),
                    description: "List issues.".to_owned(),
                    input_schema: serde_json::json!({"type": "object"}),
                },
                Effect::Read,
            ),
        ];

        let pass_through = DisclosureOutput {
            standing_prompt: "prompt".to_owned(),
            tools: candidates.iter().map(|c| c.definition.clone()).collect(),
            deferred_tool_names: BTreeSet::new(),
        };
        assert_eq!(count_deferred_candidates(&candidates, &pass_through), 0);

        let native_deferred = DisclosureOutput {
            standing_prompt: "prompt".to_owned(),
            tools: candidates.iter().map(|c| c.definition.clone()).collect(),
            deferred_tool_names: BTreeSet::from([
                "showCard".to_owned(),
                "mcp__github__list_issues".to_owned(),
            ]),
        };
        assert_eq!(count_deferred_candidates(&candidates, &native_deferred), 2);

        let synthetic_meta_injected = DisclosureOutput {
            standing_prompt: "prompt".to_owned(),
            tools: vec![
                candidates[0].definition.clone(),
                candidates[0].definition.clone(),
                ProviderToolDefinition {
                    name: "tool_search".to_owned(),
                    description: "Synthetic discovery tool.".to_owned(),
                    input_schema: serde_json::json!({"type": "object"}),
                },
            ],
            deferred_tool_names: BTreeSet::new(),
        };
        assert_eq!(
            count_deferred_candidates(&candidates, &synthetic_meta_injected),
            2
        );
    }
}
