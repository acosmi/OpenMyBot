use std::borrow::Cow;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, ORIGIN, WWW_AUTHENTICATE};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use rmcp::ErrorData;
use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    JsonObject, ListToolsResult, PaginatedRequestParams, ProtocolVersion, ServerCapabilities,
    ServerInfo, Tool, ToolAnnotations,
};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tower::ServiceExt as _;
use uuid::Uuid;

use crate::approvals::{
    ApprovalError, Approvals, Claim, Decision, IdempotencyKey, Receipt, SendStatus,
};
use crate::config::{
    Access, AccountId, AccountProfile, ApprovalMode, BearerRegistry, ScopeError, SessionScope,
};
use crate::connectors::ConnectorError;
use crate::connectors::aliyun::{
    AliyunCmsGetMetricInput, AliyunConnector, AliyunEcsListInstancesInput,
};
use crate::connectors::feishu::{FeishuConnector, FeishuListBitableInput, FeishuReadDocInput};
use crate::connectors::fetch::{FetchConnector, FetchUrlInput};
use crate::connectors::notion::{NotionConnector, NotionQueryDatabaseInput, NotionReadPageInput};
use crate::mail::{
    Delivery, MailError, MailRef, Mailbox, OutgoingInput, OutgoingMessage, SearchInput,
    SearchQuery, ThreadHeaders, build_thread_headers,
};

pub(crate) const DEFAULT_TOOL_PAGE_SIZE: usize = 50;
const MCP_BODY_LIMIT: usize = 256 * 1024;

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum AdminCommand {
    Doctor,
    List {
        #[serde(default)]
        account: Option<AccountId>,
    },
    Preview {
        operation_id: Uuid,
        #[serde(default)]
        account: Option<AccountId>,
    },
    Decide {
        operation_id: Uuid,
        decision: Decision,
        #[serde(default)]
        account: Option<AccountId>,
    },
    Receipt {
        operation_id: Uuid,
        #[serde(default)]
        account: Option<AccountId>,
    },
}

struct AccountRuntime {
    profile: AccountProfile,
    mailbox: Box<dyn Mailbox>,
}

pub(crate) struct Gateway {
    accounts: BTreeMap<AccountId, AccountRuntime>,
    fetch: Option<FetchConnector>,
    feishu: BTreeMap<AccountId, FeishuConnector>,
    notion: BTreeMap<AccountId, NotionConnector>,
    aliyun: BTreeMap<AccountId, AliyunConnector>,
    approvals: Mutex<Approvals>,
    tool_page_size: usize,
}

impl Gateway {
    #[cfg(test)]
    pub fn open_accounts(
        accounts: Vec<(AccountProfile, Box<dyn Mailbox>)>,
        ledger: &Path,
        tool_page_size: usize,
        recover_in_flight: bool,
    ) -> anyhow::Result<Arc<Self>> {
        Self::open_with_connectors(
            accounts,
            None,
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            ledger,
            tool_page_size,
            recover_in_flight,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_with_connectors(
        accounts: Vec<(AccountProfile, Box<dyn Mailbox>)>,
        fetch: Option<FetchConnector>,
        feishu: BTreeMap<AccountId, FeishuConnector>,
        notion: BTreeMap<AccountId, NotionConnector>,
        aliyun: BTreeMap<AccountId, AliyunConnector>,
        ledger: &Path,
        tool_page_size: usize,
        recover_in_flight: bool,
    ) -> anyhow::Result<Arc<Self>> {
        anyhow::ensure!(
            !accounts.is_empty()
                || fetch.is_some()
                || !feishu.is_empty()
                || !notion.is_empty()
                || !aliyun.is_empty(),
            "gateway requires at least one account or enabled connector"
        );
        anyhow::ensure!(tool_page_size >= 1, "tool_page_size must be at least 1");
        let mut map = BTreeMap::new();
        for (profile, mailbox) in accounts {
            let id = profile.account_id.clone();
            anyhow::ensure!(
                !feishu.contains_key(&id) && !notion.contains_key(&id) && !aliyun.contains_key(&id),
                "duplicate account_id across connectors: {id}"
            );
            anyhow::ensure!(
                map.insert(id.clone(), AccountRuntime { profile, mailbox })
                    .is_none(),
                "duplicate account_id: {id}"
            );
        }
        for id in feishu.keys() {
            anyhow::ensure!(
                !notion.contains_key(id) && !aliyun.contains_key(id),
                "duplicate account_id across connectors: {id}"
            );
        }
        for id in notion.keys() {
            anyhow::ensure!(
                !aliyun.contains_key(id),
                "duplicate account_id across connectors: {id}"
            );
        }
        Ok(Arc::new(Self {
            accounts: map,
            fetch,
            feishu,
            notion,
            aliyun,
            approvals: Mutex::new(Approvals::open(ledger, recover_in_flight)?),
            tool_page_size,
        }))
    }

    #[cfg(test)]
    pub fn open_single(
        profile: AccountProfile,
        mailbox: impl Mailbox + 'static,
        ledger: &Path,
        recover_in_flight: bool,
    ) -> anyhow::Result<Arc<Self>> {
        Self::open_accounts(
            vec![(profile, Box::new(mailbox))],
            ledger,
            DEFAULT_TOOL_PAGE_SIZE,
            recover_in_flight,
        )
    }

    fn approvals(&self) -> std::sync::MutexGuard<'_, Approvals> {
        self.approvals.lock().expect("approval state lock")
    }

    fn account(&self, account_id: &AccountId) -> Result<&AccountRuntime, ToolFailure> {
        self.accounts
            .get(account_id)
            .ok_or(ToolFailure::Scope(ScopeError::Unauthorized))
    }

    pub fn admin(&self, command: AdminCommand) -> Result<Value, ApprovalError> {
        let mut approvals = self.approvals();
        approvals.expire()?;
        let result = match command {
            AdminCommand::Doctor => {
                let accounts: Vec<_> = self
                    .accounts
                    .values()
                    .map(|rt| {
                        json!({
                            "account_id": rt.profile.account_id,
                            "provider": rt.profile.provider,
                            "email": rt.profile.email,
                            "approval_mode": rt.profile.approval_mode,
                        })
                    })
                    .collect();
                json!({
                    "mode": "synthetic",
                    "accounts": accounts,
                    "protocols": ["2025-11-25", "2026-07-28"],
                    "approval_store": "ready"
                })
            }
            AdminCommand::List { account } => json!(approvals.recent(account.as_ref())?),
            AdminCommand::Preview {
                operation_id,
                account,
            } => {
                let (acct_id, message) = approvals.preview(account.as_ref(), operation_id)?;
                let from = self
                    .accounts
                    .get(acct_id)
                    .map(|rt| rt.profile.email.as_str())
                    .unwrap_or("unknown@invalid");
                json!({
                    "account_id": acct_id,
                    "from": from,
                    "operation_id": operation_id,
                    "message": message
                })
            }
            AdminCommand::Decide {
                operation_id,
                decision,
                account,
            } => json!(approvals.decide(account.as_ref(), operation_id, decision)?),
            AdminCommand::Receipt {
                operation_id,
                account,
            } => json!(approvals.receipt(account.as_ref(), operation_id)?),
        };
        Ok(result)
    }

    pub fn expire(&self) -> Result<(), ApprovalError> {
        self.approvals().expire()
    }

    async fn resolve_thread_headers(
        &self,
        account_id: &AccountId,
        reply_to: Option<&MailRef>,
    ) -> Result<ThreadHeaders, ToolFailure> {
        let Some(target) = reply_to else {
            return Ok(ThreadHeaders::default());
        };
        let original = self
            .account(account_id)?
            .mailbox
            .read(target.clone())
            .await?;
        Ok(build_thread_headers(&original.envelope))
    }

    async fn dispatch_claim(
        self: &Arc<Self>,
        account_id: AccountId,
        claim: Claim,
    ) -> Result<Receipt, ToolFailure> {
        let (operation_id, message_id, outgoing) = match claim {
            Claim::Dispatch {
                operation_id,
                message_id,
                outgoing,
            } => (operation_id, message_id, outgoing),
            Claim::Receipt(receipt) => return Ok(receipt),
        };

        // The receipt was persisted as dispatching before delivery. A disconnected MCP caller
        // must not cancel the delivery worker or free the operation for a duplicate send.
        let gateway = Arc::clone(self);
        tokio::spawn(async move {
            let delivery = match gateway.accounts.get(&account_id) {
                Some(rt) => {
                    rt.mailbox
                        .deliver(operation_id, &message_id, *outgoing)
                        .await
                }
                None => Delivery::Unknown,
            };
            let status = match delivery {
                Delivery::Submitted => SendStatus::Submitted,
                Delivery::Unknown => SendStatus::Unknown,
            };
            gateway.approvals().finish(operation_id, status)
        })
        .await
        .map_err(|_| ToolFailure::OutcomeUnknown)?
        .map_err(|_| ToolFailure::OutcomeUnknown)
    }

    async fn send_enforced_execute(
        self: &Arc<Self>,
        account_id: &AccountId,
        operation_id: Uuid,
    ) -> Result<Receipt, ToolFailure> {
        let claim = self.approvals().claim(account_id, operation_id)?;
        self.dispatch_claim(account_id.clone(), claim).await
    }

    async fn send_delegated(
        self: &Arc<Self>,
        account_id: &AccountId,
        idempotency_key: Option<&IdempotencyKey>,
        outgoing: OutgoingMessage,
    ) -> Result<Receipt, ToolFailure> {
        let domain = self.account(account_id)?.profile.email.domain().to_owned();
        let claim =
            self.approvals()
                .claim_delegated(account_id, idempotency_key, &domain, outgoing)?;
        self.dispatch_claim(account_id.clone(), claim).await
    }

    fn tools_for_scope(&self, scope: &SessionScope) -> Vec<(GatewayTool, Tool)> {
        let mut has_mail = false;
        let mut has_delegated = false;
        let mut has_enforced = false;
        for id in &scope.allowed_accounts {
            if let Some(rt) = self.accounts.get(id) {
                has_mail = true;
                match rt.profile.approval_mode {
                    ApprovalMode::HostDelegated => has_delegated = true,
                    ApprovalMode::GatewayEnforced => has_enforced = true,
                }
            }
        }
        let mut tools = Vec::new();
        if has_mail {
            tools.push(GatewayTool::Search.describe::<SearchInput>(
                "Search mailbox metadata newest-first with structured filters.",
            ));
            tools
                .push(GatewayTool::List.describe::<AccountOnly>("List mailbox folders and roles."));
            tools.push(GatewayTool::Read.describe::<MailRef>(
                "Read bounded email text and attachment metadata without marking it seen.",
            ));
            if scope.access == Access::Write {
                tools.push(GatewayTool::Draft.describe::<CreateDraftInput>(
                    "Save a draft email (with optional thread reply headers) without sending.",
                ));
                let send_tool = match (has_delegated, has_enforced) {
                    (true, false) => GatewayTool::Send.describe::<HostDelegatedSend>(
                        "Send an email directly with idempotency_key deduplication (host handles approval).",
                    ),
                    (false, _) => GatewayTool::Send.describe::<GatewayEnforcedSend>(
                        "Prepare or execute a send. Every send requires separate human approval.",
                    ),
                    (true, true) => GatewayTool::Send.describe::<MixedSend>(
                        "Send an email (single-step for host_delegated accounts; prepare/execute for gateway_enforced accounts).",
                    ),
                };
                tools.push(send_tool);
            }
        }
        if self.fetch.is_some() {
            tools.push(GatewayTool::FetchUrl.describe::<FetchUrlInput>(
                "Fetch a public HTTPS web page or text/JSON document with SSRF protection and bounded sanitization.",
            ));
        }
        if scope
            .allowed_accounts
            .iter()
            .any(|id| self.feishu.contains_key(id))
        {
            tools.push(GatewayTool::FeishuReadDoc.describe::<FeishuReadDocInput>(
                "Read a shared Feishu docx document as bounded untrusted text.",
            ));
            tools.push(
                GatewayTool::FeishuListBitable.describe::<FeishuListBitableInput>(
                    "List bounded records from a shared Feishu bitable table.",
                ),
            );
        }
        if scope
            .allowed_accounts
            .iter()
            .any(|id| self.notion.contains_key(id))
        {
            tools.push(GatewayTool::NotionReadPage.describe::<NotionReadPageInput>(
                "Read a shared Notion page and its blocks as bounded untrusted text.",
            ));
            tools.push(
                GatewayTool::NotionQueryDatabase.describe::<NotionQueryDatabaseInput>(
                    "Query bounded rows from a shared Notion database.",
                ),
            );
        }
        if scope
            .allowed_accounts
            .iter()
            .any(|id| self.aliyun.contains_key(id))
        {
            tools.push(
                GatewayTool::AliyunEcsListInstances.describe::<AliyunEcsListInstancesInput>(
                    "List Aliyun ECS instances in an allowlisted region (read-only).",
                ),
            );
            tools.push(
                GatewayTool::AliyunCmsGetMetric.describe::<AliyunCmsGetMetricInput>(
                    "Query Aliyun CloudMonitor metrics for an allowlisted region and namespace (read-only).",
                ),
            );
        }
        tools
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GatewayTool {
    Search,
    List,
    Read,
    Draft,
    Send,
    FetchUrl,
    FeishuReadDoc,
    FeishuListBitable,
    NotionReadPage,
    NotionQueryDatabase,
    AliyunEcsListInstances,
    AliyunCmsGetMetric,
}

impl GatewayTool {
    fn name(self) -> &'static str {
        match self {
            Self::Search => "search_emails",
            Self::List => "list_folders",
            Self::Read => "read_email",
            Self::Draft => "create_draft",
            Self::Send => "send_email",
            Self::FetchUrl => "fetch_url",
            Self::FeishuReadDoc => "feishu_read_doc",
            Self::FeishuListBitable => "feishu_list_bitable_records",
            Self::NotionReadPage => "notion_read_page",
            Self::NotionQueryDatabase => "notion_query_database",
            Self::AliyunEcsListInstances => "aliyun_ecs_list_instances",
            Self::AliyunCmsGetMetric => "aliyun_cms_get_metric",
        }
    }

    fn access(self) -> Access {
        match self {
            Self::Search
            | Self::List
            | Self::Read
            | Self::FetchUrl
            | Self::FeishuReadDoc
            | Self::FeishuListBitable
            | Self::NotionReadPage
            | Self::NotionQueryDatabase
            | Self::AliyunEcsListInstances
            | Self::AliyunCmsGetMetric => Access::Read,
            Self::Draft | Self::Send => Access::Write,
        }
    }

    fn enabled_on(self, gateway: &Gateway) -> bool {
        match self {
            Self::Search | Self::List | Self::Read | Self::Draft | Self::Send => {
                !gateway.accounts.is_empty()
            }
            Self::FetchUrl => gateway.fetch.is_some(),
            Self::FeishuReadDoc | Self::FeishuListBitable => !gateway.feishu.is_empty(),
            Self::NotionReadPage | Self::NotionQueryDatabase => !gateway.notion.is_empty(),
            Self::AliyunEcsListInstances | Self::AliyunCmsGetMetric => !gateway.aliyun.is_empty(),
        }
    }

    fn describe<T: JsonSchema>(self, description: &str) -> (Self, Tool) {
        let mut schema = schemars::schema_for!(T).to_value();
        // A union schema has oneOf/anyOf at top level; MCP requires an object root.
        schema["type"] = json!("object");
        let input = schema.as_object().expect("tool input object").clone();
        let read_only = self.access() == Access::Read;
        (
            self,
            Tool::new(self.name(), description.to_owned(), Arc::new(input)).with_annotations(
                ToolAnnotations::new()
                    .read_only(read_only)
                    .idempotent(read_only),
            ),
        )
    }

    async fn call(
        self,
        gateway: &Arc<Gateway>,
        scope: &SessionScope,
        arguments: Option<JsonObject>,
    ) -> Result<CallToolResult, ToolFailure> {
        let arguments = Value::Object(arguments.unwrap_or_default());
        Ok(match self {
            Self::List => {
                let req: AccountOnly = decode(arguments)?;
                let account_id = scope.resolve_in(req.account.as_ref(), &gateway.accounts)?;
                let folders = gateway.account(&account_id)?.mailbox.list_folders().await?;
                json_result(json!({"account": account_id, "folders": folders}))
            }
            Self::Search => {
                let input: SearchInput = decode(arguments)?;
                let (requested_account, query) = SearchQuery::parse(input)?;
                let account_id = scope.resolve_in(requested_account.as_ref(), &gateway.accounts)?;
                let page = gateway.account(&account_id)?.mailbox.search(query).await?;
                json_result(json!(page))
            }
            Self::Read => {
                let reference: MailRef = decode(arguments)?;
                reference.validate()?;
                let account_id = scope.resolve_in(reference.account.as_ref(), &gateway.accounts)?;
                let message = gateway
                    .account(&account_id)?
                    .mailbox
                    .read(reference)
                    .await?;
                CallToolResult::success(vec![ContentBlock::text(message.project(&account_id))])
            }
            Self::Draft => {
                let req: CreateDraftInput = decode(arguments)?;
                let account_id = scope.resolve_in(req.account.as_ref(), &gateway.accounts)?;
                let mut outgoing = OutgoingMessage::parse(req.into_outgoing_input(), &account_id)?;
                let thread = gateway
                    .resolve_thread_headers(&account_id, outgoing.reply_to.as_ref())
                    .await?;
                outgoing = outgoing.with_thread_headers(thread.clone());
                let reference = gateway
                    .account(&account_id)?
                    .mailbox
                    .create_draft(outgoing)
                    .await?;
                let mut body = json!({
                    "status": "draft_created",
                    "account": account_id,
                    "folder": reference.folder,
                    "reference": reference,
                });
                if let Some(in_reply_to) = thread.in_reply_to {
                    body["in_reply_to"] = json!(in_reply_to);
                }
                if !thread.references.is_empty() {
                    body["references"] = json!(thread.references);
                }
                json_result(body)
            }
            Self::Send => {
                let receipt = handle_send(gateway, scope, arguments).await?;
                let result = json!(receipt);
                // Only Unknown sets is_error = true so hosts do not misclassify deterministic
                // non-delivery (Denied / Expired) as CommitState::Unknown.
                match receipt.status {
                    SendStatus::Unknown => {
                        CallToolResult::error(vec![ContentBlock::text(result.to_string())])
                    }
                    _ => json_result(result),
                }
            }
            Self::FetchUrl => {
                let req: FetchUrlInput = decode(arguments)?;
                let fetch = gateway
                    .fetch
                    .as_ref()
                    .ok_or(ToolFailure::Scope(ScopeError::Unauthorized))?;
                let text = fetch.fetch_url(req).await?;
                CallToolResult::success(vec![ContentBlock::text(text)])
            }
            Self::FeishuReadDoc => {
                let req: FeishuReadDocInput = decode(arguments)?;
                let account_id = scope.resolve_in(req.account.as_ref(), &gateway.feishu)?;
                let connector = gateway
                    .feishu
                    .get(&account_id)
                    .ok_or(ToolFailure::Scope(ScopeError::Unauthorized))?;
                let text = connector.read_doc(req).await?;
                CallToolResult::success(vec![ContentBlock::text(text)])
            }
            Self::FeishuListBitable => {
                let req: FeishuListBitableInput = decode(arguments)?;
                let account_id = scope.resolve_in(req.account.as_ref(), &gateway.feishu)?;
                let connector = gateway
                    .feishu
                    .get(&account_id)
                    .ok_or(ToolFailure::Scope(ScopeError::Unauthorized))?;
                let text = connector.list_bitable_records(req).await?;
                CallToolResult::success(vec![ContentBlock::text(text)])
            }
            Self::NotionReadPage => {
                let req: NotionReadPageInput = decode(arguments)?;
                let account_id = scope.resolve_in(req.account.as_ref(), &gateway.notion)?;
                let connector = gateway
                    .notion
                    .get(&account_id)
                    .ok_or(ToolFailure::Scope(ScopeError::Unauthorized))?;
                let text = connector.read_page(req).await?;
                CallToolResult::success(vec![ContentBlock::text(text)])
            }
            Self::NotionQueryDatabase => {
                let req: NotionQueryDatabaseInput = decode(arguments)?;
                let account_id = scope.resolve_in(req.account.as_ref(), &gateway.notion)?;
                let connector = gateway
                    .notion
                    .get(&account_id)
                    .ok_or(ToolFailure::Scope(ScopeError::Unauthorized))?;
                let text = connector.query_database(req).await?;
                CallToolResult::success(vec![ContentBlock::text(text)])
            }
            Self::AliyunEcsListInstances => {
                let req: AliyunEcsListInstancesInput = decode(arguments)?;
                let account_id = scope.resolve_in(req.account.as_ref(), &gateway.aliyun)?;
                let connector = gateway
                    .aliyun
                    .get(&account_id)
                    .ok_or(ToolFailure::Scope(ScopeError::Unauthorized))?;
                let text = connector.ecs_list_instances(req).await?;
                CallToolResult::success(vec![ContentBlock::text(text)])
            }
            Self::AliyunCmsGetMetric => {
                let req: AliyunCmsGetMetricInput = decode(arguments)?;
                let account_id = scope.resolve_in(req.account.as_ref(), &gateway.aliyun)?;
                let connector = gateway
                    .aliyun
                    .get(&account_id)
                    .ok_or(ToolFailure::Scope(ScopeError::Unauthorized))?;
                let text = connector.cms_get_metric(req).await?;
                CallToolResult::success(vec![ContentBlock::text(text)])
            }
        })
    }
}

async fn handle_send(
    gateway: &Arc<Gateway>,
    scope: &SessionScope,
    arguments: Value,
) -> Result<Receipt, ToolFailure> {
    let is_enforced_shape = arguments.get("mode").is_some();
    if is_enforced_shape {
        let req: GatewayEnforcedSend = decode(arguments)?;
        match req {
            GatewayEnforcedSend::Prepare { account, message } => {
                let account_id = scope.resolve_in(account.as_ref(), &gateway.accounts)?;
                let rt = gateway.account(&account_id)?;
                if rt.profile.approval_mode != ApprovalMode::GatewayEnforced {
                    return Err(ToolFailure::ApprovalModeMismatch);
                }
                rt.mailbox.check_send_permission().await?;
                let domain = rt.profile.email.domain().to_owned();
                let mut outgoing = OutgoingMessage::parse(message, &account_id)?;
                let thread = gateway
                    .resolve_thread_headers(&account_id, outgoing.reply_to.as_ref())
                    .await?;
                outgoing = outgoing.with_thread_headers(thread);
                Ok(gateway
                    .approvals()
                    .prepare(&account_id, &domain, outgoing)?)
            }
            GatewayEnforcedSend::Execute {
                account,
                operation_id,
            } => {
                let account_id = scope.resolve_in(account.as_ref(), &gateway.accounts)?;
                let rt = gateway.account(&account_id)?;
                if rt.profile.approval_mode != ApprovalMode::GatewayEnforced {
                    return Err(ToolFailure::ApprovalModeMismatch);
                }
                rt.mailbox.check_send_permission().await?;
                gateway
                    .send_enforced_execute(&account_id, operation_id)
                    .await
            }
        }
    } else {
        let req: HostDelegatedSend = decode(arguments)?;
        let account_id = scope.resolve_in(req.account.as_ref(), &gateway.accounts)?;
        let rt = gateway.account(&account_id)?;
        if rt.profile.approval_mode != ApprovalMode::HostDelegated {
            return Err(ToolFailure::ApprovalModeMismatch);
        }
        rt.mailbox.check_send_permission().await?;
        let idempotency_key = req.idempotency_key.clone();
        let mut outgoing = OutgoingMessage::parse(req.into_outgoing_input(), &account_id)?;
        let thread = gateway
            .resolve_thread_headers(&account_id, outgoing.reply_to.as_ref())
            .await?;
        outgoing = outgoing.with_thread_headers(thread);
        gateway
            .send_delegated(&account_id, idempotency_key.as_ref(), outgoing)
            .await
    }
}

#[derive(Default, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct AccountOnly {
    account: Option<AccountId>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct CreateDraftInput {
    #[serde(default)]
    account: Option<AccountId>,
    #[schemars(length(min = 1, max = 20))]
    to: Vec<String>,
    #[serde(default)]
    #[schemars(length(max = 20))]
    cc: Vec<String>,
    #[serde(default)]
    #[schemars(length(max = 20))]
    bcc: Vec<String>,
    #[schemars(length(max = 200))]
    subject: String,
    #[schemars(length(max = 16_384))]
    body: String,
    #[serde(default)]
    reply_to: Option<MailRef>,
}

impl CreateDraftInput {
    fn into_outgoing_input(self) -> OutgoingInput {
        OutgoingInput {
            to: self.to,
            cc: self.cc,
            bcc: self.bcc,
            subject: self.subject,
            body: self.body,
            reply_to: self.reply_to,
        }
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct HostDelegatedSend {
    #[serde(default)]
    account: Option<AccountId>,
    #[schemars(length(min = 1, max = 20))]
    to: Vec<String>,
    #[serde(default)]
    #[schemars(length(max = 20))]
    cc: Vec<String>,
    #[serde(default)]
    #[schemars(length(max = 20))]
    bcc: Vec<String>,
    #[schemars(length(max = 200))]
    subject: String,
    #[schemars(length(max = 16_384))]
    body: String,
    #[serde(default)]
    reply_to: Option<MailRef>,
    #[serde(default)]
    idempotency_key: Option<IdempotencyKey>,
}

impl HostDelegatedSend {
    fn into_outgoing_input(self) -> OutgoingInput {
        OutgoingInput {
            to: self.to,
            cc: self.cc,
            bcc: self.bcc,
            subject: self.subject,
            body: self.body,
            reply_to: self.reply_to,
        }
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
enum GatewayEnforcedSend {
    Prepare {
        #[serde(default)]
        account: Option<AccountId>,
        message: OutgoingInput,
    },
    Execute {
        #[serde(default)]
        account: Option<AccountId>,
        operation_id: Uuid,
    },
}

#[allow(dead_code)]
#[derive(Deserialize, JsonSchema)]
#[serde(untagged)]
enum MixedSend {
    Enforced(GatewayEnforcedSend),
    Delegated(HostDelegatedSend),
}

#[derive(Debug, thiserror::Error)]
enum ToolFailure {
    #[error("invalid_arguments")]
    Arguments,
    #[error("approval_mode_mismatch")]
    ApprovalModeMismatch,
    #[error(transparent)]
    Scope(#[from] ScopeError),
    #[error(transparent)]
    Mail(#[from] MailError),
    #[error(transparent)]
    Connector(#[from] ConnectorError),
    #[error(transparent)]
    Approval(#[from] ApprovalError),
    #[error("send_outcome_unknown")]
    OutcomeUnknown,
}

impl ToolFailure {
    fn to_json(&self) -> Value {
        match self {
            Self::Scope(ScopeError::Ambiguous { allowed }) => json!({
                "error": "account_required",
                "allowed_accounts": allowed
            }),
            other => json!({"error": other.to_string()}),
        }
    }
}

fn decode<T: DeserializeOwned>(value: Value) -> Result<T, ToolFailure> {
    serde_json::from_value(value).map_err(|_| ToolFailure::Arguments)
}

fn json_result(value: Value) -> CallToolResult {
    CallToolResult::success(vec![ContentBlock::text(value.to_string())])
}

fn parse_offset_cursor(raw: &str, total: usize) -> Result<usize, ErrorData> {
    let invalid = || ErrorData::invalid_params("invalid_cursor", None);
    if raw.is_empty() || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    let offset: usize = raw.parse().map_err(|_| invalid())?;
    if offset == 0 || offset >= total {
        return Err(invalid());
    }
    Ok(offset)
}

#[derive(Clone)]
pub(crate) struct MailServer {
    gateway: Arc<Gateway>,
    scope: SessionScope,
    tools: Arc<Vec<(GatewayTool, Tool)>>,
}

impl MailServer {
    pub fn new(gateway: Arc<Gateway>, scope: SessionScope) -> Self {
        let tools = Arc::new(gateway.tools_for_scope(&scope));
        Self {
            gateway,
            scope,
            tools,
        }
    }
}

impl ServerHandler for MailServer {
    fn get_info(&self) -> ServerInfo {
        ServerInfo::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                "connectors-gateway",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_protocol_version(ProtocolVersion::V_2025_11_25)
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Owned(vec![
            ProtocolVersion::V_2026_07_28,
            ProtocolVersion::V_2025_11_25,
        ])
    }

    async fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let total = self.tools.len();
        let offset = match request.as_ref().and_then(|page| page.cursor.as_deref()) {
            None => 0,
            Some(raw) => parse_offset_cursor(raw, total)?,
        };
        let end = offset
            .saturating_add(self.gateway.tool_page_size)
            .min(total);
        let tools = self.tools[offset..end]
            .iter()
            .map(|(_, tool)| tool.clone())
            .collect();
        let next_cursor = (end < total).then(|| end.to_string());
        Ok(ListToolsResult {
            next_cursor,
            tools,
            ..Default::default()
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let kind = match request.name.as_ref() {
            "search_emails" => GatewayTool::Search,
            "list_folders" => GatewayTool::List,
            "read_email" => GatewayTool::Read,
            "create_draft" => GatewayTool::Draft,
            "send_email" => GatewayTool::Send,
            "fetch_url" => GatewayTool::FetchUrl,
            "feishu_read_doc" => GatewayTool::FeishuReadDoc,
            "feishu_list_bitable_records" => GatewayTool::FeishuListBitable,
            "notion_read_page" => GatewayTool::NotionReadPage,
            "notion_query_database" => GatewayTool::NotionQueryDatabase,
            "aliyun_ecs_list_instances" => GatewayTool::AliyunEcsListInstances,
            "aliyun_cms_get_metric" => GatewayTool::AliyunCmsGetMetric,
            _ => return Err(ErrorData::invalid_params("unknown_tool", None)),
        };
        if !kind.enabled_on(&self.gateway) {
            return Err(ErrorData::invalid_params("unknown_tool", None));
        }
        if self.scope.access == Access::Read && kind.access() == Access::Write {
            return Ok(CallToolResult::error(vec![ContentBlock::text(
                r#"{"error":"write_scope_required"}"#,
            )])
            .into());
        }

        let result = tokio::select! {
            biased;
            _ = context.ct.cancelled() => return Err(ErrorData::internal_error("cancelled", None)),
            result = kind.call(&self.gateway, &self.scope, request.arguments) => result,
        };
        Ok(match result {
            Ok(result) => result,
            Err(error) => {
                CallToolResult::error(vec![ContentBlock::text(error.to_json().to_string())])
            }
        }
        .into())
    }
}

type HttpMcp = StreamableHttpService<MailServer, LocalSessionManager>;

#[derive(Clone)]
struct McpRoutes {
    bearers: Arc<BearerRegistry>,
    services: Arc<Vec<HttpMcp>>,
}

pub(crate) fn router(
    gateway: Arc<Gateway>,
    bearers: BearerRegistry,
    allowed_hosts: Vec<String>,
) -> Router {
    let services: Vec<HttpMcp> = bearers
        .entries()
        .iter()
        .map(|entry| {
            let config = StreamableHttpServerConfig::default()
                .with_allowed_hosts(allowed_hosts.clone())
                .with_json_response(true)
                .with_max_request_body_bytes(MCP_BODY_LIMIT)
                .with_stateless_protocol_metadata_required(true);
            let server = MailServer::new(Arc::clone(&gateway), entry.scope.clone());
            StreamableHttpService::new(
                move || Ok(server.clone()),
                Arc::new(LocalSessionManager::default()),
                config,
            )
        })
        .collect();
    Router::new()
        .route("/mcp", any(mcp_request))
        .with_state(McpRoutes {
            bearers: Arc::new(bearers),
            services: Arc::new(services),
        })
}

async fn mcp_request(State(routes): State<McpRoutes>, mut request: Request) -> Response {
    let Some(index) = routes.bearers.authenticate(request.headers()) else {
        return (
            StatusCode::UNAUTHORIZED,
            [(WWW_AUTHENTICATE, r#"Bearer realm="connectors-gateway""#)],
        )
            .into_response();
    };
    if request.headers().contains_key(ORIGIN) {
        return StatusCode::FORBIDDEN.into_response();
    }
    request.headers_mut().remove(AUTHORIZATION);
    let service = routes.services[index].clone();
    match service.oneshot(request).await {
        Ok(response) => response.into_response(),
        Err(error) => {
            let error: Infallible = error;
            match error {}
        }
    }
}
