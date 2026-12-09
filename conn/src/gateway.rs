use std::borrow::Cow;
use std::convert::Infallible;
use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::header::{AUTHORIZATION, ORIGIN, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, StatusCode};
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
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;
use tower::ServiceExt as _;
use uuid::Uuid;

use crate::approvals::{ApprovalError, Approvals, Claim, Decision, Receipt, SendStatus};
use crate::mail::{Delivery, MailError, MailRef, Mailbox, Outgoing, Search};

const PAGE_SIZE: usize = 2;
const MCP_BODY_LIMIT: usize = 256 * 1024;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Access {
    Read,
    Write,
}

pub(crate) struct Bearers {
    read: [u8; 32],
    write: [u8; 32],
}

impl Bearers {
    pub fn new(read: &str, write: &str) -> anyhow::Result<Self> {
        for token in [read, write] {
            anyhow::ensure!(
                (24..=512).contains(&token.len())
                    && token
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric()
                            || matches!(byte, b'-' | b'_' | b'.')),
                "provide two opaque bearer tokens of 24–512 URL-safe characters via stdin"
            );
        }
        anyhow::ensure!(read != write, "read and write bearer tokens must differ");
        Ok(Self {
            read: Sha256::digest(read.as_bytes()).into(),
            write: Sha256::digest(write.as_bytes()).into(),
        })
    }

    fn check(&self, headers: &HeaderMap) -> Option<Access> {
        let mut values = headers.get_all(AUTHORIZATION).iter();
        let (scheme, token) = values.next()?.to_str().ok()?.split_once(' ')?;
        if values.next().is_some() || !scheme.eq_ignore_ascii_case("Bearer") {
            return None;
        }
        let actual = Sha256::digest(token.as_bytes());
        if bool::from(actual.as_slice().ct_eq(&self.write)) {
            Some(Access::Write)
        } else if bool::from(actual.as_slice().ct_eq(&self.read)) {
            Some(Access::Read)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum AdminCommand {
    Doctor,
    List,
    Preview {
        operation_id: Uuid,
    },
    Decide {
        operation_id: Uuid,
        decision: Decision,
    },
    Receipt {
        operation_id: Uuid,
    },
}

pub(crate) struct Gateway {
    mailbox: Box<dyn Mailbox>,
    approvals: Mutex<Approvals>,
    tools: Vec<(MailTool, Tool)>,
}

impl Gateway {
    pub fn open(
        mailbox: impl Mailbox + 'static,
        ledger: &Path,
    ) -> Result<Arc<Self>, ApprovalError> {
        Ok(Arc::new(Self {
            mailbox: Box::new(mailbox),
            approvals: Mutex::new(Approvals::open(ledger)?),
            tools: vec![
                MailTool::Search.describe::<Search>("Search synthetic mailbox metadata."),
                MailTool::List.describe::<Empty>("List synthetic mailbox folders."),
                MailTool::Read.describe::<MailRef>("Read bounded email text without marking it seen."),
                MailTool::Draft.describe::<Outgoing>("Save a synthetic draft without sending."),
                MailTool::Send.describe::<Send>(
                    "Prepare or execute a synthetic send. Every send requires separate human approval.",
                ),
            ],
        }))
    }

    fn approvals(&self) -> std::sync::MutexGuard<'_, Approvals> {
        self.approvals.lock().expect("approval state lock")
    }

    pub fn admin(&self, command: AdminCommand) -> Result<Value, ApprovalError> {
        let mut approvals = self.approvals();
        approvals.expire()?;
        let result = match command {
            AdminCommand::Doctor => json!({
                "mode": "synthetic",
                "mailbox": "synthetic@synthetic.invalid",
                "protocols": ["2025-11-25", "2026-07-28"],
                "approval_store": "ready"
            }),
            AdminCommand::List => json!(approvals.recent()?),
            AdminCommand::Preview { operation_id } => json!({
                "from": "sender@synthetic.invalid",
                "operation_id": operation_id,
                "message": approvals.preview(operation_id)?
            }),
            AdminCommand::Decide {
                operation_id,
                decision,
            } => {
                json!(approvals.decide(operation_id, decision)?)
            }
            AdminCommand::Receipt { operation_id } => json!(approvals.receipt(operation_id)?),
        };
        Ok(result)
    }

    pub fn expire(&self) -> Result<(), ApprovalError> {
        self.approvals().expire()
    }

    async fn send(self: &Arc<Self>, operation_id: Uuid) -> Result<Receipt, ToolFailure> {
        let outgoing = match self.approvals().claim(operation_id)? {
            Claim::Dispatch(outgoing) => outgoing,
            Claim::Receipt(receipt) => return Ok(receipt),
        };

        // The receipt was claimed before dispatch. A disconnected MCP caller must not
        // stop the dispatch worker or free the same approval for another submission.
        let gateway = Arc::clone(self);
        tokio::spawn(async move {
            let status = match gateway.mailbox.deliver(operation_id, outgoing).await {
                Delivery::Submitted => SendStatus::Submitted,
                Delivery::Unknown => SendStatus::Unknown,
            };
            gateway.approvals().finish(operation_id, status)
        })
        .await
        .map_err(|_| ToolFailure::OutcomeUnknown)?
        .map_err(|_| ToolFailure::OutcomeUnknown)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MailTool {
    Search,
    List,
    Read,
    Draft,
    Send,
}

impl MailTool {
    fn name(self) -> &'static str {
        match self {
            Self::Search => "search_emails",
            Self::List => "list_folders",
            Self::Read => "read_email",
            Self::Draft => "create_draft",
            Self::Send => "send_email",
        }
    }

    fn access(self) -> Access {
        match self {
            Self::Search | Self::List | Self::Read => Access::Read,
            Self::Draft | Self::Send => Access::Write,
        }
    }

    fn describe<T: JsonSchema>(self, description: &str) -> (Self, Tool) {
        let mut schema = schemars::schema_for!(T).to_value();
        // A tagged union has oneOf at the top. MCP still requires an object root.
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
        arguments: Option<JsonObject>,
    ) -> Result<CallToolResult, ToolFailure> {
        let arguments = Value::Object(arguments.unwrap_or_default());
        Ok(match self {
            Self::List => {
                let Empty {} = decode(arguments)?;
                json_result(json!({"folders": gateway.mailbox.list_folders().await}))
            }
            Self::Search => {
                let search: Search = decode(arguments)?;
                if !(1..=25).contains(&search.limit) || search.query.chars().count() > 200 {
                    return Err(ToolFailure::Arguments);
                }
                json_result(json!(gateway.mailbox.search(search).await))
            }
            Self::Read => {
                let reference: MailRef = decode(arguments)?;
                let message = gateway.mailbox.read(reference).await?;
                CallToolResult::success(vec![ContentBlock::text(message.project())])
            }
            Self::Draft => {
                let outgoing: Outgoing = decode(arguments)?;
                outgoing.validate()?;
                let reference = gateway.mailbox.create_draft(outgoing).await;
                json_result(json!({"status":"draft_created","reference":reference}))
            }
            Self::Send => {
                let receipt = match decode(arguments)? {
                    Send::Prepare { message } => {
                        message.validate()?;
                        gateway.approvals().prepare(message)?
                    }
                    Send::Execute { operation_id } => gateway.send(operation_id).await?,
                };
                let result = json!(receipt);
                match receipt.status {
                    SendStatus::Unknown | SendStatus::Denied | SendStatus::Expired => {
                        CallToolResult::error(vec![ContentBlock::text(result.to_string())])
                    }
                    _ => json_result(result),
                }
            }
        })
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Deserialize, JsonSchema)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
enum Send {
    Prepare { message: Outgoing },
    Execute { operation_id: Uuid },
}

#[derive(Debug, thiserror::Error)]
enum ToolFailure {
    #[error("invalid_arguments")]
    Arguments,
    #[error(transparent)]
    Mail(#[from] MailError),
    #[error(transparent)]
    Approval(#[from] ApprovalError),
    #[error("send_outcome_unknown")]
    OutcomeUnknown,
}

fn decode<T: DeserializeOwned>(value: Value) -> Result<T, ToolFailure> {
    serde_json::from_value(value).map_err(|_| ToolFailure::Arguments)
}

fn json_result(value: Value) -> CallToolResult {
    CallToolResult::success(vec![ContentBlock::text(value.to_string())])
}

#[derive(Clone)]
struct MailServer {
    gateway: Arc<Gateway>,
    access: Access,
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
        let offset = match request.as_ref().and_then(|page| page.cursor.as_deref()) {
            None => 0,
            Some("2") => 2,
            Some("4") if self.access == Access::Write => 4,
            Some(_) => return Err(ErrorData::invalid_params("invalid_cursor", None)),
        };

        let mut remaining = self
            .gateway
            .tools
            .iter()
            .filter(|(kind, _)| self.access == Access::Write || kind.access() == Access::Read)
            .skip(offset);
        let tools = remaining
            .by_ref()
            .take(PAGE_SIZE)
            .map(|(_, tool)| tool.clone())
            .collect();
        let next_cursor = remaining.next().map(|_| (offset + PAGE_SIZE).to_string());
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
        let kind = self
            .gateway
            .tools
            .iter()
            .map(|(kind, _)| *kind)
            .find(|kind| kind.name() == request.name.as_ref())
            .ok_or_else(|| ErrorData::invalid_params("unknown_tool", None))?;
        if self.access == Access::Read && kind.access() == Access::Write {
            return Ok(CallToolResult::error(vec![ContentBlock::text(
                r#"{"error":"write_scope_required"}"#,
            )])
            .into());
        }

        let result = tokio::select! {
            biased;
            _ = context.ct.cancelled() => return Err(ErrorData::internal_error("cancelled", None)),
            result = kind.call(&self.gateway, request.arguments) => result,
        };
        Ok(match result {
            Ok(result) => result,
            Err(error) => CallToolResult::error(vec![ContentBlock::text(
                json!({"error":error.to_string()}).to_string(),
            )]),
        }
        .into())
    }
}

type HttpMcp = StreamableHttpService<MailServer, LocalSessionManager>;

#[derive(Clone)]
struct McpRoutes {
    bearers: Arc<Bearers>,
    read: HttpMcp,
    write: HttpMcp,
}

pub(crate) fn router(gateway: Arc<Gateway>, bearers: Bearers) -> Router {
    let service = |access| {
        let config = StreamableHttpServerConfig::default()
            .with_allowed_hosts(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
            .with_json_response(true)
            .with_max_request_body_bytes(MCP_BODY_LIMIT)
            .with_stateless_protocol_metadata_required(true);
        let gateway = Arc::clone(&gateway);
        StreamableHttpService::new(
            move || {
                Ok(MailServer {
                    gateway: Arc::clone(&gateway),
                    access,
                })
            },
            Arc::new(LocalSessionManager::default()),
            config,
        )
    };
    let read = service(Access::Read);
    let write = service(Access::Write);
    Router::new()
        .route("/mcp", any(mcp_request))
        .with_state(McpRoutes {
            bearers: Arc::new(bearers),
            read,
            write,
        })
}

async fn mcp_request(State(routes): State<McpRoutes>, mut request: Request) -> Response {
    let service = match routes.bearers.check(request.headers()) {
        Some(Access::Read) => routes.read,
        Some(Access::Write) => routes.write,
        None => {
            return (
                StatusCode::UNAUTHORIZED,
                [(WWW_AUTHENTICATE, r#"Bearer realm="connectors-gateway""#)],
            )
                .into_response();
        }
    };
    if request.headers().contains_key(ORIGIN) {
        return StatusCode::FORBIDDEN.into_response();
    }
    request.headers_mut().remove(AUTHORIZATION);
    match service.oneshot(request).await {
        Ok(response) => response.into_response(),
        Err(error) => {
            let error: Infallible = error;
            match error {}
        }
    }
}
