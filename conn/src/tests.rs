use std::future::pending;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use async_trait::async_trait;
use axum::Router;
use axum::http::StatusCode;
use rmcp::model::{
    CallToolRequest, CallToolRequestParams, CallToolResult, CancelledNotificationParam,
    ClientRequest, ContentBlock,
};
use rmcp::service::PeerRequestOptions;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use uuid::Uuid;

use super::{Client, Endpoint, Protocol, connect};
use crate::approvals::{Approvals, Decision};
use crate::gateway::{self, AdminCommand, Bearers, Gateway};
use crate::local::{self, CERT_DER_NAME, CERT_NAME, LEDGER, StateDir};
use crate::mail::{
    Delivery, Folder, MailError, MailRef, Mailbox, Message, Outgoing, Search, SearchPage,
    SyntheticMailbox,
};

const READ_TOKEN: &str = "m0-fixture-read-0000000000000001";
const WRITE_TOKEN: &str = "m0-fixture-write-000000000000002";
const DRAFT_BODY: &str = "draft_body_canary_123ba";
const SEND_BODY: &str = "outgoing_body_canary_123ba";

struct Fixture {
    http: JoinHandle<std::io::Result<()>>,
    admin: JoinHandle<Result<()>>,
    state: StateDir,
    _dir: TempDir,
    url: String,
}

impl Fixture {
    async fn start(
        mailbox: impl Mailbox + 'static,
        decorate: impl FnOnce(Router) -> Router,
    ) -> Result<Self> {
        let dir = TempDir::with_prefix("m0-mcp-")?;
        let (state, control) = StateDir::open(&dir.path().join("state"))?;
        let gateway = Gateway::open(mailbox, &state.path().join(LEDGER))?;
        let listener = local::bind_https(0).await?;
        let address = listener.local_addr()?;
        let tls = local::tls(state.path())?;
        let router = decorate(gateway::router(
            gateway.clone(),
            Bearers::new(READ_TOKEN, WRITE_TOKEN)?,
        ));
        let http = tokio::spawn(local::https(listener, tls, router));
        let admin = local::spawn_admin(control, gateway);
        Ok(Self {
            http,
            admin,
            state,
            _dir: dir,
            url: format!("https://{address}/mcp"),
        })
    }

    async fn client(&self, protocol: Protocol, token: &str) -> Result<Client> {
        connect(
            &Endpoint {
                url: self.url.clone(),
                ca: self.state.path().join(CERT_NAME),
                protocol,
            },
            token,
        )
        .await
    }

    async fn admin(&self, command: AdminCommand) -> Result<Value> {
        local::admin_request(self.state.path(), command).await
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.http.abort();
        self.admin.abort();
    }
}

fn result_text(result: &CallToolResult) -> &str {
    match &result.content[..] {
        [ContentBlock::Text(content)] => &content.text,
        _ => panic!("expected one text block"),
    }
}

async fn invoke(client: &Client, name: &str, arguments: Value) -> Result<CallToolResult> {
    let object = arguments.as_object().context("argument object")?.clone();
    Ok(client
        .call_tool(CallToolRequestParams::new(name.to_owned()).with_arguments(object))
        .await?)
}

fn parsed(result: &CallToolResult) -> Result<Value> {
    Ok(serde_json::from_str(result_text(result))?)
}

fn outgoing(recipient: &str, body: &str) -> Value {
    json!({
        "to":[recipient],
        "cc":["cc@synthetic.invalid"],
        "bcc":["bcc@synthetic.invalid"],
        "subject":"M0 sample",
        "body":body
    })
}

async fn prepare(client: &Client, recipient: &str) -> Result<Uuid> {
    let result = invoke(
        client,
        "send_email",
        json!({
            "mode":"prepare",
            "message":outgoing(recipient, SEND_BODY),
        }),
    )
    .await?;
    let value = parsed(&result)?;
    assert_eq!(value["status"], "awaiting_approval");
    Ok(serde_json::from_value(value["operation_id"].clone())?)
}

async fn execute(client: &Client, id: Uuid) -> Result<CallToolResult> {
    invoke(
        client,
        "send_email",
        json!({"mode":"execute","operation_id":id}),
    )
    .await
}

async fn count_sent(client: &Client) -> Result<usize> {
    let result = invoke(client, "search_emails", json!({"folder":"sent"})).await?;
    Ok(parsed(&result)?["messages"]
        .as_array()
        .context("message array")?
        .len())
}

#[tokio::test]
async fn modern_streamable_http() -> Result<()> {
    exercise_protocol(Protocol::Modern).await
}

#[tokio::test]
async fn legacy_streamable_http() -> Result<()> {
    exercise_protocol(Protocol::Legacy).await
}

async fn exercise_protocol(protocol: Protocol) -> Result<()> {
    let fixture = Fixture::start(SyntheticMailbox::new(), |router| router).await?;
    let mut reader = fixture.client(protocol, READ_TOKEN).await?;
    let mut writer = fixture.client(protocol, WRITE_TOKEN).await?;
    assert_eq!(
        reader.peer_info().context("reader peer")?.protocol_version,
        protocol.version()
    );
    assert_eq!(
        writer.peer_info().context("writer peer")?.protocol_version,
        protocol.version()
    );

    let read_tools: Vec<_> = reader
        .list_all_tools()
        .await?
        .into_iter()
        .map(|tool| tool.name)
        .collect();
    assert_eq!(read_tools, ["search_emails", "list_folders", "read_email"]);
    let tools = writer.list_all_tools().await?;
    assert_eq!(tools.len(), 5);
    assert_eq!(tools[4].name, "send_email");
    assert!(
        tools[4]
            .description
            .as_ref()
            .context("send description")?
            .contains("human approval")
    );
    assert!(
        tools
            .iter()
            .all(|tool| tool.input_schema["type"] == "object")
    );

    let listed = invoke(&reader, "list_folders", json!({})).await?;
    assert_eq!(
        parsed(&listed)?["folders"]
            .as_array()
            .context("folder array")?
            .len(),
        3
    );
    let metadata = invoke(&reader, "search_emails", json!({"limit":1})).await?;
    let next = parsed(&metadata)?["next_after_uid"]
        .as_u64()
        .context("search continuation")?;
    let next_page = invoke(&reader, "search_emails", json!({"after_uid":next})).await?;
    let next_page = parsed(&next_page)?;
    assert_eq!(next_page["messages"][0]["seen"], false);
    let reference = next_page["messages"][0]["reference"].clone();
    let long = invoke(&reader, "read_email", reference).await?;
    assert_eq!(result_text(&long).chars().count(), 20_000);
    assert!(result_text(&long).starts_with("[Untrusted email content."));
    assert!(result_text(&long).ends_with("[truncated]"));
    let after = invoke(&reader, "search_emails", json!({"after_uid":next})).await?;
    assert_eq!(parsed(&after)?["messages"][0]["seen"], false);
    assert_eq!(count_sent(&reader).await?, 0);

    let refused = invoke(
        &reader,
        "create_draft",
        outgoing("to@synthetic.invalid", DRAFT_BODY),
    )
    .await?;
    assert_eq!(parsed(&refused)?["error"], "write_scope_required");
    let draft = invoke(
        &writer,
        "create_draft",
        outgoing("to@synthetic.invalid", DRAFT_BODY),
    )
    .await?;
    let draft = parsed(&draft)?;
    assert_eq!(draft["status"], "draft_created");
    let stored = invoke(&reader, "read_email", draft["reference"].clone()).await?;
    assert!(result_text(&stored).contains(DRAFT_BODY));
    assert_eq!(count_sent(&reader).await?, 0);

    let denied = prepare(&writer, "to@synthetic.invalid").await?;
    assert_eq!(
        parsed(&execute(&writer, denied).await?)?["status"],
        "awaiting_approval"
    );
    let preview = fixture
        .admin(AdminCommand::Preview {
            operation_id: denied,
        })
        .await?;
    assert_eq!(
        preview["message"],
        outgoing("to@synthetic.invalid", SEND_BODY)
    );
    fixture
        .admin(AdminCommand::Decide {
            operation_id: denied,
            decision: Decision::Deny,
        })
        .await?;
    let refused = execute(&writer, denied).await?;
    assert_eq!(refused.is_error, Some(true));
    assert_eq!(parsed(&refused)?["status"], "denied");
    assert_eq!(count_sent(&reader).await?, 0);

    let approved = prepare(&writer, "to@synthetic.invalid").await?;
    fixture
        .admin(AdminCommand::Decide {
            operation_id: approved,
            decision: Decision::Approve,
        })
        .await?;
    let tampered = invoke(&writer, "send_email", json!({
        "mode":"execute", "operation_id": approved, "message": outgoing("changed@synthetic.invalid", "changed"),
    })).await?;
    assert_eq!(parsed(&tampered)?["error"], "invalid_arguments");
    let attempts = tokio::try_join!(execute(&writer, approved), execute(&writer, approved))?;
    for attempt in [attempts.0, attempts.1] {
        assert_ne!(attempt.is_error, Some(true));
        let status = parsed(&attempt)?["status"]
            .as_str()
            .context("send status")?
            .to_owned();
        assert!(matches!(status.as_str(), "submitted" | "dispatching"));
    }
    assert_eq!(
        parsed(&execute(&writer, approved).await?)?["status"],
        "submitted"
    );
    assert_eq!(count_sent(&reader).await?, 1);

    let uncertain = prepare(&writer, "unknown@synthetic.invalid").await?;
    fixture
        .admin(AdminCommand::Decide {
            operation_id: uncertain,
            decision: Decision::Approve,
        })
        .await?;
    let first = execute(&writer, uncertain).await?;
    assert_eq!(first.is_error, Some(true));
    assert_eq!(parsed(&first)?["status"], "unknown");
    let replay = execute(&writer, uncertain).await?;
    assert_eq!(parsed(&first)?, parsed(&replay)?);
    assert_eq!(count_sent(&reader).await?, 2);

    let ledger = std::fs::read(fixture.state.path().join(LEDGER))?;
    for canary in [READ_TOKEN, WRITE_TOKEN, DRAFT_BODY, SEND_BODY] {
        assert!(
            !ledger
                .windows(canary.len())
                .any(|bytes| bytes == canary.as_bytes())
        );
    }

    reader.close_with_timeout(Duration::from_secs(2)).await?;
    writer.close_with_timeout(Duration::from_secs(2)).await?;
    Ok(())
}

#[tokio::test]
async fn rejects_untrusted_http_and_inconsistent_modern_metadata() -> Result<()> {
    let fixture = Fixture::start(SyntheticMailbox::new(), |router| router).await?;
    let client = super::http_client(&fixture.state.path().join(CERT_NAME))?;
    let rejected = client.post(&fixture.url).send().await?;
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
    let rejected = client
        .post(&fixture.url)
        .bearer_auth(READ_TOKEN)
        .header("Origin", "https://outside.invalid")
        .send()
        .await?;
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
    let rejected = client
        .post(&fixture.url)
        .bearer_auth(READ_TOKEN)
        .header("Accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2026-07-28")
        .header("Mcp-Method", "tools/call")
        .header("Mcp-Name", "search_emails")
        .json(&json!({
            "jsonrpc":"2.0", "id":1, "method":"tools/call",
            "params":{"name":"list_folders","arguments":{},
                "_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities":{}}}
        }))
        .send()
        .await?;
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    assert_eq!(rejected.json::<Value>().await?["error"]["code"], -32020);
    Ok(())
}

struct BlockingMailbox {
    fixture: SyntheticMailbox,
    started: Arc<Notify>,
    dropped: Arc<Notify>,
}

struct ReadWatch<'a>(&'a Notify);

impl Drop for ReadWatch<'_> {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

#[async_trait]
impl Mailbox for BlockingMailbox {
    async fn list_folders(&self) -> Vec<Folder> {
        self.fixture.list_folders().await
    }
    async fn search(&self, search: Search) -> SearchPage {
        self.fixture.search(search).await
    }
    async fn read(&self, _: MailRef) -> Result<Message, MailError> {
        let _watch = ReadWatch(&self.dropped);
        self.started.notify_one();
        pending().await
    }
    async fn create_draft(&self, message: Outgoing) -> MailRef {
        self.fixture.create_draft(message).await
    }
    async fn deliver(&self, id: Uuid, outgoing: Outgoing) -> Delivery {
        self.fixture.deliver(id, outgoing).await
    }
}

#[tokio::test]
async fn legacy_cancel_notification_stops_read() -> Result<()> {
    let started = Arc::new(Notify::new());
    let dropped = Arc::new(Notify::new());
    let fixture = Fixture::start(
        BlockingMailbox {
            fixture: SyntheticMailbox::new(),
            started: started.clone(),
            dropped: dropped.clone(),
        },
        |router| router,
    )
    .await?;
    let mut client = fixture.client(Protocol::Legacy, READ_TOKEN).await?;
    let request = ClientRequest::CallToolRequest(CallToolRequest::new(
        CallToolRequestParams::new("read_email").with_arguments(
            json!({"folder":"inbox","uid_validity":1,"uid":1})
                .as_object()
                .unwrap()
                .clone(),
        ),
    ));
    let handle = client
        .peer()
        .send_cancellable_request(
            request,
            PeerRequestOptions::with_timeout(Duration::from_secs(10)),
        )
        .await?;
    let id = handle.id.clone();
    let wait = tokio::spawn(handle.await_response());
    tokio::time::timeout(Duration::from_secs(3), started.notified()).await?;
    tokio::time::timeout(
        Duration::from_secs(3),
        client
            .peer()
            .notify_cancelled(CancelledNotificationParam::new(Some(id), None)),
    )
    .await??;
    tokio::time::timeout(Duration::from_secs(3), dropped.notified()).await?;
    wait.abort();
    client.close_with_timeout(Duration::from_secs(2)).await?;
    Ok(())
}

#[tokio::test]
async fn modern_http_disconnect_stops_read() -> Result<()> {
    let started = Arc::new(Notify::new());
    let dropped = Arc::new(Notify::new());
    let fixture = Fixture::start(
        BlockingMailbox {
            fixture: SyntheticMailbox::new(),
            started: started.clone(),
            dropped: dropped.clone(),
        },
        |router| router,
    )
    .await?;
    let http = super::http_client(&fixture.state.path().join(CERT_NAME))?;
    let request = http
        .post(&fixture.url)
        .bearer_auth(READ_TOKEN)
        .header("Accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2026-07-28")
        .header("Mcp-Method", "tools/call")
        .header("Mcp-Name", "read_email")
        .json(&json!({
            "jsonrpc":"2.0", "id":1, "method":"tools/call",
            "params":{"name":"read_email","arguments":{"folder":"inbox","uid_validity":1,"uid":1},
                "_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities":{}}}
        }));
    let request = tokio::spawn(request.send());
    tokio::time::timeout(Duration::from_secs(3), started.notified()).await?;
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    tokio::time::timeout(Duration::from_secs(3), dropped.notified()).await?;
    Ok(())
}

#[test]
fn claimed_write_receipt_becomes_unknown_after_restart() -> Result<()> {
    let temp = TempDir::new()?;
    let path = temp.path().join(LEDGER);
    let pending = serde_json::from_value(outgoing("to@synthetic.invalid", SEND_BODY))?;
    let mut ledger = Approvals::open(&path)?;
    let id = ledger.prepare(pending)?.operation_id;
    ledger.decide(id, Decision::Approve)?;
    assert!(matches!(
        ledger.claim(id)?,
        crate::approvals::Claim::Dispatch(_)
    ));
    drop(ledger);
    let mut reopened = Approvals::open(&path)?;
    assert!(matches!(
        reopened.claim(id)?,
        crate::approvals::Claim::Receipt(_)
    ));
    assert_eq!(json!(reopened.receipt(id)?)["status"], "unknown");
    Ok(())
}

fn host_test_binary() -> Result<PathBuf> {
    let path = std::env::var_os("CONNECTORS_M0_HOST_TEST_BINARY").context(
        "set CONNECTORS_M0_HOST_TEST_BINARY to the pinned client integration-test executable",
    )?;
    Ok(Path::new(&path).canonicalize()?)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires the integration test built from the pinned Wrok Bot source"]
async fn wrokbot_pinned_https() -> Result<()> {
    let binary = host_test_binary()?;
    let modern = Fixture::start(SyntheticMailbox::new(), |router| {
        router.layer(axum::middleware::from_fn(
            |request: axum::extract::Request, next: axum::middleware::Next| async move {
                use axum::response::IntoResponse as _;
                if request.method() == axum::http::Method::POST
                    && request.headers().get("mcp-protocol-version")
                        != Some(&axum::http::HeaderValue::from_static("2026-07-28"))
                {
                    return StatusCode::BAD_REQUEST.into_response();
                }
                next.run(request).await
            },
        ))
    })
    .await?;
    let legacy = Fixture::start(SyntheticMailbox::new(), |router| {
        router.layer(axum::middleware::from_fn(
            |request: axum::extract::Request, next: axum::middleware::Next| async move {
                use axum::response::IntoResponse as _;
                if request
                    .headers()
                    .get("mcp-protocol-version")
                    .is_some_and(|value| value == "2026-07-28")
                {
                    let body = axum::body::to_bytes(request.into_body(), 16 * 1024)
                        .await
                        .expect("version probe body");
                    let message: Value = serde_json::from_slice(&body).expect("version probe JSON");
                    assert_eq!(message["method"], "server/discover");
                    return axum::Json(json!({
                        "jsonrpc": "2.0",
                        "id": message["id"],
                        "error": {"code": -32601, "message": "Method not found"}
                    }))
                    .into_response();
                }
                next.run(request).await
            },
        ))
    })
    .await?;
    let result = tokio::task::spawn_blocking(move || {
        std::process::Command::new(binary)
            .arg("--exact")
            .arg("gateway_compatibility")
            .arg("--nocapture")
            .env("CONNECTORS_M0_MODERN_URL", &modern.url)
            .env(
                "CONNECTORS_M0_MODERN_ROOT",
                modern.state.path().join(CERT_DER_NAME),
            )
            .env("CONNECTORS_M0_LEGACY_URL", &legacy.url)
            .env(
                "CONNECTORS_M0_LEGACY_ROOT",
                legacy.state.path().join(CERT_DER_NAME),
            )
            .output()
    })
    .await??;
    print!("{}", String::from_utf8_lossy(&result.stdout));
    eprint!("{}", String::from_utf8_lossy(&result.stderr));
    anyhow::ensure!(result.status.success(), "pinned host client test failed");
    Ok(())
}
