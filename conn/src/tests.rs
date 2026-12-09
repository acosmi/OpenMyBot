use std::future::pending;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use async_trait::async_trait;
use axum::Router;
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rmcp::ServiceExt as _;
use rmcp::model::{
    CallToolRequest, CallToolRequestParams, CallToolResult, CancelledNotificationParam,
    ClientCapabilities, ClientInfo, ClientRequest, ContentBlock, Implementation,
    PaginatedRequestParams,
};
use rmcp::service::PeerRequestOptions;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{Client, Endpoint, Protocol, connect, doctor_direct, resolve_tls_and_hosts};
use crate::approvals::{Approvals, Decision};
use crate::config::{
    Access, AccountId, AccountProfile, AppConfig, ApprovalMode, BearerRegistry, BearerSecret,
    EmailAddress, SessionScope,
};
use crate::gateway::{self, AdminCommand, DEFAULT_TOOL_PAGE_SIZE, Gateway, MailServer};
use crate::local::{self, CERT_DER_NAME, CERT_NAME, LEDGER, StateDir, TlsSource};
use crate::mail::{
    Delivery, Folder, MailError, MailRef, Mailbox, Message, OutgoingInput, OutgoingMessage,
    SearchPage, SearchQuery, SyntheticMailbox,
};
use crate::vault::{LocalVault, VAULT_DATA_NAME, VAULT_KEY_NAME, VaultError, VaultKey};

const READ_TOKEN: &str = "m0-fixture-read-0000000000000001";
const WRITE_TOKEN: &str = "m0-fixture-write-000000000000002";
const ACCT_A_TOKEN: &str = "m1-fixture-acct-a-00000000000001";
const ACCT_B_TOKEN: &str = "m1-fixture-acct-b-00000000000002";
const MULTI_TOKEN: &str = "m1-fixture-multi-000000000000003";
const DRAFT_BODY: &str = "draft_body_canary_123ba";
const SEND_BODY: &str = "outgoing_body_canary_123ba";

fn secret(raw: &str) -> BearerSecret {
    BearerSecret::parse(Zeroizing::new(raw.to_owned())).expect("valid test bearer")
}

struct Fixture {
    http: JoinHandle<std::io::Result<()>>,
    admin: JoinHandle<Result<()>>,
    state: StateDir,
    _dir: TempDir,
    url: String,
    addr: std::net::SocketAddr,
}

impl Fixture {
    async fn start(
        mailbox: impl Mailbox + 'static,
        decorate: impl FnOnce(Router) -> Router,
    ) -> Result<Self> {
        let profile = AccountProfile::synthetic(
            AccountId::synthetic_default(),
            EmailAddress::parse("sender@synthetic.invalid")?,
            ApprovalMode::GatewayEnforced,
        );
        Self::start_with_options(
            vec![(profile, Box::new(mailbox))],
            BearerRegistry::read_write_pair(
                secret(READ_TOKEN),
                secret(WRITE_TOKEN),
                vec![AccountId::synthetic_default()],
            )?,
            DEFAULT_TOOL_PAGE_SIZE,
            TlsSource::DevSelfSigned,
            vec!["127.0.0.1".to_owned(), "localhost".to_owned()],
            decorate,
        )
        .await
    }

    async fn start_with_options(
        accounts: Vec<(AccountProfile, Box<dyn Mailbox>)>,
        bearers: BearerRegistry,
        tool_page_size: usize,
        tls_source: TlsSource,
        allowed_hosts: Vec<String>,
        decorate: impl FnOnce(Router) -> Router,
    ) -> Result<Self> {
        let dir = TempDir::with_prefix("m1-mcp-")?;
        let (state, control) = StateDir::open(&dir.path().join("state"))?;
        let gateway =
            Gateway::open_accounts(accounts, &state.path().join(LEDGER), tool_page_size, true)?;
        let listener = local::bind_https(0).await?;
        let addr = listener.local_addr()?;
        let tls = local::tls(state.path(), &tls_source)?;
        let router = decorate(gateway::router(gateway.clone(), bearers, allowed_hosts));
        let http = tokio::spawn(local::https(listener, tls, router));
        let admin = local::spawn_admin(control, gateway);
        Ok(Self {
            http,
            admin,
            state,
            _dir: dir,
            url: format!("https://{addr}/mcp"),
            addr,
        })
    }

    async fn client(&self, protocol: Protocol, token: &str) -> Result<Client> {
        connect(
            &Endpoint {
                url: self.url.clone(),
                ca: self.state.path().join(CERT_NAME),
                protocol,
            },
            &secret(token),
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
        "subject":"M1 sample",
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
    assert_eq!(value["delivered"], false);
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
    for tool in &tools {
        assert_eq!(tool.input_schema["type"], "object");
        assert!(tool.description.as_deref().unwrap_or_default().len() < 512);
        assert!(serde_json::to_vec(&tool.input_schema)?.len() < 8 * 1024);
    }

    let listed = invoke(&reader, "list_folders", json!({})).await?;
    let listed_json = parsed(&listed)?;
    assert_eq!(listed_json["account"], "default");
    assert_eq!(
        listed_json["folders"]
            .as_array()
            .context("folder array")?
            .len(),
        3
    );
    assert_eq!(listed_json["folders"][0]["display_name"], "INBOX");

    // Newest-first descending UID pagination (UID 3 -> UID 2 -> UID 1).
    let page1 = parsed(&invoke(&reader, "search_emails", json!({"limit":1})).await?)?;
    assert_eq!(page1["messages"][0]["reference"]["uid"], 3);
    assert_eq!(page1["messages"][0]["date"], "2026-12-05T18:15:00Z");
    assert_eq!(page1["messages"][0]["cc"][0], "ops@synthetic.invalid");
    assert_eq!(
        page1["messages"][0]["reply_to"],
        "reply-bob@synthetic.invalid"
    );
    assert_eq!(
        page1["messages"][0]["attachments"][0]["filename"],
        "发票.pdf"
    );
    let next_before = page1["next_before_uid"]
        .as_u64()
        .context("descending continuation")?;
    assert_eq!(next_before, 3);

    let page2 = parsed(
        &invoke(
            &reader,
            "search_emails",
            json!({"before_uid": next_before, "limit": 1}),
        )
        .await?,
    )?;
    assert_eq!(page2["messages"][0]["reference"]["uid"], 2);
    assert_eq!(page2["messages"][0]["seen"], false);
    assert_eq!(page2["next_before_uid"], 2);

    let page3 = parsed(
        &invoke(
            &reader,
            "search_emails",
            json!({"before_uid": 2, "limit": 5}),
        )
        .await?,
    )?;
    assert_eq!(page3["messages"][0]["reference"]["uid"], 1);
    assert!(page3["next_before_uid"].is_null());

    // Structured filters: unseen_only, date range, from, subject (Unicode), query.
    let unseen = parsed(&invoke(&reader, "search_emails", json!({"unseen_only": true})).await?)?;
    assert_eq!(unseen["messages"].as_array().unwrap().len(), 2);
    let dated = parsed(
        &invoke(
            &reader,
            "search_emails",
            json!({"since_date": "2026-12-02", "before_date": "2026-12-05"}),
        )
        .await?,
    )?;
    assert_eq!(dated["messages"].as_array().unwrap().len(), 1);
    assert_eq!(dated["messages"][0]["reference"]["uid"], 2);
    let cn_subject = parsed(
        &invoke(
            &reader,
            "search_emails",
            json!({"from": "bob@", "subject": "季度总结"}),
        )
        .await?,
    )?;
    assert_eq!(cn_subject["messages"].as_array().unwrap().len(), 1);
    assert_eq!(cn_subject["messages"][0]["reference"]["uid"], 3);

    // Invalid date / reversed range rejected at boundary.
    let bad_date = invoke(
        &reader,
        "search_emails",
        json!({"since_date": "2026-02-30"}),
    )
    .await?;
    assert_eq!(bad_date.is_error, Some(true));
    let bad_range = invoke(
        &reader,
        "search_emails",
        json!({"since_date": "2026-12-06", "before_date": "2026-12-01"}),
    )
    .await?;
    assert_eq!(bad_range.is_error, Some(true));

    // Read UID 2 (long message): bounded 20,000 Unicode chars, headers + attachment, preserves unseen.
    let reference = page2["messages"][0]["reference"].clone();
    let long = invoke(&reader, "read_email", reference).await?;
    let long_text = result_text(&long);
    assert_eq!(long_text.chars().count(), 20_000);
    assert!(long_text.starts_with("[Untrusted email content."));
    assert!(long_text.contains("Attachments: report.pdf (application/pdf, 12345 bytes)"));
    assert!(long_text.ends_with("[truncated]"));
    let after = parsed(
        &invoke(
            &reader,
            "search_emails",
            json!({"before_uid": 3, "limit": 1}),
        )
        .await?,
    )?;
    assert_eq!(after["messages"][0]["seen"], false);
    assert_eq!(count_sent(&reader).await?, 0);

    // Write scope enforcement & draft with reply_to threading headers.
    let refused = invoke(
        &reader,
        "create_draft",
        outgoing("to@synthetic.invalid", DRAFT_BODY),
    )
    .await?;
    assert_eq!(parsed(&refused)?["error"], "write_scope_required");

    let mut draft_args = outgoing("bob@synthetic.invalid", DRAFT_BODY);
    draft_args["reply_to"] = json!({"folder": "inbox", "uid_validity": 1, "uid": 3});
    let draft = parsed(&invoke(&writer, "create_draft", draft_args).await?)?;
    assert_eq!(draft["status"], "draft_created");
    assert_eq!(draft["in_reply_to"], "<msg-3@synthetic.invalid>");
    assert_eq!(
        draft["references"],
        json!(["<root-0@synthetic.invalid>", "<msg-3@synthetic.invalid>"])
    );
    let stored = invoke(&reader, "read_email", draft["reference"].clone()).await?;
    let stored_text = result_text(&stored);
    assert!(stored_text.contains(DRAFT_BODY));
    assert!(stored_text.contains("In-Reply-To: <msg-3@synthetic.invalid>"));
    assert!(
        stored_text.contains("References: <root-0@synthetic.invalid> <msg-3@synthetic.invalid>")
    );
    assert_eq!(count_sent(&reader).await?, 0);

    // GatewayEnforced: Denied returns is_error = false with delivered = false (never CommitState::Unknown).
    let denied = prepare(&writer, "to@synthetic.invalid").await?;
    assert_eq!(
        parsed(&execute(&writer, denied).await?)?["status"],
        "awaiting_approval"
    );
    let preview = fixture
        .admin(AdminCommand::Preview {
            operation_id: denied,
            account: None,
        })
        .await?;
    assert_eq!(preview["account_id"], "default");
    assert_eq!(preview["from"], "sender@synthetic.invalid");
    assert_eq!(preview["message"]["body"], SEND_BODY);
    fixture
        .admin(AdminCommand::Decide {
            operation_id: denied,
            decision: Decision::Deny,
            account: None,
        })
        .await?;
    let refused = execute(&writer, denied).await?;
    assert_ne!(
        refused.is_error,
        Some(true),
        "Denied is deterministic non-delivery and must not set is_error=true"
    );
    let refused_json = parsed(&refused)?;
    assert_eq!(refused_json["status"], "denied");
    assert_eq!(refused_json["delivered"], false);
    assert_eq!(count_sent(&reader).await?, 0);

    // Approved: tampered execute rejected, concurrent execute delivers once, replay returns submitted.
    let approved = prepare(&writer, "to@synthetic.invalid").await?;
    fixture
        .admin(AdminCommand::Decide {
            operation_id: approved,
            decision: Decision::Approve,
            account: None,
        })
        .await?;
    let tampered = invoke(
        &writer,
        "send_email",
        json!({
            "mode":"execute",
            "operation_id": approved,
            "message": outgoing("changed@synthetic.invalid", "changed"),
        }),
    )
    .await?;
    assert_eq!(parsed(&tampered)?["error"], "invalid_arguments");
    let attempts = tokio::try_join!(execute(&writer, approved), execute(&writer, approved))?;
    for attempt in [attempts.0, attempts.1] {
        assert_ne!(attempt.is_error, Some(true));
        let body = parsed(&attempt)?;
        let status = body["status"].as_str().context("send status")?;
        assert!(matches!(status, "submitted" | "dispatching"));
        if status == "dispatching" {
            assert!(body.get("delivered").is_none());
        } else {
            assert_eq!(body["delivered"], true);
        }
    }
    let final_receipt = parsed(&execute(&writer, approved).await?)?;
    assert_eq!(final_receipt["status"], "submitted");
    assert_eq!(final_receipt["delivered"], true);
    assert_eq!(count_sent(&reader).await?, 1);

    // Unknown delivery: ONLY Unknown sets is_error = true; replay returns identical receipt.
    let uncertain = prepare(&writer, "unknown@synthetic.invalid").await?;
    fixture
        .admin(AdminCommand::Decide {
            operation_id: uncertain,
            decision: Decision::Approve,
            account: None,
        })
        .await?;
    let first = execute(&writer, uncertain).await?;
    assert_eq!(first.is_error, Some(true));
    assert_eq!(parsed(&first)?["status"], "unknown");
    assert!(parsed(&first)?.get("delivered").is_none());
    let replay = execute(&writer, uncertain).await?;
    assert_eq!(replay.is_error, Some(true));
    assert_eq!(parsed(&first)?, parsed(&replay)?);
    assert_eq!(count_sent(&reader).await?, 2);

    // Verify SQLite ledger has zero secret/body canaries.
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
async fn tool_list_generic_pagination() -> Result<()> {
    // Default page size 50 returns all 5 tools in a single page with no cursor.
    let default_fixture = Fixture::start(SyntheticMailbox::new(), |router| router).await?;
    let mut writer_default = default_fixture
        .client(Protocol::Modern, WRITE_TOKEN)
        .await?;
    let single = writer_default.list_tools(None).await?;
    assert_eq!(single.tools.len(), 5);
    assert!(single.next_cursor.is_none());
    writer_default
        .close_with_timeout(Duration::from_secs(2))
        .await?;

    // Small configured page size exercises generic integer offset cursor pagination.
    let profile = AccountProfile::synthetic(
        AccountId::synthetic_default(),
        EmailAddress::parse("sender@synthetic.invalid")?,
        ApprovalMode::GatewayEnforced,
    );
    let paged_fixture = Fixture::start_with_options(
        vec![(profile, Box::new(SyntheticMailbox::new()))],
        BearerRegistry::read_write_pair(
            secret(READ_TOKEN),
            secret(WRITE_TOKEN),
            vec![AccountId::synthetic_default()],
        )?,
        2,
        TlsSource::DevSelfSigned,
        vec!["127.0.0.1".to_owned(), "localhost".to_owned()],
        |router| router,
    )
    .await?;
    let mut writer = paged_fixture.client(Protocol::Modern, WRITE_TOKEN).await?;
    let p1 = writer.list_tools(None).await?;
    assert_eq!(p1.tools.len(), 2);
    assert_eq!(p1.next_cursor.as_deref(), Some("2"));
    let p2 = writer
        .list_tools(Some(
            PaginatedRequestParams::default().with_cursor(Some("2".to_owned())),
        ))
        .await?;
    assert_eq!(p2.tools.len(), 2);
    assert_eq!(p2.next_cursor.as_deref(), Some("4"));
    let p3 = writer
        .list_tools(Some(
            PaginatedRequestParams::default().with_cursor(Some("4".to_owned())),
        ))
        .await?;
    assert_eq!(p3.tools.len(), 1);
    assert!(p3.next_cursor.is_none());

    for bad in ["0", "01", "5", "99", "not-a-number"] {
        let err = writer
            .list_tools(Some(
                PaginatedRequestParams::default().with_cursor(Some(bad.to_owned())),
            ))
            .await
            .unwrap_err();
        assert!(
            format!("{err:?}").contains("invalid_cursor"),
            "cursor {bad:?} should fail with invalid_cursor: {err:?}"
        );
    }
    writer.close_with_timeout(Duration::from_secs(2)).await?;
    Ok(())
}

#[tokio::test]
async fn mcp_stdio_roundtrip_and_read_only_scoping() -> Result<()> {
    let dir = TempDir::with_prefix("m1-stdio-")?;
    let acct = AccountId::parse("work")?;
    let profile = AccountProfile::synthetic(
        acct.clone(),
        EmailAddress::parse("work@synthetic.invalid")?,
        ApprovalMode::HostDelegated,
    );
    let gateway = Gateway::open_single(
        profile,
        SyntheticMailbox::for_account(acct.clone(), EmailAddress::parse("work@synthetic.invalid")?),
        &dir.path().join(LEDGER),
        false,
    )?;

    // Full write stdio session (HostDelegated single-step send).
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server = MailServer::new(
        Arc::clone(&gateway),
        SessionScope::new(Access::Write, vec![acct.clone()])?,
    );
    let server_task = tokio::spawn(async move {
        let running = server.serve(server_io).await?;
        running.waiting().await?;
        Ok::<_, anyhow::Error>(())
    });
    let client_info = ClientInfo::new(
        ClientCapabilities::default(),
        Implementation::new("stdio-test-client", "0.1.0"),
    );
    let mut client = client_info.serve(client_io).await?;
    let tools = client.list_all_tools().await?;
    assert_eq!(tools.len(), 5);
    let folders = parsed(&invoke(&client, "list_folders", json!({})).await?)?;
    assert_eq!(folders["account"], "work");
    assert_eq!(folders["folders"].as_array().unwrap().len(), 3);

    let sent = invoke(
        &client,
        "send_email",
        json!({
            "to": ["peer@synthetic.invalid"],
            "subject": "Stdio single-step",
            "body": "Sent via stdio",
            "reply_to": {"folder": "inbox", "uid_validity": 1, "uid": 3},
            "idempotency_key": "stdio-key-1"
        }),
    )
    .await?;
    assert_ne!(sent.is_error, Some(true));
    let sent_json = parsed(&sent)?;
    assert_eq!(sent_json["status"], "submitted");
    assert_eq!(sent_json["delivered"], true);
    assert_eq!(sent_json["account_id"], "work");
    client.close_with_timeout(Duration::from_secs(2)).await?;
    server_task.await??;

    // Read-only stdio session (--read-only): only 3 tools, writes blocked.
    let (ro_client_io, ro_server_io) = tokio::io::duplex(64 * 1024);
    let ro_server = MailServer::new(
        Arc::clone(&gateway),
        SessionScope::new(Access::Read, vec![acct])?,
    );
    let ro_task = tokio::spawn(async move {
        let running = ro_server.serve(ro_server_io).await?;
        running.waiting().await?;
        Ok::<_, anyhow::Error>(())
    });
    let ro_client_info = ClientInfo::new(
        ClientCapabilities::default(),
        Implementation::new("stdio-ro-client", "0.1.0"),
    );
    let mut ro_client = ro_client_info.serve(ro_client_io).await?;
    let ro_tools: Vec<_> = ro_client
        .list_all_tools()
        .await?
        .into_iter()
        .map(|t| t.name)
        .collect();
    assert_eq!(ro_tools, ["search_emails", "list_folders", "read_email"]);
    let blocked = invoke(
        &ro_client,
        "send_email",
        json!({
            "to": ["peer@synthetic.invalid"],
            "subject": "Blocked",
            "body": "Should fail"
        }),
    )
    .await?;
    assert_eq!(blocked.is_error, Some(true));
    assert_eq!(parsed(&blocked)?["error"], "write_scope_required");
    ro_client.close_with_timeout(Duration::from_secs(2)).await?;
    ro_task.await??;
    Ok(())
}

#[tokio::test]
async fn external_tls_cert_and_allowed_host_enforcement() -> Result<()> {
    let dir = TempDir::with_prefix("m1-ext-tls-")?;

    // Verify CLI TLS/host resolution guardrails.
    let cfg = AppConfig::synthetic_default(ApprovalMode::GatewayEnforced);
    assert!(
        resolve_tls_and_hosts(
            Some(dir.path().join("c.pem")),
            None,
            false,
            &["gw.example.test".to_owned()],
            &cfg
        )
        .is_err()
    );
    assert!(
        resolve_tls_and_hosts(
            Some(dir.path().join("c.pem")),
            Some(dir.path().join("k.pem")),
            false,
            &[],
            &cfg
        )
        .is_err()
    );
    assert!(
        resolve_tls_and_hosts(
            Some(dir.path().join("c.pem")),
            Some(dir.path().join("k.pem")),
            true,
            &["gw.example.test".to_owned()],
            &cfg
        )
        .is_err()
    );

    // Generate an external test CA + leaf cert for `gateway.example.test`.
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate()?;
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);

    let leaf_params = rcgen::CertificateParams::new(vec!["gateway.example.test".to_owned()])?;
    let leaf_key = rcgen::KeyPair::generate()?;
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer)?;

    let cert_path = dir.path().join("fullchain.pem");
    let key_path = dir.path().join("privkey.pem");
    std::fs::write(&cert_path, format!("{}{}", leaf_cert.pem(), ca_cert.pem()))?;
    std::fs::write(&key_path, leaf_key.serialize_pem())?;

    let profile = AccountProfile::synthetic(
        AccountId::synthetic_default(),
        EmailAddress::parse("sender@synthetic.invalid")?,
        ApprovalMode::HostDelegated,
    );
    let fixture = Fixture::start_with_options(
        vec![(profile, Box::new(SyntheticMailbox::new()))],
        BearerRegistry::read_write_pair(
            secret(READ_TOKEN),
            secret(WRITE_TOKEN),
            vec![AccountId::synthetic_default()],
        )?,
        DEFAULT_TOOL_PAGE_SIZE,
        TlsSource::External {
            cert_path,
            key_path,
        },
        vec!["gateway.example.test".to_owned()],
        |router| router,
    )
    .await?;

    // Self-signed artifacts must NOT be generated when using external TLS.
    assert!(!fixture.state.path().join(CERT_NAME).exists());
    assert!(!fixture.state.path().join(CERT_DER_NAME).exists());

    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_cert.der().clone())?;
    let tls_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve("gateway.example.test", fixture.addr)
        .tls_backend_preconfigured(tls_cfg)
        .build()?;

    let allowed_url = format!("https://gateway.example.test:{}/mcp", fixture.addr.port());
    let mut cfg =
        rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig::with_uri(
            allowed_url.clone(),
        )
        .auth_header(READ_TOKEN);
    cfg.retry_config = Arc::new(rmcp::transport::common::client_side_sse::NeverRetry::default());
    cfg.reinit_on_expired_session = false;
    let transport = rmcp::transport::StreamableHttpClientTransport::with_client(http.clone(), cfg);
    let client_info = ClientInfo::new(
        ClientCapabilities::default(),
        Implementation::new("ext-tls-client", "0.1.0"),
    )
    .with_protocol_version(rmcp::model::ProtocolVersion::V_2026_07_28);
    let mut ext_client = rmcp::ClientServiceExt::serve_with_lifecycle(
        client_info,
        transport,
        rmcp::ClientLifecycleMode::Discover {
            preferred_versions: vec![rmcp::model::ProtocolVersion::V_2026_07_28],
        },
    )
    .await?;
    let folders = parsed(&invoke(&ext_client, "list_folders", json!({})).await?)?;
    assert_eq!(folders["account"], "default");
    ext_client
        .close_with_timeout(Duration::from_secs(2))
        .await?;

    // Disallowed Host header must be rejected with 403 Forbidden (DNS rebinding guard).
    let blocked_resp = http
        .post(&allowed_url)
        .bearer_auth(READ_TOKEN)
        .header("Host", format!("evil.invalid:{}", fixture.addr.port()))
        .header("Accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2026-07-28")
        .header("Mcp-Method", "server/discover")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "server/discover"}))
        .send()
        .await?;
    assert_eq!(blocked_resp.status(), StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn local_vault_roundtrip_key_modes_and_redaction() -> Result<()> {
    let dir = TempDir::with_prefix("m1-vault-")?;
    let state = dir.path().join("state");
    let canary_a = "auth-code-canary-alpha-9f8e7d6c";
    let canary_b = "auth-code-canary-beta-1a2b3c4d";

    let vault = LocalVault::open(&state)?;
    vault.set_secret("work", Zeroizing::new(format!("{canary_a}\n")))?;
    vault.set_secret("personal", Zeroizing::new(canary_b.to_owned()))?;
    assert_eq!(vault.get_secret("work")?.as_str(), canary_a);
    assert_eq!(vault.get_secret("personal")?.as_str(), canary_b);
    assert!(vault.has_secret("work")?);
    assert!(!vault.has_secret("missing")?);

    // Verify strict 0700 dir and 0600 key/data permissions.
    assert_eq!(
        std::fs::metadata(&state)?.permissions().mode() & 0o777,
        0o700
    );
    let key_path = state.join(VAULT_KEY_NAME);
    let enc_path = state.join(VAULT_DATA_NAME);
    assert_eq!(
        std::fs::metadata(&key_path)?.permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(&enc_path)?.permissions().mode() & 0o777,
        0o600
    );

    // Zero plaintext secrets on disk or in Debug formatting.
    let raw_disk = std::fs::read(&enc_path)?;
    for canary in [canary_a, canary_b] {
        assert!(
            !raw_disk
                .windows(canary.len())
                .any(|w| w == canary.as_bytes()),
            "plaintext canary leaked to vault.enc"
        );
    }
    let debug_out = format!("{vault:?}");
    assert!(!debug_out.contains(canary_a));

    // Wrong key fails AEAD authentication cleanly.
    let wrong = LocalVault::open_with_key(&state, VaultKey::generate()?)?;
    assert!(matches!(
        wrong.get_secret("work"),
        Err(VaultError::DecryptFailed)
    ));

    // World-readable file permissions must be rejected.
    std::fs::set_permissions(&enc_path, std::fs::Permissions::from_mode(0o644))?;
    assert!(matches!(
        vault.get_secret("work"),
        Err(VaultError::Permissions)
    ));

    // Stdin-injected master key mode (base64 & hex) never writes vault.key to disk.
    let mem_state = dir.path().join("mem-state");
    let raw_key = [0x42u8; 32];
    let b64_key = VaultKey::from_encoded(Zeroizing::new(STANDARD.encode(raw_key)))?;
    let hex_key = VaultKey::from_encoded(Zeroizing::new("42".repeat(32)))?;
    let v1 = LocalVault::open_with_key(&mem_state, b64_key)?;
    v1.set_secret(
        "oauth",
        Zeroizing::new("refresh_token_xyz_987654".to_owned()),
    )?;
    assert!(!mem_state.join(VAULT_KEY_NAME).exists());
    let v2 = LocalVault::open_with_key(&mem_state, hex_key)?;
    assert_eq!(v2.get_secret("oauth")?.as_str(), "refresh_token_xyz_987654");

    // Opening a --key-stdin vault without the key must fail with InvalidKey and never create vault.key.
    assert!(matches!(
        LocalVault::open(&mem_state),
        Err(VaultError::InvalidKey)
    ));
    assert!(!mem_state.join(VAULT_KEY_NAME).exists());

    // Direct doctor must report key_stdin_required without crashing or creating vault.key.
    let cfg = AppConfig::synthetic_default(ApprovalMode::GatewayEnforced);
    let report = doctor_direct(&mem_state, &cfg, None).await?;
    assert_eq!(report["vault"], "key_stdin_required");
    assert!(report["accounts"][0]["secret_configured"].is_null());
    assert!(!mem_state.join(VAULT_KEY_NAME).exists());
    Ok(())
}

#[test]
fn config_toml_validation_and_rejects_secrets() -> Result<()> {
    let valid_toml = r#"
[server]
allowed_hosts = ["mail-gw.example.com"]

[[accounts]]
account_id = "work"
provider = "aliyun_qiye"
email = "ops@example.com"
display_name = "Work Ops"
approval_mode = "host_delegated"

[[accounts]]
account_id = "custom_mail"
provider = "custom"
email = "me@corp.example"
approval_mode = "gateway_enforced"
imap = { host = "imap.corp.example", port = 993, tls = "implicit_tls" }
smtp = { host = "smtp.corp.example", port = 587, tls = "start_tls" }

[[bearers]]
name = "agent-read"
access = "read"
allowed_accounts = ["work", "custom_mail"]
"#;
    let parsed = AppConfig::from_toml_str(valid_toml)?;
    assert_eq!(parsed.accounts.len(), 2);
    assert_eq!(
        parsed.accounts[0].approval_mode,
        ApprovalMode::HostDelegated
    );
    assert_eq!(
        parsed.accounts[1].approval_mode,
        ApprovalMode::GatewayEnforced
    );
    assert_eq!(parsed.bearers.len(), 1);

    // TOML must NEVER accept passwords or tokens (deny_unknown_fields).
    let secret_in_toml = r#"
[[accounts]]
account_id = "work"
provider = "synthetic"
email = "ops@example.com"
password = "should-be-rejected"
"#;
    assert!(AppConfig::from_toml_str(secret_in_toml).is_err());

    let token_in_bearer = r#"
[[accounts]]
account_id = "work"
provider = "synthetic"
email = "ops@example.com"

[[bearers]]
name = "bad"
access = "read"
allowed_accounts = ["work"]
token = "should-be-rejected"
"#;
    assert!(AppConfig::from_toml_str(token_in_bearer).is_err());

    // Single-pass BearerSecret validation.
    assert!(BearerSecret::parse(Zeroizing::new("short".to_owned())).is_err());
    assert!(
        BearerSecret::parse(Zeroizing::new(
            "bad token with spaces 0000000000".to_owned()
        ))
        .is_err()
    );
    assert!(
        BearerSecret::parse(Zeroizing::new(
            "valid-token_0123456789abcdef.ok\n".to_owned()
        ))
        .is_ok()
    );
    Ok(())
}

#[tokio::test]
async fn host_delegated_idempotent_send_conflict_and_unknown() -> Result<()> {
    let acct = AccountId::parse("work")?;
    let profile = AccountProfile::synthetic(
        acct.clone(),
        EmailAddress::parse("work@synthetic.invalid")?,
        ApprovalMode::HostDelegated,
    );
    let fixture = Fixture::start_with_options(
        vec![(
            profile,
            Box::new(SyntheticMailbox::for_account(
                acct.clone(),
                EmailAddress::parse("work@synthetic.invalid")?,
            )),
        )],
        BearerRegistry::read_write_pair(secret(READ_TOKEN), secret(WRITE_TOKEN), vec![acct])?,
        DEFAULT_TOOL_PAGE_SIZE,
        TlsSource::DevSelfSigned,
        vec!["127.0.0.1".to_owned(), "localhost".to_owned()],
        |router| router,
    )
    .await?;

    let mut writer = fixture.client(Protocol::Modern, WRITE_TOKEN).await?;
    let send_args = json!({
        "to": ["partner@synthetic.invalid"],
        "cc": ["cc@synthetic.invalid"],
        "subject": "Idempotent dispatch",
        "body": SEND_BODY,
        "reply_to": {"folder": "inbox", "uid_validity": 1, "uid": 3},
        "idempotency_key": "idem-key-001"
    });

    // Concurrent duplicate sends must deliver exactly once.
    let (r1, r2) = tokio::try_join!(
        invoke(&writer, "send_email", send_args.clone()),
        invoke(&writer, "send_email", send_args.clone()),
    )?;
    for resp in [&r1, &r2] {
        assert_ne!(resp.is_error, Some(true));
        let body = parsed(resp)?;
        let st = body["status"].as_str().unwrap();
        assert!(matches!(st, "submitted" | "dispatching"));
        if st == "dispatching" {
            assert!(body.get("delivered").is_none());
        } else {
            assert_eq!(body["delivered"], true);
        }
    }
    let r3 = invoke(&writer, "send_email", send_args).await?;
    assert_ne!(r3.is_error, Some(true));
    let r3_json = parsed(&r3)?;
    assert_eq!(r3_json["status"], "submitted");
    assert_eq!(r3_json["delivered"], true);
    assert_eq!(count_sent(&writer).await?, 1);

    // Check thread headers were attached to the delivered message.
    let sent_page = parsed(&invoke(&writer, "search_emails", json!({"folder": "sent"})).await?)?;
    assert_eq!(
        sent_page["messages"][0]["in_reply_to"],
        "<msg-3@synthetic.invalid>"
    );
    assert_eq!(
        sent_page["messages"][0]["references"],
        json!(["<root-0@synthetic.invalid>", "<msg-3@synthetic.invalid>"])
    );

    // Reusing the same idempotency_key with a different payload must be rejected.
    let conflict = invoke(
        &writer,
        "send_email",
        json!({
            "to": ["other@synthetic.invalid"],
            "subject": "Different payload",
            "body": "mutated",
            "idempotency_key": "idem-key-001"
        }),
    )
    .await?;
    assert_eq!(conflict.is_error, Some(true));
    assert_eq!(parsed(&conflict)?["error"], "idempotency_key_conflict");
    assert_eq!(count_sent(&writer).await?, 1);

    // Reply-lost delivery sets is_error = true and status = unknown; replay returns identical receipt.
    let unknown_args = json!({
        "to": ["unknown@synthetic.invalid"],
        "subject": "Lost reply",
        "body": "unknown test",
        "idempotency_key": "idem-key-unknown"
    });
    let u1 = invoke(&writer, "send_email", unknown_args.clone()).await?;
    assert_eq!(u1.is_error, Some(true));
    assert_eq!(parsed(&u1)?["status"], "unknown");
    let u2 = invoke(&writer, "send_email", unknown_args).await?;
    assert_eq!(u2.is_error, Some(true));
    assert_eq!(parsed(&u1)?, parsed(&u2)?);
    assert_eq!(count_sent(&writer).await?, 2);

    // Sending GatewayEnforced shape to HostDelegated account is rejected.
    let wrong_mode = invoke(
        &writer,
        "send_email",
        json!({"mode": "prepare", "message": outgoing("a@synthetic.invalid", "hi")}),
    )
    .await?;
    assert_eq!(wrong_mode.is_error, Some(true));
    assert_eq!(parsed(&wrong_mode)?["error"], "approval_mode_mismatch");

    writer.close_with_timeout(Duration::from_secs(2)).await?;
    Ok(())
}

#[tokio::test]
async fn multi_account_routing_and_cross_account_approval_isolation() -> Result<()> {
    let acct_a = AccountId::parse("acct_a")?;
    let acct_b = AccountId::parse("acct_b")?;
    let profile_a = AccountProfile::synthetic(
        acct_a.clone(),
        EmailAddress::parse("alpha@acct-a.invalid")?,
        ApprovalMode::GatewayEnforced,
    );
    let profile_b = AccountProfile::synthetic(
        acct_b.clone(),
        EmailAddress::parse("beta@acct-b.invalid")?,
        ApprovalMode::GatewayEnforced,
    );
    let bearers = BearerRegistry::from_pairs(vec![
        (
            secret(ACCT_A_TOKEN),
            SessionScope::new(Access::Write, vec![acct_a.clone()])?,
        ),
        (
            secret(ACCT_B_TOKEN),
            SessionScope::new(Access::Write, vec![acct_b.clone()])?,
        ),
        (
            secret(MULTI_TOKEN),
            SessionScope::new(Access::Write, vec![acct_a.clone(), acct_b.clone()])?,
        ),
    ])?;
    let fixture = Fixture::start_with_options(
        vec![
            (
                profile_a,
                Box::new(SyntheticMailbox::for_account(
                    acct_a.clone(),
                    EmailAddress::parse("alpha@acct-a.invalid")?,
                )),
            ),
            (
                profile_b,
                Box::new(SyntheticMailbox::for_account(
                    acct_b.clone(),
                    EmailAddress::parse("beta@acct-b.invalid")?,
                )),
            ),
        ],
        bearers,
        DEFAULT_TOOL_PAGE_SIZE,
        TlsSource::DevSelfSigned,
        vec!["127.0.0.1".to_owned(), "localhost".to_owned()],
        |router| router,
    )
    .await?;

    let client_a = fixture.client(Protocol::Modern, ACCT_A_TOKEN).await?;
    let client_b = fixture.client(Protocol::Modern, ACCT_B_TOKEN).await?;
    let client_multi = fixture.client(Protocol::Modern, MULTI_TOKEN).await?;

    // Single-account bearer auto-selects its account and rejects unauthorized account.
    let folders_a = parsed(&invoke(&client_a, "list_folders", json!({})).await?)?;
    assert_eq!(folders_a["account"], "acct_a");
    let unauth = invoke(&client_a, "list_folders", json!({"account": "acct_b"})).await?;
    assert_eq!(unauth.is_error, Some(true));
    assert_eq!(parsed(&unauth)?["error"], "account_not_authorized");

    // Multi-account bearer requires explicit account when omitted and lists allowed accounts.
    let ambiguous = invoke(&client_multi, "list_folders", json!({})).await?;
    assert_eq!(ambiguous.is_error, Some(true));
    let ambiguous_json = parsed(&ambiguous)?;
    assert_eq!(ambiguous_json["error"], "account_required");
    assert_eq!(
        ambiguous_json["allowed_accounts"],
        json!(["acct_a", "acct_b"])
    );

    let routed_b =
        parsed(&invoke(&client_multi, "list_folders", json!({"account": "acct_b"})).await?)?;
    assert_eq!(routed_b["account"], "acct_b");

    // Account A prepares an operation; Account B must NOT be able to preview, decide, receipt, or execute it.
    let op_a = prepare(&client_a, "dest@synthetic.invalid").await?;
    assert!(
        fixture
            .admin(AdminCommand::Preview {
                operation_id: op_a,
                account: Some(acct_b.clone()),
            })
            .await
            .is_err()
    );
    assert!(
        fixture
            .admin(AdminCommand::Decide {
                operation_id: op_a,
                decision: Decision::Approve,
                account: Some(acct_b.clone()),
            })
            .await
            .is_err()
    );
    assert!(
        fixture
            .admin(AdminCommand::Receipt {
                operation_id: op_a,
                account: Some(acct_b.clone()),
            })
            .await
            .is_err()
    );

    // Approve under Account A, then verify Account B still cannot execute op_a.
    fixture
        .admin(AdminCommand::Decide {
            operation_id: op_a,
            decision: Decision::Approve,
            account: Some(acct_a.clone()),
        })
        .await?;
    let cross_exec_b = execute(&client_b, op_a).await?;
    assert_eq!(cross_exec_b.is_error, Some(true));
    assert_eq!(parsed(&cross_exec_b)?["error"], "operation_not_found");

    let cross_exec_multi = invoke(
        &client_multi,
        "send_email",
        json!({"mode": "execute", "account": "acct_b", "operation_id": op_a}),
    )
    .await?;
    assert_eq!(cross_exec_multi.is_error, Some(true));
    assert_eq!(parsed(&cross_exec_multi)?["error"], "operation_not_found");

    // Account A executes cleanly; Account B's sent folder remains empty.
    let ok_a = execute(&client_a, op_a).await?;
    assert_ne!(ok_a.is_error, Some(true));
    assert_eq!(parsed(&ok_a)?["status"], "submitted");
    assert_eq!(parsed(&ok_a)?["account_id"], "acct_a");
    assert_eq!(count_sent(&client_a).await?, 1);
    assert_eq!(count_sent(&client_b).await?, 0);

    // Expired receipt (simulated via gateway restart with awaiting_approval row)
    // must return is_error = false with status = expired and delivered = false over MCP.
    let op_exp = prepare(&client_a, "dest@synthetic.invalid").await?;
    drop(client_a);
    drop(client_b);
    drop(client_multi);
    fixture.http.abort();
    fixture.admin.abort();
    let ledger_path = fixture.state.path().join(LEDGER);

    let restarted_gateway = Gateway::open_single(
        AccountProfile::synthetic(
            acct_a.clone(),
            EmailAddress::parse("alpha@acct-a.invalid")?,
            ApprovalMode::GatewayEnforced,
        ),
        SyntheticMailbox::for_account(acct_a.clone(), EmailAddress::parse("alpha@acct-a.invalid")?),
        &ledger_path,
        true,
    )?;
    let (c_io, s_io) = tokio::io::duplex(64 * 1024);
    let srv = MailServer::new(
        restarted_gateway,
        SessionScope::new(Access::Write, vec![acct_a])?,
    );
    let srv_task = tokio::spawn(async move {
        let running = srv.serve(s_io).await?;
        running.waiting().await?;
        Ok::<_, anyhow::Error>(())
    });
    let mut cli = ClientInfo::new(
        ClientCapabilities::default(),
        Implementation::new("expired-check", "0.1.0"),
    )
    .serve(c_io)
    .await?;
    let exp_res = execute(&cli, op_exp).await?;
    assert_ne!(
        exp_res.is_error,
        Some(true),
        "Expired is deterministic non-delivery and must not set is_error=true"
    );
    let exp_json = parsed(&exp_res)?;
    assert_eq!(exp_json["status"], "expired");
    assert_eq!(exp_json["delivered"], false);
    cli.close_with_timeout(Duration::from_secs(2)).await?;
    srv_task.await??;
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
    async fn list_folders(&self) -> Result<Vec<Folder>, MailError> {
        self.fixture.list_folders().await
    }
    async fn search(&self, query: SearchQuery) -> Result<SearchPage, MailError> {
        self.fixture.search(query).await
    }
    async fn read(&self, _: MailRef) -> Result<Message, MailError> {
        let _watch = ReadWatch(&self.dropped);
        self.started.notify_one();
        pending().await
    }
    async fn create_draft(&self, message: OutgoingMessage) -> Result<MailRef, MailError> {
        self.fixture.create_draft(message).await
    }
    async fn deliver(&self, id: Uuid, message_id: &str, outgoing: OutgoingMessage) -> Delivery {
        self.fixture.deliver(id, message_id, outgoing).await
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
    let acct = AccountId::synthetic_default();
    let pending: OutgoingInput =
        serde_json::from_value(outgoing("to@synthetic.invalid", SEND_BODY))?;
    let msg = OutgoingMessage::parse(pending, &acct)?;
    let mut ledger = Approvals::open(&path, true)?;
    let id = ledger
        .prepare(&acct, "synthetic.invalid", msg)?
        .operation_id;
    ledger.decide(Some(&acct), id, Decision::Approve)?;
    assert!(matches!(
        ledger.claim(&acct, id)?,
        crate::approvals::Claim::Dispatch { .. }
    ));
    drop(ledger);
    let mut reopened = Approvals::open(&path, true)?;
    assert!(matches!(
        reopened.claim(&acct, id)?,
        crate::approvals::Claim::Receipt(_)
    ));
    assert_eq!(
        json!(reopened.receipt(Some(&acct), id)?)["status"],
        "unknown"
    );
    Ok(())
}

#[test]
fn non_recovering_open_preserves_live_ledger_rows_and_dispatching_omits_delivered() -> Result<()> {
    let temp = TempDir::new()?;
    let path = temp.path().join(LEDGER);
    let acct = AccountId::synthetic_default();
    let make_msg = || -> Result<OutgoingMessage> {
        let raw: OutgoingInput =
            serde_json::from_value(outgoing("to@synthetic.invalid", SEND_BODY))?;
        Ok(OutgoingMessage::parse(raw, &acct)?)
    };

    let mut primary = Approvals::open(&path, true)?;
    let op_await = primary
        .prepare(&acct, "synthetic.invalid", make_msg()?)?
        .operation_id;
    let op_approved = primary
        .prepare(&acct, "synthetic.invalid", make_msg()?)?
        .operation_id;
    primary.decide(Some(&acct), op_approved, Decision::Approve)?;
    let op_dispatch = primary
        .prepare(&acct, "synthetic.invalid", make_msg()?)?
        .operation_id;
    primary.decide(Some(&acct), op_dispatch, Decision::Approve)?;
    assert!(matches!(
        primary.claim(&acct, op_dispatch)?,
        crate::approvals::Claim::Dispatch { .. }
    ));

    // Sibling mcp-stdio open (recover_in_flight = false) must NOT clobber live rows.
    let sibling = Approvals::open(&path, false)?;
    assert_eq!(
        sibling.receipt(Some(&acct), op_await)?.status,
        crate::approvals::SendStatus::AwaitingApproval
    );
    assert_eq!(
        sibling.receipt(Some(&acct), op_approved)?.status,
        crate::approvals::SendStatus::Approved
    );
    let disp = sibling.receipt(Some(&acct), op_dispatch)?;
    assert_eq!(disp.status, crate::approvals::SendStatus::Dispatching);
    assert_eq!(disp.delivered, None);
    assert!(json!(disp).get("delivered").is_none());
    drop(sibling);
    drop(primary);

    // Restart recovery under serve.lock (recover_in_flight = true) expires pending and marks dispatching unknown.
    let recovered = Approvals::open(&path, true)?;
    assert_eq!(
        recovered.receipt(Some(&acct), op_await)?.status,
        crate::approvals::SendStatus::Expired
    );
    assert_eq!(
        recovered.receipt(Some(&acct), op_approved)?.status,
        crate::approvals::SendStatus::Expired
    );
    assert_eq!(
        recovered.receipt(Some(&acct), op_dispatch)?.status,
        crate::approvals::SendStatus::Unknown
    );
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
    let profile = || {
        AccountProfile::synthetic(
            AccountId::synthetic_default(),
            EmailAddress::parse("sender@synthetic.invalid").unwrap(),
            ApprovalMode::GatewayEnforced,
        )
    };
    let bearers = || {
        BearerRegistry::read_write_pair(
            secret(READ_TOKEN),
            secret(WRITE_TOKEN),
            vec![AccountId::synthetic_default()],
        )
        .unwrap()
    };
    let modern = Fixture::start_with_options(
        vec![(profile(), Box::new(SyntheticMailbox::new()))],
        bearers(),
        2,
        TlsSource::DevSelfSigned,
        vec!["127.0.0.1".to_owned(), "localhost".to_owned()],
        |router| {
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
        },
    )
    .await?;
    let legacy = Fixture::start_with_options(
        vec![(profile(), Box::new(SyntheticMailbox::new()))],
        bearers(),
        2,
        TlsSource::DevSelfSigned,
        vec!["127.0.0.1".to_owned(), "localhost".to_owned()],
        |router| {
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
                        let message: Value =
                            serde_json::from_slice(&body).expect("version probe JSON");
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
        },
    )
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
