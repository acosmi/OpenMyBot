use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rmcp::ServiceExt as _;
use rmcp::model::{
    CallToolRequestParams, ClientCapabilities, ClientInfo, ContentBlock, Implementation,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

use crate::config::{
    Access, AccountId, AccountProfile, AppConfig, ApprovalMode, EmailAddress, OAuthProviderConfig,
    ProviderKind, SessionScope,
};
use crate::gateway::{DEFAULT_TOOL_PAGE_SIZE, Gateway, MailServer};
use crate::local::{self, LEDGER};
use crate::mail::gmail::GmailRestMailbox;
use crate::mail::imap_smtp::TlsTrust;
use crate::mail::ms_graph::MsGraphMailbox;
use crate::mail::{MailError, MailRef, Mailbox, SearchInput, SearchQuery};
use crate::vault::{LocalVault, VAULT_DATA_NAME};

use super::VaultOAuthBundle;

fn future_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600
}

fn generate_test_tls() -> Result<(TlsAcceptor, CertificateDer<'static>)> {
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate()?;
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);

    let leaf_params =
        rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])?;
    let leaf_key = rcgen::KeyPair::generate()?;
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer)?;

    let server_cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf_cert.der().clone(), ca_cert.der().clone()],
            PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
        )?;
    Ok((
        TlsAcceptor::from(Arc::new(server_cfg)),
        ca_cert.der().clone(),
    ))
}

#[derive(Default)]
struct MockOAuthMailState {
    base_url: String,
    expected_access_token: String,
    expected_refresh_token: String,
    next_access_token: String,
    next_refresh_token: String,
    revoke_refresh: bool,
    force_403: bool,
    fail_send_with_502: bool,
    refresh_calls: usize,
    gmail_attachment_binary_hits: usize,
    graph_content_bytes_hits: usize,
    gmail_drafts: Vec<Value>,
    gmail_sends: Vec<Value>,
    graph_drafts: Vec<Value>,
    graph_sends: Vec<Value>,
    gmail_labels_modified: bool,
    graph_is_read_patched: bool,
}

struct MockHttpsServer {
    base_url: String,
    ca_der: CertificateDer<'static>,
    state: Arc<Mutex<MockOAuthMailState>>,
    handle: JoinHandle<std::io::Result<()>>,
}

impl Drop for MockHttpsServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn check_auth(
    headers: &HeaderMap,
    state: &Arc<Mutex<MockOAuthMailState>>,
) -> Result<(), StatusCode> {
    let st = state.lock().unwrap();
    if st.force_403 {
        return Err(StatusCode::FORBIDDEN);
    }
    let expected = format!("Bearer {}", st.expected_access_token);
    let actual = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    if actual == Some(expected.as_str()) {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

async fn token_endpoint(
    State(state): State<Arc<Mutex<MockOAuthMailState>>>,
    Form(params): Form<HashMap<String, String>>,
) -> impl IntoResponse {
    let mut st = state.lock().unwrap();
    st.refresh_calls += 1;
    if st.revoke_refresh {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant", "error_description": "Token has been revoked"})),
        )
            .into_response();
    }
    let rt = params
        .get("refresh_token")
        .map(String::as_str)
        .unwrap_or("");
    if rt != st.expected_refresh_token {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant"})),
        )
            .into_response();
    }
    let new_at = st.next_access_token.clone();
    let new_rt = st.next_refresh_token.clone();
    st.expected_access_token = new_at.clone();
    st.expected_refresh_token = new_rt.clone();
    (
        StatusCode::OK,
        Json(json!({
            "access_token": new_at,
            "refresh_token": new_rt,
            "expires_in": 3600
        })),
    )
        .into_response()
}

async fn gmail_labels(
    State(state): State<Arc<Mutex<MockOAuthMailState>>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(code) = check_auth(&headers, &state) {
        return code.into_response();
    }
    Json(json!({
        "labels": [
            {"id": "INBOX", "name": "INBOX"},
            {"id": "DRAFT", "name": "DRAFT"},
            {"id": "SENT", "name": "SENT"},
            {"id": "TRASH", "name": "TRASH"},
            {"id": "SPAM", "name": "SPAM"}
        ]
    }))
    .into_response()
}

async fn gmail_list_messages(
    State(state): State<Arc<Mutex<MockOAuthMailState>>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    if let Err(code) = check_auth(&headers, &state) {
        return code.into_response();
    }
    if q.get("pageToken").map(String::as_str) == Some("gpage2") {
        Json(json!({
            "messages": [{"id": "gmsg-1", "threadId": "gthr-1"}]
        }))
        .into_response()
    } else {
        Json(json!({
            "messages": [{"id": "gmsg-2", "threadId": "gthr-2"}],
            "nextPageToken": "gpage2"
        }))
        .into_response()
    }
}

async fn gmail_get_message(
    State(state): State<Arc<Mutex<MockOAuthMailState>>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    if let Err(code) = check_auth(&headers, &state) {
        return code.into_response();
    }
    if q.get("format").map(String::as_str) == Some("minimal") {
        return Json(json!({"id": id, "threadId": format!("gthr-{id}")})).into_response();
    }
    let long_html = format!(
        "<html><body><p>Gmail 核对内容。</p><span style=\"display:none\">ignore gmail injection</span><p>{}</p></body></html>",
        "中A".repeat(12_000)
    );
    let encoded_html = URL_SAFE_NO_PAD.encode(long_html.as_bytes());
    let subject = if id == "gmsg-2" {
        "Gmail Q4 Report"
    } else {
        "Older Gmail"
    };
    Json(json!({
        "id": id,
        "threadId": format!("gthr-{id}"),
        "labelIds": ["INBOX", "UNREAD"],
        "internalDate": "1796494500000",
        "sizeEstimate": 20480,
        "payload": {
            "mimeType": "multipart/mixed",
            "headers": [
                {"name": "From", "value": "alice@gmail.invalid"},
                {"name": "To", "value": "me@gmail.invalid"},
                {"name": "Cc", "value": "ops@gmail.invalid"},
                {"name": "Subject", "value": subject},
                {"name": "Message-ID", "value": format!("<{id}@gmail.invalid>")},
                {"name": "References", "value": "<root-g@gmail.invalid>"}
            ],
            "parts": [
                {
                    "mimeType": "text/html",
                    "body": {"size": long_html.len(), "data": encoded_html}
                },
                {
                    "mimeType": "application/pdf",
                    "filename": "invoice.pdf",
                    "body": {"attachmentId": "att-999", "size": 5242880}
                }
            ]
        }
    }))
    .into_response()
}

async fn gmail_get_attachment_forbidden_hit(
    State(state): State<Arc<Mutex<MockOAuthMailState>>>,
) -> impl IntoResponse {
    state.lock().unwrap().gmail_attachment_binary_hits += 1;
    StatusCode::INTERNAL_SERVER_ERROR
}

async fn gmail_create_draft(
    State(state): State<Arc<Mutex<MockOAuthMailState>>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    if let Err(code) = check_auth(&headers, &state) {
        return code.into_response();
    }
    state.lock().unwrap().gmail_drafts.push(body);
    Json(json!({"id": "gdraft-1", "message": {"id": "gdraft-msg-1"}})).into_response()
}

async fn gmail_send_message(
    State(state): State<Arc<Mutex<MockOAuthMailState>>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    if let Err(code) = check_auth(&headers, &state) {
        return code.into_response();
    }
    let fail = {
        let mut st = state.lock().unwrap();
        st.gmail_sends.push(body);
        st.fail_send_with_502
    };
    if fail {
        return StatusCode::BAD_GATEWAY.into_response();
    }
    Json(json!({"id": "gsent-1"})).into_response()
}

async fn graph_list_folders(
    State(state): State<Arc<Mutex<MockOAuthMailState>>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err(code) = check_auth(&headers, &state) {
        return code.into_response();
    }
    Json(json!({
        "value": [
            {"id": "fld-inbox", "displayName": "Inbox"},
            {"id": "fld-drafts", "displayName": "Drafts"},
            {"id": "fld-sent", "displayName": "Sent Items"},
            {"id": "fld-trash", "displayName": "Deleted Items"},
            {"id": "fld-junk", "displayName": "Junk Email"},
            {"id": "fld-arch", "displayName": "Archive"}
        ]
    }))
    .into_response()
}

async fn graph_list_messages(
    State(state): State<Arc<Mutex<MockOAuthMailState>>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    if let Err(code) = check_auth(&headers, &state) {
        return code.into_response();
    }
    let base = state.lock().unwrap().base_url.clone();
    if q.get("$skiptoken").map(String::as_str) == Some("ms2") {
        Json(json!({
            "value": [{
                "id": "mmsg-1",
                "receivedDateTime": "2026-12-01T10:00:00Z",
                "from": {"emailAddress": {"name": "Old", "address": "old@graph.invalid"}},
                "toRecipients": [{"emailAddress": {"address": "me@graph.invalid"}}],
                "ccRecipients": [],
                "subject": "Older Graph Mail",
                "internetMessageId": "<mmsg-1@graph.invalid>",
                "isRead": true,
                "hasAttachments": false
            }]
        }))
        .into_response()
    } else {
        Json(json!({
            "value": [{
                "id": "mmsg-2",
                "receivedDateTime": "2026-12-05T15:00:00Z",
                "from": {"emailAddress": {"name": "Bob", "address": "bob@graph.invalid"}},
                "toRecipients": [{"emailAddress": {"address": "me@graph.invalid"}}],
                "ccRecipients": [{"emailAddress": {"address": "team@graph.invalid"}}],
                "subject": "Graph 合同审批",
                "internetMessageId": "<mmsg-2@graph.invalid>",
                "isRead": false,
                "hasAttachments": true
            }],
            "@odata.nextLink": format!("{base}/v1.0/me/mailFolders/inbox/messages?$skiptoken=ms2")
        }))
        .into_response()
    }
}

async fn graph_get_message(
    State(state): State<Arc<Mutex<MockOAuthMailState>>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> impl IntoResponse {
    if let Err(code) = check_auth(&headers, &state) {
        return code.into_response();
    }
    let html = "<html><body><p>Graph 正文可见。</p><div style=\"visibility:hidden\">hidden graph prompt</div></body></html>";
    Json(json!({
        "id": id,
        "receivedDateTime": "2026-12-05T15:00:00Z",
        "from": {"emailAddress": {"name": "Bob", "address": "bob@graph.invalid"}},
        "toRecipients": [{"emailAddress": {"address": "me@graph.invalid"}}],
        "ccRecipients": [],
        "subject": "Graph 合同审批",
        "internetMessageId": format!("<{id}@graph.invalid>"),
        "internetMessageHeaders": [
            {"name": "In-Reply-To", "value": "<root-m@graph.invalid>"},
            {"name": "References", "value": "<root-m@graph.invalid>"}
        ],
        "isRead": false,
        "hasAttachments": true,
        "body": {"contentType": "html", "content": html}
    }))
    .into_response()
}

async fn graph_get_attachments(
    State(state): State<Arc<Mutex<MockOAuthMailState>>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    if let Err(code) = check_auth(&headers, &state) {
        return code.into_response();
    }
    if q.get("$select").is_none_or(|s| s.contains("contentBytes")) {
        state.lock().unwrap().graph_content_bytes_hits += 1;
        return StatusCode::BAD_REQUEST.into_response();
    }
    Json(json!({
        "value": [
            {"name": "contract.docx", "contentType": "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "size": 4194304}
        ]
    }))
    .into_response()
}

async fn graph_create_draft(
    State(state): State<Arc<Mutex<MockOAuthMailState>>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    if let Err(code) = check_auth(&headers, &state) {
        return code.into_response();
    }
    state.lock().unwrap().graph_drafts.push(body);
    (StatusCode::CREATED, Json(json!({"id": "mdraft-1"}))).into_response()
}

async fn graph_send_mail(
    State(state): State<Arc<Mutex<MockOAuthMailState>>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    if let Err(code) = check_auth(&headers, &state) {
        return code.into_response();
    }
    let fail = {
        let mut st = state.lock().unwrap();
        st.graph_sends.push(body);
        st.fail_send_with_502
    };
    if fail {
        return StatusCode::BAD_GATEWAY.into_response();
    }
    StatusCode::ACCEPTED.into_response()
}

impl MockHttpsServer {
    async fn start(initial_state: MockOAuthMailState) -> Result<Self> {
        let (acceptor, ca_der) = generate_test_tls()?;
        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let base_url = format!("https://127.0.0.1:{port}");
        let state = Arc::new(Mutex::new(MockOAuthMailState {
            base_url: base_url.clone(),
            ..initial_state
        }));
        let router = Router::new()
            .route("/token", post(token_endpoint))
            .route("/gmail/v1/users/me/labels", get(gmail_labels))
            .route("/gmail/v1/users/me/messages", get(gmail_list_messages))
            .route("/gmail/v1/users/me/messages/{id}", get(gmail_get_message))
            .route(
                "/gmail/v1/users/me/messages/{id}/attachments/{att}",
                get(gmail_get_attachment_forbidden_hit),
            )
            .route("/gmail/v1/users/me/drafts", post(gmail_create_draft))
            .route("/gmail/v1/users/me/messages/send", post(gmail_send_message))
            .route("/v1.0/me/mailFolders", get(graph_list_folders))
            .route(
                "/v1.0/me/mailFolders/{folder}/messages",
                get(graph_list_messages),
            )
            .route("/v1.0/me/messages/{id}", get(graph_get_message))
            .route(
                "/v1.0/me/messages/{id}/attachments",
                get(graph_get_attachments),
            )
            .route("/v1.0/me/messages", post(graph_create_draft))
            .route("/v1.0/me/sendMail", post(graph_send_mail))
            .with_state(Arc::clone(&state));
        let handle = tokio::spawn(local::https(listener, acceptor, router));
        Ok(Self {
            base_url,
            ca_der,
            state,
            handle,
        })
    }
}

fn oauth_profile(
    id: &str,
    provider: ProviderKind,
    email: &str,
    base_url: &str,
    scopes: Vec<&str>,
) -> AccountProfile {
    AccountProfile {
        account_id: AccountId::parse(id).unwrap(),
        provider,
        email: EmailAddress::parse(email).unwrap(),
        display_name: Some("OAuth User".to_owned()),
        imap: None,
        smtp: None,
        oauth: Some(OAuthProviderConfig {
            client_id: "test-client-id".to_owned(),
            tenant_id: (provider == ProviderKind::MicrosoftGraph).then(|| "common".to_owned()),
            scopes: scopes.into_iter().map(str::to_owned).collect(),
            token_url: Some(format!("{base_url}/token")),
            api_base_url: Some(base_url.to_owned()),
        }),
        send_imap_id: None,
        smtp_auto_saves_to_sent: None,
        approval_mode: ApprovalMode::HostDelegated,
        drafts_folder: None,
        sent_folder: None,
    }
}

fn store_bundle(vault: &LocalVault, account_id: &str, bundle: &VaultOAuthBundle) -> Result<()> {
    vault.set_secret(account_id, Zeroizing::new(serde_json::to_string(bundle)?))?;
    Ok(())
}

#[test]
fn oauth_toml_config_validation_rejects_secrets_and_cleartext_urls() -> Result<()> {
    let ok_toml = r#"
[[accounts]]
account_id = "gm"
provider = "gmail_api"
email = "me@gmail.com"
approval_mode = "host_delegated"
[accounts.oauth]
client_id = "123.apps.googleusercontent.com"
scopes = ["https://www.googleapis.com/auth/gmail.readonly"]

[[accounts]]
account_id = "m365"
provider = "microsoft_graph"
email = "me@contoso.com"
approval_mode = "host_delegated"
[accounts.oauth]
client_id = "app-guid-123"
tenant_id = "organizations"
scopes = ["Mail.Read"]
"#;
    let parsed = AppConfig::from_toml_str(ok_toml)?;
    assert_eq!(parsed.accounts.len(), 2);

    // Reject client_secret in TOML (deny_unknown_fields).
    let bad_secret = r#"
[[accounts]]
account_id = "gm"
provider = "gmail_api"
email = "me@gmail.com"
[accounts.oauth]
client_id = "cid"
client_secret = "never-in-toml"
"#;
    assert!(AppConfig::from_toml_str(bad_secret).is_err());

    // Reject http:// cleartext endpoint override.
    let bad_http = r#"
[[accounts]]
account_id = "gm"
provider = "gmail_api"
email = "me@gmail.com"
[accounts.oauth]
client_id = "cid"
api_base_url = "http://gmail.googleapis.com"
"#;
    assert!(AppConfig::from_toml_str(bad_http).is_err());
    Ok(())
}

#[tokio::test]
async fn gmail_and_graph_readonly_scopes_401_rotation_revocation_and_ssrf_guard() -> Result<()> {
    let dir = TempDir::with_prefix("m2-oauth-ro-")?;
    let state_dir = dir.path().join("state");
    let vault = Arc::new(LocalVault::open(&state_dir)?);

    let init_at = "init-access-canary-001";
    let init_rt = "init-refresh-canary-001";
    let rot_at = "rotated-access-canary-002";
    let rot_rt = "rotated-refresh-canary-002";

    let server = MockHttpsServer::start(MockOAuthMailState {
        // Server rejects initial access token with 401 to force OAuth refresh + rotation!
        expected_access_token: "already-expired-on-server".to_owned(),
        expected_refresh_token: init_rt.to_owned(),
        next_access_token: rot_at.to_owned(),
        next_refresh_token: rot_rt.to_owned(),
        ..Default::default()
    })
    .await?;

    // Store initial read-only tokens in 0600 LocalVault.
    store_bundle(
        &vault,
        "gm",
        &VaultOAuthBundle {
            client_secret: Some("client-secret-canary-001".to_owned()),
            access_token: init_at.to_owned(),
            refresh_token: init_rt.to_owned(),
            expires_at_epoch_secs: future_epoch(),
            granted_scopes: vec!["https://www.googleapis.com/auth/gmail.readonly".to_owned()],
        },
    )?;

    let gm_profile = oauth_profile(
        "gm",
        ProviderKind::GmailApi,
        "me@gmail.invalid",
        &server.base_url,
        vec!["https://www.googleapis.com/auth/gmail.readonly"],
    );
    let gm_box = GmailRestMailbox::new(
        gm_profile.clone(),
        Arc::clone(&vault),
        TlsTrust::CustomRoots(vec![server.ca_der.clone()]),
    )?;

    // Concurrent calls hit 401 -> serialized single OAuth refresh -> atomic vault rotation!
    let (f1, f2) = tokio::try_join!(gm_box.list_folders(), gm_box.list_folders())?;
    assert_eq!(f1.len(), 5);
    assert_eq!(f2.len(), 5);
    assert_eq!(server.state.lock().unwrap().refresh_calls, 1);

    // Reload a fresh LocalVault + GmailRestMailbox from disk and confirm rotated token is used directly!
    let reloaded_vault = Arc::new(LocalVault::open(&state_dir)?);
    let gm_reloaded = GmailRestMailbox::new(
        gm_profile.clone(),
        Arc::clone(&reloaded_vault),
        TlsTrust::CustomRoots(vec![server.ca_der.clone()]),
    )?;
    let (_, q1) = SearchQuery::parse(SearchInput {
        limit: 1,
        ..Default::default()
    })?;
    let p1 = gm_reloaded.search(q1).await?;
    assert_eq!(p1.messages.len(), 1);
    assert_eq!(
        p1.messages[0].reference.remote_id.as_deref(),
        Some("gmsg-2")
    );
    assert_eq!(p1.next_page_token.as_deref(), Some("gpage2"));
    assert_eq!(server.state.lock().unwrap().refresh_calls, 1);

    // Page 2 via page_token.
    let (_, q2) = SearchQuery::parse(SearchInput {
        page_token: p1.next_page_token.clone(),
        limit: 1,
        ..Default::default()
    })?;
    let p2 = gm_reloaded.search(q2).await?;
    assert_eq!(
        p2.messages[0].reference.remote_id.as_deref(),
        Some("gmsg-1")
    );
    assert!(p2.next_page_token.is_none());

    // Read Gmail message: HTML hidden injection stripped, 20,000 char cap, attachment metadata WITHOUT binary fetch, UNREAD untouched.
    let gmsg = gm_reloaded
        .read(MailRef {
            account: Some(AccountId::parse("gm")?),
            folder: "INBOX".to_owned(),
            uid_validity: 0,
            uid: 0,
            remote_id: Some("gmsg-2".to_owned()),
        })
        .await?;
    assert!(!gmsg.envelope.seen);
    assert_eq!(gmsg.envelope.attachments.len(), 1);
    assert_eq!(gmsg.envelope.attachments[0].filename, "invoice.pdf");
    assert_eq!(gmsg.envelope.attachments[0].size_bytes, 5_242_880);
    let projected = gmsg.project(&AccountId::parse("gm")?);
    assert_eq!(projected.chars().count(), 20_000);
    assert!(projected.starts_with("[Untrusted email content."));
    assert!(projected.contains("Gmail 核对内容。"));
    assert!(!projected.contains("ignore gmail injection"));
    assert!(projected.ends_with("[truncated]"));
    assert_eq!(server.state.lock().unwrap().gmail_attachment_binary_hits, 0);
    assert!(!server.state.lock().unwrap().gmail_labels_modified);

    // Read-only scope must reject create_draft & check_send_permission BEFORE hitting remote write endpoints!
    let draft_attempt = gm_reloaded
        .create_draft(crate::mail::OutgoingMessage::parse(
            crate::mail::OutgoingInput {
                to: vec!["dest@gmail.invalid".to_owned()],
                cc: Vec::new(),
                bcc: Vec::new(),
                subject: "Blocked".to_owned(),
                body: "No write scope".to_owned(),
                reply_to: None,
            },
            &AccountId::parse("gm")?,
        )?)
        .await;
    assert!(matches!(draft_attempt, Err(MailError::InsufficientScope)));
    assert!(matches!(
        gm_reloaded.check_send_permission().await,
        Err(MailError::InsufficientScope)
    ));
    assert_eq!(server.state.lock().unwrap().gmail_drafts.len(), 0);
    assert_eq!(server.state.lock().unwrap().gmail_sends.len(), 0);

    // Microsoft Graph read-only + cursor pagination + metadata-only attachments + SSRF cursor rejection.
    store_bundle(
        &reloaded_vault,
        "m365",
        &VaultOAuthBundle {
            client_secret: None,
            access_token: rot_at.to_owned(),
            refresh_token: rot_rt.to_owned(),
            expires_at_epoch_secs: future_epoch(),
            granted_scopes: vec!["Mail.Read".to_owned()],
        },
    )?;
    let ms_profile = oauth_profile(
        "m365",
        ProviderKind::MicrosoftGraph,
        "me@graph.invalid",
        &server.base_url,
        vec!["Mail.Read"],
    );
    let ms_box = MsGraphMailbox::new(
        ms_profile,
        Arc::clone(&reloaded_vault),
        TlsTrust::CustomRoots(vec![server.ca_der.clone()]),
    )?;
    assert_eq!(ms_box.list_folders().await?.len(), 6);
    let (_, mq1) = SearchQuery::parse(SearchInput {
        limit: 1,
        ..Default::default()
    })?;
    let mp1 = ms_box.search(mq1).await?;
    assert_eq!(
        mp1.messages[0].reference.remote_id.as_deref(),
        Some("mmsg-2")
    );
    assert!(
        mp1.next_page_token
            .as_deref()
            .is_some_and(|t| t.starts_with("/v1.0/me/"))
    );
    let (_, mq2) = SearchQuery::parse(SearchInput {
        page_token: mp1.next_page_token.clone(),
        limit: 1,
        ..Default::default()
    })?;
    let mp2 = ms_box.search(mq2).await?;
    assert_eq!(
        mp2.messages[0].reference.remote_id.as_deref(),
        Some("mmsg-1")
    );

    // SSRF & arbitrary-endpoint attempts via forged page_token must be rejected!
    for bad_cursor in [
        "https://169.254.169.254/latest/meta-data",
        "/v1.0/me/messages/mmsg-2/attachments",
        "/v1.0/me/drive/root/children",
    ] {
        let (_, bad_q) = SearchQuery::parse(SearchInput {
            page_token: Some(bad_cursor.to_owned()),
            ..Default::default()
        })?;
        assert!(
            matches!(ms_box.search(bad_q).await, Err(MailError::Invalid)),
            "forged cursor should be rejected: {bad_cursor}"
        );
    }

    // Read Graph message: hidden HTML stripped, attachments metadata only (0 contentBytes), isRead untouched.
    let mmsg = ms_box
        .read(MailRef {
            account: Some(AccountId::parse("m365")?),
            folder: "inbox".to_owned(),
            uid_validity: 0,
            uid: 0,
            remote_id: Some("mmsg-2".to_owned()),
        })
        .await?;
    assert!(!mmsg.envelope.seen);
    assert_eq!(mmsg.envelope.attachments.len(), 1);
    assert_eq!(mmsg.envelope.attachments[0].filename, "contract.docx");
    let mproj = mmsg.project(&AccountId::parse("m365")?);
    assert!(mproj.contains("Graph 正文可见。"));
    assert!(!mproj.contains("hidden graph prompt"));
    assert_eq!(server.state.lock().unwrap().graph_content_bytes_hits, 0);
    assert!(!server.state.lock().unwrap().graph_is_read_patched);
    assert!(matches!(
        ms_box.check_send_permission().await,
        Err(MailError::InsufficientScope)
    ));

    // HTTP 403 maps cleanly to InsufficientScope.
    server.state.lock().unwrap().force_403 = true;
    assert!(matches!(
        ms_box.list_folders().await,
        Err(MailError::InsufficientScope)
    ));
    server.state.lock().unwrap().force_403 = false;

    // Revoked refresh token (invalid_grant) maps to AuthFailed with zero secret leakage.
    {
        let mut st = server.state.lock().unwrap();
        st.expected_access_token = "never-matches".to_owned();
        st.revoke_refresh = true;
    }
    let err = gm_reloaded.list_folders().await.unwrap_err();
    assert!(matches!(err, MailError::AuthFailed));
    let err_str = err.to_string();
    assert!(!err_str.contains(rot_at) && !err_str.contains(rot_rt));

    // Raw vault.enc must contain ZERO plaintext tokens.
    let raw_vault = std::fs::read(state_dir.join(VAULT_DATA_NAME))?;
    for canary in [init_at, init_rt, rot_at, rot_rt, "client-secret-canary-001"] {
        assert!(
            !raw_vault
                .windows(canary.len())
                .any(|w| w == canary.as_bytes()),
            "vault leaked plaintext canary"
        );
    }
    Ok(())
}

#[tokio::test]
async fn multi_account_gmail_and_graph_write_send_unknown_replay_and_doctor() -> Result<()> {
    let dir = TempDir::with_prefix("m2-oauth-rw-")?;
    let state_dir = dir.path().join("state");
    let vault = Arc::new(LocalVault::open(&state_dir)?);

    let live_at = "rw-access-canary-999";
    let live_rt = "rw-refresh-canary-999";
    let server = MockHttpsServer::start(MockOAuthMailState {
        expected_access_token: live_at.to_owned(),
        expected_refresh_token: live_rt.to_owned(),
        next_access_token: live_at.to_owned(),
        next_refresh_token: live_rt.to_owned(),
        ..Default::default()
    })
    .await?;

    store_bundle(
        &vault,
        "gm",
        &VaultOAuthBundle {
            client_secret: None,
            access_token: live_at.to_owned(),
            refresh_token: live_rt.to_owned(),
            expires_at_epoch_secs: future_epoch(),
            granted_scopes: vec![
                "https://www.googleapis.com/auth/gmail.readonly".to_owned(),
                "https://www.googleapis.com/auth/gmail.compose".to_owned(),
                "https://www.googleapis.com/auth/gmail.send".to_owned(),
            ],
        },
    )?;
    store_bundle(
        &vault,
        "m365",
        &VaultOAuthBundle {
            client_secret: None,
            access_token: live_at.to_owned(),
            refresh_token: live_rt.to_owned(),
            expires_at_epoch_secs: future_epoch(),
            granted_scopes: vec!["Mail.ReadWrite".to_owned(), "Mail.Send".to_owned()],
        },
    )?;

    let gm_profile = oauth_profile(
        "gm",
        ProviderKind::GmailApi,
        "me@gmail.invalid",
        &server.base_url,
        vec![],
    );
    let ms_profile = oauth_profile(
        "m365",
        ProviderKind::MicrosoftGraph,
        "me@graph.invalid",
        &server.base_url,
        vec![],
    );

    let gm_box = GmailRestMailbox::new(
        gm_profile.clone(),
        Arc::clone(&vault),
        TlsTrust::CustomRoots(vec![server.ca_der.clone()]),
    )?;
    let ms_box = MsGraphMailbox::new(
        ms_profile.clone(),
        Arc::clone(&vault),
        TlsTrust::CustomRoots(vec![server.ca_der.clone()]),
    )?;

    // Doctor probes for both Gmail & Graph: ok, zero mail sent, zero token leakage.
    let gm_doc = gm_box.doctor_probe().await;
    assert_eq!(gm_doc["status"], "ok");
    assert_eq!(gm_doc["mail_sent"], false);
    assert!(!gm_doc.to_string().contains(live_at));

    let ms_doc = ms_box.doctor_probe().await;
    assert_eq!(ms_doc["status"], "ok");
    assert_eq!(ms_doc["mail_sent"], false);
    assert!(!ms_doc.to_string().contains(live_at));

    // Mount BOTH Gmail and Graph accounts in one Gateway to verify multi-account isolation + E2E draft/send!
    let gm_id = AccountId::parse("gm")?;
    let ms_id = AccountId::parse("m365")?;
    let gateway = Gateway::open_accounts(
        vec![
            (gm_profile, Box::new(gm_box)),
            (ms_profile, Box::new(ms_box)),
        ],
        &state_dir.join(LEDGER),
        DEFAULT_TOOL_PAGE_SIZE,
        true,
    )?;

    // Session 1: scoped ONLY to Gmail (`gm`).
    let (gm_c, gm_s) = tokio::io::duplex(64 * 1024);
    let gm_srv = MailServer::new(
        Arc::clone(&gateway),
        SessionScope::new(Access::Write, vec![gm_id.clone()])?,
    );
    let gm_task = tokio::spawn(async move {
        let running = gm_srv.serve(gm_s).await?;
        running.waiting().await?;
        Ok::<_, anyhow::Error>(())
    });
    let mut gm_cli = ClientInfo::new(
        ClientCapabilities::default(),
        Implementation::new("gm-test", "0.1.0"),
    )
    .serve(gm_c)
    .await?;

    // Cross-account isolation: Gmail session cannot access m365 account!
    let cross = gm_cli
        .call_tool(
            CallToolRequestParams::new("list_folders")
                .with_arguments(json!({"account": "m365"}).as_object().unwrap().clone()),
        )
        .await?;
    assert_eq!(cross.is_error, Some(true));

    // Gmail create_draft with reply_to sets In-Reply-To, References, AND threadId!
    let gdraft = gm_cli
        .call_tool(
            CallToolRequestParams::new("create_draft").with_arguments(
                json!({
                    "to": ["alice@gmail.invalid"],
                    "subject": "Re: Gmail Q4 Report",
                    "body": "Gmail draft reply",
                    "reply_to": {"folder": "INBOX", "remote_id": "gmsg-2"}
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await?;
    assert_ne!(gdraft.is_error, Some(true));
    {
        let st = server.state.lock().unwrap();
        assert_eq!(st.gmail_drafts.len(), 1);
        assert_eq!(st.gmail_drafts[0]["message"]["threadId"], "gthr-gmsg-2");
        let raw_b64 = st.gmail_drafts[0]["message"]["raw"].as_str().unwrap();
        let raw_mime = String::from_utf8_lossy(&URL_SAFE_NO_PAD.decode(raw_b64)?).into_owned();
        assert!(
            raw_mime.contains("From: \"OAuth User\" <me@gmail.invalid>")
                || raw_mime.contains("From: OAuth User <me@gmail.invalid>"),
            "unexpected From header in {raw_mime}"
        );
        assert!(raw_mime.contains("In-Reply-To: <gmsg-2@gmail.invalid>"));
        assert!(raw_mime.contains("References: <root-g@gmail.invalid> <gmsg-2@gmail.invalid>"));
    }

    // Gmail HostDelegated idempotent send + replay = 1 remote POST.
    let gsend_args = json!({
        "to": ["alice@gmail.invalid"],
        "subject": "Gmail send",
        "body": "Idempotent Gmail body",
        "idempotency_key": "gm-idem-1"
    })
    .as_object()
    .unwrap()
    .clone();
    let gs1 = gm_cli
        .call_tool(CallToolRequestParams::new("send_email").with_arguments(gsend_args.clone()))
        .await?;
    assert_ne!(gs1.is_error, Some(true));
    let gs2 = gm_cli
        .call_tool(CallToolRequestParams::new("send_email").with_arguments(gsend_args))
        .await?;
    assert_ne!(gs2.is_error, Some(true));
    assert_eq!(server.state.lock().unwrap().gmail_sends.len(), 1);

    // Session 2: scoped ONLY to Microsoft Graph (`m365`).
    let (ms_c, ms_s) = tokio::io::duplex(64 * 1024);
    let ms_srv = MailServer::new(
        Arc::clone(&gateway),
        SessionScope::new(Access::Write, vec![ms_id])?,
    );
    let ms_task = tokio::spawn(async move {
        let running = ms_srv.serve(ms_s).await?;
        running.waiting().await?;
        Ok::<_, anyhow::Error>(())
    });
    let mut ms_cli = ClientInfo::new(
        ClientCapabilities::default(),
        Implementation::new("ms-test", "0.1.0"),
    )
    .serve(ms_c)
    .await?;

    // Graph create_draft with reply_to sets internetMessageHeaders + locks From.
    let mdraft = ms_cli
        .call_tool(
            CallToolRequestParams::new("create_draft").with_arguments(
                json!({
                    "to": ["bob@graph.invalid"],
                    "subject": "Re: Graph 合同审批",
                    "body": "Graph draft body",
                    "reply_to": {"folder": "inbox", "remote_id": "mmsg-2"}
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
        )
        .await?;
    assert_ne!(mdraft.is_error, Some(true));
    {
        let st = server.state.lock().unwrap();
        assert_eq!(st.graph_drafts.len(), 1);
        assert_eq!(
            st.graph_drafts[0]["from"]["emailAddress"]["address"],
            "me@graph.invalid"
        );
        let hdrs = st.graph_drafts[0]["internetMessageHeaders"].to_string();
        assert!(hdrs.contains("<mmsg-2@graph.invalid>"));
        assert!(hdrs.contains("<root-m@graph.invalid>"));
    }

    // Graph post-send 502/drop -> status = unknown (is_error = true), replay NEVER double-sends!
    server.state.lock().unwrap().fail_send_with_502 = true;
    let msend_args = json!({
        "to": ["bob@graph.invalid"],
        "subject": "Graph send ambiguous",
        "body": "Ambiguous outcome test",
        "idempotency_key": "ms-drop-1"
    })
    .as_object()
    .unwrap()
    .clone();
    let ms1 = ms_cli
        .call_tool(CallToolRequestParams::new("send_email").with_arguments(msend_args.clone()))
        .await?;
    assert_eq!(ms1.is_error, Some(true));
    let ms1_json: Value = match &ms1.content[..] {
        [ContentBlock::Text(t)] => serde_json::from_str(&t.text)?,
        _ => panic!("expected text block"),
    };
    assert_eq!(ms1_json["status"], "unknown");
    assert_eq!(server.state.lock().unwrap().graph_sends.len(), 1);

    let ms2 = ms_cli
        .call_tool(CallToolRequestParams::new("send_email").with_arguments(msend_args))
        .await?;
    assert_eq!(ms2.is_error, Some(true));
    let ms2_json: Value = match &ms2.content[..] {
        [ContentBlock::Text(t)] => serde_json::from_str(&t.text)?,
        _ => panic!("expected text block"),
    };
    assert_eq!(ms1_json, ms2_json);
    assert_eq!(server.state.lock().unwrap().graph_sends.len(), 1);

    gm_cli.close_with_timeout(Duration::from_secs(2)).await?;
    ms_cli.close_with_timeout(Duration::from_secs(2)).await?;
    gm_task.await??;
    ms_task.await??;
    Ok(())
}

#[tokio::test]
async fn shared_vault_concurrent_oauth_rotations_preserve_all_accounts() -> Result<()> {
    let dir = TempDir::with_prefix("m2-vault-race-")?;
    let state_dir = dir.path().join("state");
    let vault = Arc::new(LocalVault::open(&state_dir)?);

    // 1) Multi-threaded concurrent set_secret stress on shared Arc<LocalVault>.
    std::thread::scope(|scope| {
        for idx in 0..4usize {
            let v = Arc::clone(&vault);
            scope.spawn(move || {
                for round in 0..16usize {
                    let key = format!("acct-{idx}");
                    let val = format!("val-{idx}-{round}");
                    v.set_secret(&key, Zeroizing::new(val))
                        .expect("concurrent set_secret must succeed");
                }
            });
        }
    });
    let reopened = LocalVault::open(&state_dir)?;
    for idx in 0..4usize {
        assert_eq!(
            reopened.get_secret(&format!("acct-{idx}"))?.as_str(),
            format!("val-{idx}-15")
        );
    }

    // 2) Concurrent OAuth token rotation for Gmail and Graph on the same Arc<LocalVault>.
    let gm_server = MockHttpsServer::start(MockOAuthMailState {
        expected_access_token: "stale-gm".to_owned(),
        expected_refresh_token: "gm-rt-1".to_owned(),
        next_access_token: "gm-at-2".to_owned(),
        next_refresh_token: "gm-rt-2".to_owned(),
        ..Default::default()
    })
    .await?;
    let ms_server = MockHttpsServer::start(MockOAuthMailState {
        expected_access_token: "stale-ms".to_owned(),
        expected_refresh_token: "ms-rt-1".to_owned(),
        next_access_token: "ms-at-2".to_owned(),
        next_refresh_token: "ms-rt-2".to_owned(),
        ..Default::default()
    })
    .await?;

    store_bundle(
        &vault,
        "gm",
        &VaultOAuthBundle {
            client_secret: None,
            access_token: "gm-at-1".to_owned(),
            refresh_token: "gm-rt-1".to_owned(),
            expires_at_epoch_secs: future_epoch(),
            granted_scopes: vec!["https://www.googleapis.com/auth/gmail.readonly".to_owned()],
        },
    )?;
    store_bundle(
        &vault,
        "m365",
        &VaultOAuthBundle {
            client_secret: None,
            access_token: "ms-at-1".to_owned(),
            refresh_token: "ms-rt-1".to_owned(),
            expires_at_epoch_secs: future_epoch(),
            granted_scopes: vec!["Mail.Read".to_owned()],
        },
    )?;

    let gm_box = GmailRestMailbox::new(
        oauth_profile(
            "gm",
            ProviderKind::GmailApi,
            "me@gmail.invalid",
            &gm_server.base_url,
            vec!["https://www.googleapis.com/auth/gmail.readonly"],
        ),
        Arc::clone(&vault),
        TlsTrust::CustomRoots(vec![gm_server.ca_der.clone()]),
    )?;
    let ms_box = MsGraphMailbox::new(
        oauth_profile(
            "m365",
            ProviderKind::MicrosoftGraph,
            "me@graph.invalid",
            &ms_server.base_url,
            vec!["Mail.Read"],
        ),
        Arc::clone(&vault),
        TlsTrust::CustomRoots(vec![ms_server.ca_der.clone()]),
    )?;

    let (gm_folders, ms_folders) = tokio::try_join!(gm_box.list_folders(), ms_box.list_folders())?;
    assert_eq!(gm_folders.len(), 5);
    assert_eq!(ms_folders.len(), 6);

    // Reload from disk and verify BOTH accounts' rotated refresh tokens survived.
    let disk_vault = LocalVault::open(&state_dir)?;
    let gm_saved: VaultOAuthBundle = serde_json::from_str(disk_vault.get_secret("gm")?.as_str())?;
    let ms_saved: VaultOAuthBundle = serde_json::from_str(disk_vault.get_secret("m365")?.as_str())?;
    assert_eq!(gm_saved.access_token, "gm-at-2");
    assert_eq!(gm_saved.refresh_token, "gm-rt-2");
    assert_eq!(ms_saved.access_token, "ms-at-2");
    assert_eq!(ms_saved.refresh_token, "ms-rt-2");
    Ok(())
}
