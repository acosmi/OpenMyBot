use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::config::AccountProfile;
use crate::mail::imap_smtp::TlsTrust;
use crate::mail::mime::{build_mime_message, sanitize_html_to_text};
use crate::mail::oauth::{OAuthTokenManager, build_https_client};
use crate::mail::{
    AttachmentMeta, Delivery, Envelope, Folder, FolderRole, MailError, MailRef, Mailbox, Message,
    OutgoingMessage, SearchPage, SearchQuery,
};
use crate::vault::LocalVault;

const DEFAULT_GMAIL_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const DEFAULT_GMAIL_API_BASE: &str = "https://gmail.googleapis.com";
const TOTAL_CALL_TIMEOUT: Duration = Duration::from_secs(40);
const MAX_LIST_BYTES: usize = 256 * 1024;
const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

const GMAIL_READ_SCOPES: &[&str] = &["gmail.readonly", "gmail.modify", "https://mail.google.com/"];
const GMAIL_DRAFT_SCOPES: &[&str] = &["gmail.compose", "gmail.modify", "https://mail.google.com/"];
const GMAIL_SEND_SCOPES: &[&str] = &[
    "gmail.send",
    "gmail.compose",
    "gmail.modify",
    "https://mail.google.com/",
];

pub(crate) struct GmailRestMailbox {
    profile: AccountProfile,
    api_base: String,
    oauth: OAuthTokenManager,
}

impl GmailRestMailbox {
    pub fn new(
        profile: AccountProfile,
        vault: Arc<LocalVault>,
        tls_trust: TlsTrust,
    ) -> Result<Self> {
        let oauth_cfg = profile.oauth.as_ref().ok_or_else(|| {
            anyhow!(
                "gmail_api account {} missing oauth config",
                profile.account_id
            )
        })?;
        let token_url = oauth_cfg
            .token_url
            .clone()
            .unwrap_or_else(|| DEFAULT_GMAIL_TOKEN_URL.to_owned());
        let api_base = oauth_cfg
            .api_base_url
            .clone()
            .unwrap_or_else(|| DEFAULT_GMAIL_API_BASE.to_owned())
            .trim_end_matches('/')
            .to_owned();
        let http = build_https_client(&tls_trust)?;
        let oauth = OAuthTokenManager::new(
            profile.account_id.clone(),
            oauth_cfg.client_id.clone(),
            token_url,
            oauth_cfg.scopes.clone(),
            vault,
            http,
        );
        Ok(Self {
            profile,
            api_base,
            oauth,
        })
    }

    pub async fn doctor_probe(&self) -> Value {
        let started = Instant::now();
        let token_step = match self.oauth.access_token().await {
            Ok(_) => {
                let scopes = self.oauth.granted_scopes().unwrap_or_default();
                json!({"status": "ok", "granted_scopes": scopes})
            }
            Err(err) => json!({"status": "error", "error": err.to_string()}),
        };
        let folders_step = if token_step["status"] == "ok" {
            match self.list_folders().await {
                Ok(folders) => {
                    let find_role = |role: FolderRole| {
                        folders
                            .iter()
                            .find(|f| f.role == role)
                            .map(|f| json!({"id": f.id, "display_name": f.display_name}))
                    };
                    json!({
                        "status": "ok",
                        "count": folders.len(),
                        "roles": {
                            "inbox": find_role(FolderRole::Inbox),
                            "drafts": find_role(FolderRole::Drafts),
                            "sent": find_role(FolderRole::Sent),
                        }
                    })
                }
                Err(err) => json!({"status": "error", "error": err.to_string()}),
            }
        } else {
            json!({"status": "skipped"})
        };
        let ok = token_step["status"] == "ok" && folders_step["status"] == "ok";
        json!({
            "account_id": self.profile.account_id,
            "provider": self.profile.provider,
            "email": self.profile.email,
            "status": if ok { "ok" } else { "error" },
            "mail_sent": false,
            "elapsed_ms": started.elapsed().as_millis() as u64,
            "steps": {
                "oauth_token": token_step,
                "list_folders": folders_step,
            }
        })
    }

    async fn fetch_thread_id(&self, remote_id: &str) -> Result<Option<String>, MailError> {
        let url = format!("{}/gmail/v1/users/me/messages/{remote_id}", self.api_base);
        let (_, bytes) = self
            .oauth
            .execute_authorized(MAX_LIST_BYTES, |http, token| {
                http.get(&url)
                    .bearer_auth(token)
                    .query(&[("format", "minimal")])
            })
            .await?;
        let parsed: GmailMinimal =
            serde_json::from_slice(&bytes).map_err(|_| MailError::Unavailable)?;
        Ok(parsed.thread_id)
    }

    async fn list_folders_inner(&self) -> Result<Vec<Folder>, MailError> {
        self.oauth.require_scope(GMAIL_READ_SCOPES)?;
        let url = format!("{}/gmail/v1/users/me/labels", self.api_base);
        let (_, bytes) = self
            .oauth
            .execute_authorized(MAX_LIST_BYTES, |http, token| {
                http.get(&url).bearer_auth(token)
            })
            .await?;
        let resp: GmailLabelsResponse =
            serde_json::from_slice(&bytes).map_err(|_| MailError::Unavailable)?;
        Ok(resp
            .labels
            .into_iter()
            .map(|label| {
                let role = match label.id.as_str() {
                    "INBOX" => FolderRole::Inbox,
                    "DRAFT" => FolderRole::Drafts,
                    "SENT" => FolderRole::Sent,
                    "TRASH" => FolderRole::Trash,
                    "SPAM" => FolderRole::Spam,
                    _ => FolderRole::Custom,
                };
                Folder {
                    id: label.id,
                    display_name: label.name,
                    role,
                }
            })
            .collect())
    }

    async fn search_inner(&self, query: SearchQuery) -> Result<SearchPage, MailError> {
        self.oauth.require_scope(GMAIL_READ_SCOPES)?;
        let label_id = map_gmail_label(&query.folder);
        let q = build_gmail_q(&query);

        let list_url = format!("{}/gmail/v1/users/me/messages", self.api_base);
        let max_results = query.limit.to_string();
        let (_, list_bytes) = self
            .oauth
            .execute_authorized(MAX_LIST_BYTES, |http, token| {
                let mut req = http.get(&list_url).bearer_auth(token).query(&[
                    ("labelIds", label_id.as_str()),
                    ("maxResults", max_results.as_str()),
                ]);
                if !q.is_empty() {
                    req = req.query(&[("q", q.as_str())]);
                }
                if let Some(pt) = &query.page_token {
                    req = req.query(&[("pageToken", pt.as_str())]);
                }
                req
            })
            .await?;

        let list: GmailMessageList =
            serde_json::from_slice(&list_bytes).map_err(|_| MailError::Unavailable)?;
        let mut messages = Vec::with_capacity(list.messages.len());
        for stub in list.messages.into_iter().take(query.limit) {
            if stub.id.is_empty()
                || !stub.id.bytes().all(|b| b.is_ascii_graphic())
                || stub
                    .id
                    .bytes()
                    .any(|b| matches!(b, b'/' | b'\\' | b'?' | b'#' | b'%'))
                || stub.id.contains("..")
            {
                return Err(MailError::Unavailable);
            }
            let msg_url = format!("{}/gmail/v1/users/me/messages/{}", self.api_base, stub.id);
            let (_, msg_bytes) = self
                .oauth
                .execute_authorized(MAX_LIST_BYTES, |http, token| {
                    http.get(&msg_url).bearer_auth(token).query(&[
                        ("format", "metadata"),
                        ("metadataHeaders", "From"),
                        ("metadataHeaders", "To"),
                        ("metadataHeaders", "Cc"),
                        ("metadataHeaders", "Reply-To"),
                        ("metadataHeaders", "Subject"),
                        ("metadataHeaders", "Date"),
                        ("metadataHeaders", "Message-ID"),
                        ("metadataHeaders", "In-Reply-To"),
                        ("metadataHeaders", "References"),
                    ])
                })
                .await?;
            let meta: GmailMessage =
                serde_json::from_slice(&msg_bytes).map_err(|_| MailError::Unavailable)?;
            messages.push(gmail_envelope(
                &self.profile.account_id,
                &label_id,
                &meta,
                Vec::new(),
            ));
        }

        Ok(SearchPage {
            account: self.profile.account_id.clone(),
            folder: label_id,
            uid_validity: 0,
            messages,
            next_before_uid: None,
            next_page_token: list.next_page_token,
        })
    }

    async fn read_inner(&self, reference: MailRef) -> Result<Message, MailError> {
        self.oauth.require_scope(GMAIL_READ_SCOPES)?;
        let remote_id = reference.remote_id.as_deref().ok_or(MailError::Invalid)?;
        let url = format!("{}/gmail/v1/users/me/messages/{remote_id}", self.api_base);
        let (_, bytes) = self
            .oauth
            .execute_authorized(MAX_MESSAGE_BYTES, |http, token| {
                http.get(&url)
                    .bearer_auth(token)
                    .query(&[("format", "full")])
            })
            .await?;
        let msg: GmailMessage =
            serde_json::from_slice(&bytes).map_err(|_| MailError::Unavailable)?;

        let mut plain_body: Option<String> = None;
        let mut html_body: Option<String> = None;
        let mut attachments = Vec::new();
        if let Some(payload) = &msg.payload {
            extract_gmail_parts(payload, &mut plain_body, &mut html_body, &mut attachments);
        }
        let body = plain_body
            .or_else(|| html_body.map(|h| sanitize_html_to_text(&h)))
            .unwrap_or_default();
        let envelope = gmail_envelope(
            &self.profile.account_id,
            &reference.folder,
            &msg,
            attachments,
        );
        Ok(Message { envelope, body })
    }

    async fn create_draft_inner(&self, outgoing: OutgoingMessage) -> Result<MailRef, MailError> {
        self.oauth.require_scope(GMAIL_DRAFT_SCOPES)?;
        let thread_id = if let Some(reply_ref) = &outgoing.reply_to
            && let Some(rid) = &reply_ref.remote_id
        {
            self.fetch_thread_id(rid).await?
        } else {
            None
        };
        let draft_id = Uuid::new_v4();
        let message_id = format!("<draft-{draft_id}@{}>", self.profile.email.domain());
        let mime = build_mime_message(
            &self.profile.email,
            self.profile.display_name.as_deref(),
            &message_id,
            &outgoing,
            true,
        )
        .map_err(|_| MailError::Invalid)?;
        let raw_b64 = URL_SAFE_NO_PAD.encode(mime.formatted());
        let mut msg_obj = json!({"raw": raw_b64});
        if let Some(tid) = thread_id {
            msg_obj["threadId"] = json!(tid);
        }
        let body = json!({"message": msg_obj});
        let url = format!("{}/gmail/v1/users/me/drafts", self.api_base);
        let (_, bytes) = self
            .oauth
            .execute_authorized(MAX_LIST_BYTES, |http, token| {
                http.post(&url).bearer_auth(token).json(&body)
            })
            .await?;
        let created: GmailDraftResponse =
            serde_json::from_slice(&bytes).map_err(|_| MailError::Unavailable)?;
        let remote_id = created.message.map(|m| m.id).unwrap_or(created.id);
        Ok(MailRef {
            account: Some(self.profile.account_id.clone()),
            folder: "DRAFT".to_owned(),
            uid_validity: 0,
            uid: 0,
            remote_id: Some(remote_id),
        })
    }

    async fn deliver_inner(&self, message_id: &str, outgoing: OutgoingMessage) -> Delivery {
        if self.oauth.require_scope(GMAIL_SEND_SCOPES).is_err() {
            return Delivery::Unknown;
        }
        let thread_id = if let Some(reply_ref) = &outgoing.reply_to
            && let Some(rid) = &reply_ref.remote_id
        {
            self.fetch_thread_id(rid).await.ok().flatten()
        } else {
            None
        };
        let Ok(mime) = build_mime_message(
            &self.profile.email,
            self.profile.display_name.as_deref(),
            message_id,
            &outgoing,
            true, // Gmail /messages/send derives recipients from the raw RFC 2822 headers (including Bcc) and strips Bcc on delivery.
        ) else {
            return Delivery::Unknown;
        };
        let raw_b64 = URL_SAFE_NO_PAD.encode(mime.formatted());
        let mut payload = json!({"raw": raw_b64});
        if let Some(tid) = thread_id {
            payload["threadId"] = json!(tid);
        }
        let url = format!("{}/gmail/v1/users/me/messages/send", self.api_base);
        if self
            .oauth
            .execute_send(|http, token| http.post(&url).bearer_auth(token).json(&payload))
            .await
        {
            Delivery::Submitted
        } else {
            Delivery::Unknown
        }
    }
}

#[async_trait]
impl Mailbox for GmailRestMailbox {
    async fn list_folders(&self) -> Result<Vec<Folder>, MailError> {
        tokio::time::timeout(TOTAL_CALL_TIMEOUT, self.list_folders_inner())
            .await
            .map_err(|_| MailError::Timeout)?
    }

    async fn search(&self, query: SearchQuery) -> Result<SearchPage, MailError> {
        tokio::time::timeout(TOTAL_CALL_TIMEOUT, self.search_inner(query))
            .await
            .map_err(|_| MailError::Timeout)?
    }

    async fn read(&self, reference: MailRef) -> Result<Message, MailError> {
        tokio::time::timeout(TOTAL_CALL_TIMEOUT, self.read_inner(reference))
            .await
            .map_err(|_| MailError::Timeout)?
    }

    async fn create_draft(&self, outgoing: OutgoingMessage) -> Result<MailRef, MailError> {
        tokio::time::timeout(TOTAL_CALL_TIMEOUT, self.create_draft_inner(outgoing))
            .await
            .map_err(|_| MailError::Timeout)?
    }

    async fn check_send_permission(&self) -> Result<(), MailError> {
        self.oauth.require_scope(GMAIL_SEND_SCOPES)
    }

    async fn deliver(
        &self,
        _operation_id: Uuid,
        message_id: &str,
        outgoing: OutgoingMessage,
    ) -> Delivery {
        match tokio::time::timeout(TOTAL_CALL_TIMEOUT, self.deliver_inner(message_id, outgoing))
            .await
        {
            Ok(delivery) => delivery,
            Err(_) => Delivery::Unknown,
        }
    }
}

fn map_gmail_label(folder: &str) -> String {
    match folder.to_ascii_lowercase().as_str() {
        "inbox" => "INBOX".to_owned(),
        "drafts" | "draft" => "DRAFT".to_owned(),
        "sent" => "SENT".to_owned(),
        "trash" => "TRASH".to_owned(),
        "spam" | "junk" => "SPAM".to_owned(),
        _ => folder.to_owned(),
    }
}

fn build_gmail_q(query: &SearchQuery) -> String {
    let mut parts = Vec::new();
    if query.unseen_only {
        parts.push("is:unread".to_owned());
    }
    if let Some(from) = &query.from {
        parts.push(format!("from:({})", from.replace(['(', ')'], "")));
    }
    if let Some(subject) = &query.subject {
        parts.push(format!("subject:({})", subject.replace(['(', ')'], "")));
    }
    if let Some(since) = &query.since_date {
        parts.push(format!("after:{}", since.as_str().replace('-', "/")));
    }
    if let Some(before) = &query.before_date {
        parts.push(format!("before:{}", before.as_str().replace('-', "/")));
    }
    if let Some(text) = &query.query {
        parts.push(text.clone());
    }
    parts.join(" ")
}

#[derive(Deserialize)]
struct GmailLabelsResponse {
    #[serde(default)]
    labels: Vec<GmailLabel>,
}

#[derive(Deserialize)]
struct GmailLabel {
    id: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GmailMessageList {
    #[serde(default)]
    messages: Vec<GmailMessageStub>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct GmailMessageStub {
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GmailMinimal {
    #[serde(default)]
    thread_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GmailDraftResponse {
    id: String,
    #[serde(default)]
    message: Option<GmailMessageStub>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GmailMessage {
    id: String,
    #[serde(default)]
    label_ids: Vec<String>,
    #[serde(default)]
    internal_date: Option<String>,
    #[serde(default)]
    size_estimate: Option<u64>,
    #[serde(default)]
    payload: Option<GmailPart>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GmailPart {
    #[serde(default)]
    mime_type: String,
    #[serde(default)]
    filename: String,
    #[serde(default)]
    headers: Vec<GmailHeader>,
    #[serde(default)]
    body: Option<GmailBody>,
    #[serde(default)]
    parts: Vec<GmailPart>,
}

#[derive(Deserialize)]
struct GmailHeader {
    name: String,
    value: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GmailBody {
    #[serde(default)]
    attachment_id: Option<String>,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    data: Option<String>,
}

fn find_header<'a>(headers: &'a [GmailHeader], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str())
}

fn split_addresses(raw: Option<&str>) -> Vec<String> {
    raw.map(|s| {
        s.split(',')
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .map(str::to_owned)
            .collect()
    })
    .unwrap_or_default()
}

fn gmail_envelope(
    account_id: &crate::config::AccountId,
    folder: &str,
    msg: &GmailMessage,
    attachments: Vec<AttachmentMeta>,
) -> Envelope {
    let headers = msg
        .payload
        .as_ref()
        .map(|p| p.headers.as_slice())
        .unwrap_or(&[]);
    let date = msg
        .internal_date
        .as_deref()
        .and_then(|ms| ms.parse::<i64>().ok())
        .map(|ms| {
            let secs = ms.div_euclid(1000);
            mail_parser::DateTime::from_timestamp(secs).to_rfc3339()
        })
        .or_else(|| {
            find_header(headers, "Date").map(|raw| {
                mail_parser::DateTime::parse_rfc822(raw)
                    .map(|dt| dt.to_rfc3339())
                    .unwrap_or_else(|| raw.to_owned())
            })
        })
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_owned());

    let references = find_header(headers, "References")
        .map(|raw| raw.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default();

    Envelope {
        reference: MailRef {
            account: Some(account_id.clone()),
            folder: folder.to_owned(),
            uid_validity: 0,
            uid: 0,
            remote_id: Some(msg.id.clone()),
        },
        date,
        from: find_header(headers, "From").unwrap_or_default().to_owned(),
        to: split_addresses(find_header(headers, "To")),
        cc: split_addresses(find_header(headers, "Cc")),
        reply_to: find_header(headers, "Reply-To").map(str::to_owned),
        subject: find_header(headers, "Subject")
            .unwrap_or_default()
            .to_owned(),
        message_id: find_header(headers, "Message-ID")
            .map(str::to_owned)
            .unwrap_or_else(|| format!("<{}@gmail.invalid>", msg.id)),
        in_reply_to: find_header(headers, "In-Reply-To").map(str::to_owned),
        references,
        seen: !msg.label_ids.iter().any(|l| l == "UNREAD"),
        size_bytes: msg.size_estimate.unwrap_or(0),
        attachments,
    }
}

fn decode_gmail_b64url(raw: &str) -> Option<String> {
    let cleaned = raw.trim_end_matches('=');
    let bytes = URL_SAFE_NO_PAD.decode(cleaned.as_bytes()).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn extract_gmail_parts(
    part: &GmailPart,
    plain: &mut Option<String>,
    html: &mut Option<String>,
    attachments: &mut Vec<AttachmentMeta>,
) {
    let has_attachment_id = part
        .body
        .as_ref()
        .and_then(|b| b.attachment_id.as_ref())
        .is_some();
    if !part.filename.is_empty() || has_attachment_id {
        let filename = if part.filename.is_empty() {
            "attachment".to_owned()
        } else {
            part.filename.clone()
        };
        let size_bytes = part.body.as_ref().map(|b| b.size).unwrap_or(0);
        attachments.push(AttachmentMeta {
            filename,
            content_type: part.mime_type.to_ascii_lowercase(),
            size_bytes,
        });
        return;
    }

    if part.mime_type.eq_ignore_ascii_case("text/plain")
        && plain.is_none()
        && let Some(data) = part.body.as_ref().and_then(|b| b.data.as_deref())
        && let Some(decoded) = decode_gmail_b64url(data)
    {
        *plain = Some(decoded);
    } else if part.mime_type.eq_ignore_ascii_case("text/html")
        && html.is_none()
        && let Some(data) = part.body.as_ref().and_then(|b| b.data.as_deref())
        && let Some(decoded) = decode_gmail_b64url(data)
    {
        *html = Some(decoded);
    }

    for child in &part.parts {
        extract_gmail_parts(child, plain, html, attachments);
    }
}
