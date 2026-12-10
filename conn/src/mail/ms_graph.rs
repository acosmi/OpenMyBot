use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::config::AccountProfile;
use crate::mail::imap_smtp::TlsTrust;
use crate::mail::mime::sanitize_html_to_text;
use crate::mail::oauth::{OAuthTokenManager, build_https_client};
use crate::mail::{
    AttachmentMeta, Delivery, Envelope, Folder, FolderRole, MailError, MailRef, Mailbox, Message,
    OutgoingMessage, SearchPage, SearchQuery,
};
use crate::vault::LocalVault;

const DEFAULT_GRAPH_API_BASE: &str = "https://graph.microsoft.com";
const TOTAL_CALL_TIMEOUT: Duration = Duration::from_secs(40);
const MAX_LIST_BYTES: usize = 512 * 1024;
const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

const GRAPH_READ_SCOPES: &[&str] = &["Mail.Read", "Mail.ReadWrite"];
const GRAPH_DRAFT_SCOPES: &[&str] = &["Mail.ReadWrite"];
const GRAPH_SEND_SCOPES: &[&str] = &["Mail.Send"];

pub(crate) struct MsGraphMailbox {
    profile: AccountProfile,
    api_base: String,
    oauth: OAuthTokenManager,
}

impl MsGraphMailbox {
    pub fn new(
        profile: AccountProfile,
        vault: Arc<LocalVault>,
        tls_trust: TlsTrust,
    ) -> Result<Self> {
        let oauth_cfg = profile.oauth.as_ref().ok_or_else(|| {
            anyhow!(
                "microsoft_graph account {} missing oauth config",
                profile.account_id
            )
        })?;
        let tenant = oauth_cfg.tenant_id.as_deref().unwrap_or("common");
        let token_url = oauth_cfg.token_url.clone().unwrap_or_else(|| {
            format!("https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token")
        });
        let api_base = oauth_cfg
            .api_base_url
            .clone()
            .unwrap_or_else(|| DEFAULT_GRAPH_API_BASE.to_owned())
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

    async fn list_folders_inner(&self) -> Result<Vec<Folder>, MailError> {
        self.oauth.require_scope(GRAPH_READ_SCOPES)?;
        let url = format!("{}/v1.0/me/mailFolders", self.api_base);
        let (_, bytes) = self
            .oauth
            .execute_authorized(MAX_LIST_BYTES, |http, token| {
                http.get(&url)
                    .bearer_auth(token)
                    .query(&[("$top", "100"), ("$select", "id,displayName")])
            })
            .await?;
        let resp: GraphFolderList =
            serde_json::from_slice(&bytes).map_err(|_| MailError::Unavailable)?;
        Ok(resp
            .value
            .into_iter()
            .map(|f| {
                let role = match f.display_name.to_ascii_lowercase().as_str() {
                    "inbox" | "收件箱" => FolderRole::Inbox,
                    "drafts" | "草稿" | "草稿箱" => FolderRole::Drafts,
                    "sent items" | "sent" | "已发送邮件" | "已发送" => FolderRole::Sent,
                    "deleted items" | "trash" | "已删除邮件" => FolderRole::Trash,
                    "junk email" | "spam" | "垃圾邮件" => FolderRole::Spam,
                    "archive" | "存档" | "归档" => FolderRole::Archive,
                    _ => FolderRole::Custom,
                };
                Folder {
                    id: f.id,
                    display_name: f.display_name,
                    role,
                }
            })
            .collect())
    }

    async fn search_inner(&self, query: SearchQuery) -> Result<SearchPage, MailError> {
        self.oauth.require_scope(GRAPH_READ_SCOPES)?;
        let folder_id = map_graph_folder(&query.folder)?;

        let (_, bytes) = if let Some(rel_cursor) = &query.page_token {
            let safe_rel = validate_graph_cursor(rel_cursor)?;
            let url = format!("{}{safe_rel}", self.api_base);
            self.oauth
                .execute_authorized(MAX_LIST_BYTES, |http, token| {
                    http.get(&url).bearer_auth(token)
                })
                .await?
        } else {
            let url = format!("{}/v1.0/me/mailFolders/{folder_id}/messages", self.api_base);
            let has_text_filter =
                query.query.is_some() || query.from.is_some() || query.subject.is_some();
            let top = if has_text_filter { 50 } else { query.limit };
            let top_str = top.to_string();
            let filter = build_graph_filter(&query);
            self.oauth
                .execute_authorized(MAX_LIST_BYTES, |http, token| {
                    let mut req = http.get(&url).bearer_auth(token).query(&[
                        (
                            "$select",
                            "id,receivedDateTime,from,toRecipients,ccRecipients,replyTo,subject,internetMessageId,isRead,hasAttachments",
                        ),
                        ("$orderby", "receivedDateTime desc"),
                        ("$top", top_str.as_str()),
                    ]);
                    if !filter.is_empty() {
                        req = req.query(&[("$filter", filter.as_str())]);
                    }
                    req
                })
                .await?
        };

        let resp: GraphMessageList =
            serde_json::from_slice(&bytes).map_err(|_| MailError::Unavailable)?;
        let next_page_token = resp
            .next_link
            .as_deref()
            .and_then(|link| extract_relative_next_link(link, &self.api_base));

        let q_lower = query.query.as_deref().map(str::to_lowercase);
        let from_lower = query.from.as_deref().map(str::to_lowercase);
        let subject_lower = query.subject.as_deref().map(str::to_lowercase);

        let messages: Vec<Envelope> = resp
            .value
            .into_iter()
            .map(|m| graph_envelope(&self.profile.account_id, &folder_id, &m, Vec::new()))
            .filter(|env| {
                if query.unseen_only && env.seen {
                    return false;
                }
                if let Some(since) = &query.since_date
                    && env.date_ymd().is_none_or(|d| d < since.as_str())
                {
                    return false;
                }
                if let Some(before) = &query.before_date
                    && env.date_ymd().is_none_or(|d| d >= before.as_str())
                {
                    return false;
                }
                if let Some(from) = &from_lower
                    && !env.from.to_lowercase().contains(from)
                {
                    return false;
                }
                if let Some(subject) = &subject_lower
                    && !env.subject.to_lowercase().contains(subject)
                {
                    return false;
                }
                if let Some(text) = &q_lower {
                    let hit = env.subject.to_lowercase().contains(text)
                        || env.from.to_lowercase().contains(text)
                        || env.to.iter().any(|a| a.to_lowercase().contains(text))
                        || env.cc.iter().any(|a| a.to_lowercase().contains(text));
                    if !hit {
                        return false;
                    }
                }
                true
            })
            .take(query.limit)
            .collect();

        Ok(SearchPage {
            account: self.profile.account_id.clone(),
            folder: folder_id,
            uid_validity: 0,
            messages,
            next_before_uid: None,
            next_page_token,
        })
    }

    async fn read_inner(&self, reference: MailRef) -> Result<Message, MailError> {
        self.oauth.require_scope(GRAPH_READ_SCOPES)?;
        let remote_id = reference.remote_id.as_deref().ok_or(MailError::Invalid)?;
        let url = format!("{}/v1.0/me/messages/{remote_id}", self.api_base);
        let (_, bytes) = self
            .oauth
            .execute_authorized(MAX_MESSAGE_BYTES, |http, token| {
                http.get(&url).bearer_auth(token).query(&[(
                    "$select",
                    "id,receivedDateTime,from,toRecipients,ccRecipients,replyTo,subject,internetMessageId,internetMessageHeaders,isRead,hasAttachments,body",
                )])
            })
            .await?;
        let msg: GraphMessage =
            serde_json::from_slice(&bytes).map_err(|_| MailError::Unavailable)?;

        // Metadata-only attachments fetch: NEVER request contentBytes.
        let attachments = if msg.has_attachments {
            let att_url = format!("{}/v1.0/me/messages/{remote_id}/attachments", self.api_base);
            let (_, att_bytes) = self
                .oauth
                .execute_authorized(MAX_LIST_BYTES, |http, token| {
                    http.get(&att_url)
                        .bearer_auth(token)
                        .query(&[("$select", "name,contentType,size")])
                })
                .await?;
            let att_list: GraphAttachmentList =
                serde_json::from_slice(&att_bytes).map_err(|_| MailError::Unavailable)?;
            att_list
                .value
                .into_iter()
                .map(|a| AttachmentMeta {
                    filename: a.name,
                    content_type: a.content_type.to_ascii_lowercase(),
                    size_bytes: a.size,
                })
                .collect()
        } else {
            Vec::new()
        };

        let body = match &msg.body {
            Some(b) if b.content_type.eq_ignore_ascii_case("html") => {
                sanitize_html_to_text(&b.content)
            }
            Some(b) => b.content.clone(),
            None => String::new(),
        };
        let envelope = graph_envelope(
            &self.profile.account_id,
            &reference.folder,
            &msg,
            attachments,
        );
        Ok(Message { envelope, body })
    }

    async fn create_draft_inner(&self, outgoing: OutgoingMessage) -> Result<MailRef, MailError> {
        self.oauth.require_scope(GRAPH_DRAFT_SCOPES)?;
        let payload = build_graph_message_json(&self.profile, None, &outgoing);
        let url = format!("{}/v1.0/me/messages", self.api_base);
        let (_, bytes) = self
            .oauth
            .execute_authorized(MAX_LIST_BYTES, |http, token| {
                http.post(&url).bearer_auth(token).json(&payload)
            })
            .await?;
        let created: GraphCreatedId =
            serde_json::from_slice(&bytes).map_err(|_| MailError::Unavailable)?;
        Ok(MailRef {
            account: Some(self.profile.account_id.clone()),
            folder: "drafts".to_owned(),
            uid_validity: 0,
            uid: 0,
            remote_id: Some(created.id),
        })
    }

    async fn deliver_inner(&self, message_id: &str, outgoing: OutgoingMessage) -> Delivery {
        if self.oauth.require_scope(GRAPH_SEND_SCOPES).is_err() {
            return Delivery::Unknown;
        }
        let message = build_graph_message_json(&self.profile, Some(message_id), &outgoing);
        let payload = json!({
            "message": message,
            "saveToSentItems": true
        });
        let url = format!("{}/v1.0/me/sendMail", self.api_base);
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
impl Mailbox for MsGraphMailbox {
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
        self.oauth.require_scope(GRAPH_SEND_SCOPES)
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

fn map_graph_folder(folder: &str) -> Result<String, MailError> {
    let mapped = match folder.to_ascii_lowercase().as_str() {
        "inbox" => "inbox",
        "drafts" | "draft" => "drafts",
        "sent" | "sent items" => "sentitems",
        "trash" | "deleted items" => "deleteditems",
        "spam" | "junk" | "junk email" => "junkemail",
        "archive" => "archive",
        _ => {
            if folder
                .bytes()
                .any(|b| matches!(b, b'/' | b'\\' | b'?' | b'#' | b'%'))
                || folder.contains("..")
            {
                return Err(MailError::Invalid);
            }
            return Ok(folder.to_owned());
        }
    };
    Ok(mapped.to_owned())
}

fn build_graph_filter(query: &SearchQuery) -> String {
    let mut clauses = Vec::new();
    if query.unseen_only {
        clauses.push("isRead eq false".to_owned());
    }
    if let Some(since) = &query.since_date {
        clauses.push(format!("receivedDateTime ge {}T00:00:00Z", since.as_str()));
    }
    if let Some(before) = &query.before_date {
        clauses.push(format!("receivedDateTime lt {}T00:00:00Z", before.as_str()));
    }
    clauses.join(" and ")
}

fn validate_graph_cursor(cursor: &str) -> Result<&str, MailError> {
    let path = cursor.split('?').next().unwrap_or("");
    let rest = path
        .strip_prefix("/v1.0/me/mailFolders")
        .and_then(|s| s.strip_suffix("/messages"));
    let valid_folder_segment = match rest {
        Some(seg) if seg.starts_with('/') => seg.len() > 1 && !seg[1..].contains('/'),
        Some(seg) if seg.starts_with('(') && seg.ends_with(')') => {
            seg.len() > 2 && !seg.contains('/')
        }
        _ => false,
    };
    if !valid_folder_segment
        || cursor.len() > 512
        || !cursor.bytes().all(|b| b.is_ascii_graphic())
        || cursor.contains("..")
        || cursor.contains("//")
        || cursor.bytes().any(|b| matches!(b, b'@' | b'\\' | b'#'))
    {
        return Err(MailError::Invalid);
    }
    Ok(cursor)
}

fn extract_relative_next_link(next_link: &str, api_base: &str) -> Option<String> {
    let rel = next_link.strip_prefix(api_base)?;
    if validate_graph_cursor(rel).is_ok() {
        Some(rel.to_owned())
    } else {
        None
    }
}

fn build_graph_message_json(
    profile: &AccountProfile,
    internet_message_id: Option<&str>,
    outgoing: &OutgoingMessage,
) -> Value {
    let to_recipients: Vec<Value> = outgoing
        .to
        .iter()
        .map(|a| json!({"emailAddress": {"address": a.as_str()}}))
        .collect();
    let cc_recipients: Vec<Value> = outgoing
        .cc
        .iter()
        .map(|a| json!({"emailAddress": {"address": a.as_str()}}))
        .collect();
    let bcc_recipients: Vec<Value> = outgoing
        .bcc
        .iter()
        .map(|a| json!({"emailAddress": {"address": a.as_str()}}))
        .collect();

    let mut from_obj = json!({"address": profile.email.as_str()});
    if let Some(name) = &profile.display_name {
        from_obj["name"] = json!(name);
    }

    let mut msg = json!({
        "subject": outgoing.subject,
        "body": {
            "contentType": "Text",
            "content": outgoing.body
        },
        "from": {"emailAddress": from_obj},
        "toRecipients": to_recipients,
    });
    if !cc_recipients.is_empty() {
        msg["ccRecipients"] = json!(cc_recipients);
    }
    if !bcc_recipients.is_empty() {
        msg["bccRecipients"] = json!(bcc_recipients);
    }
    if let Some(mid) = internet_message_id {
        msg["internetMessageId"] = json!(mid);
    }
    let mut headers = Vec::new();
    if let Some(irt) = &outgoing.in_reply_to {
        headers.push(json!({"name": "In-Reply-To", "value": irt}));
    }
    if !outgoing.references.is_empty() {
        headers.push(json!({"name": "References", "value": outgoing.references.join(" ")}));
    }
    if !headers.is_empty() {
        msg["internetMessageHeaders"] = json!(headers);
    }
    msg
}

#[derive(Deserialize)]
struct GraphFolderList {
    #[serde(default)]
    value: Vec<GraphFolder>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphFolder {
    id: String,
    display_name: String,
}

#[derive(Deserialize)]
struct GraphMessageList {
    #[serde(default)]
    value: Vec<GraphMessage>,
    #[serde(default, rename = "@odata.nextLink")]
    next_link: Option<String>,
}

#[derive(Deserialize)]
struct GraphCreatedId {
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphMessage {
    id: String,
    #[serde(default)]
    received_date_time: String,
    #[serde(default)]
    from: Option<GraphRecipient>,
    #[serde(default)]
    to_recipients: Vec<GraphRecipient>,
    #[serde(default)]
    cc_recipients: Vec<GraphRecipient>,
    #[serde(default)]
    reply_to: Vec<GraphRecipient>,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    internet_message_id: Option<String>,
    #[serde(default)]
    internet_message_headers: Vec<GraphInternetHeader>,
    #[serde(default)]
    is_read: bool,
    #[serde(default)]
    has_attachments: bool,
    #[serde(default)]
    body: Option<GraphBody>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphRecipient {
    email_address: GraphEmailAddress,
}

#[derive(Deserialize)]
struct GraphEmailAddress {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    address: String,
}

#[derive(Deserialize)]
struct GraphInternetHeader {
    name: String,
    value: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphBody {
    #[serde(default)]
    content_type: String,
    #[serde(default)]
    content: String,
}

#[derive(Deserialize)]
struct GraphAttachmentList {
    #[serde(default)]
    value: Vec<GraphAttachment>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphAttachment {
    #[serde(default)]
    name: String,
    #[serde(default)]
    content_type: String,
    #[serde(default)]
    size: u64,
}

fn format_graph_recipient(r: &GraphRecipient) -> String {
    match r.email_address.name.as_deref().map(str::trim) {
        Some(name) if !name.is_empty() && !name.eq_ignore_ascii_case(&r.email_address.address) => {
            format!("{name} <{}>", r.email_address.address)
        }
        _ => r.email_address.address.clone(),
    }
}

fn graph_envelope(
    account_id: &crate::config::AccountId,
    folder: &str,
    msg: &GraphMessage,
    attachments: Vec<AttachmentMeta>,
) -> Envelope {
    let find_hdr = |name: &str| {
        msg.internet_message_headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str())
    };
    let in_reply_to = find_hdr("In-Reply-To").map(str::to_owned);
    let references = find_hdr("References")
        .map(|raw| raw.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default();
    let size_bytes = msg
        .body
        .as_ref()
        .map(|b| b.content.len() as u64)
        .unwrap_or(0)
        + attachments.iter().map(|a| a.size_bytes).sum::<u64>();

    Envelope {
        reference: MailRef {
            account: Some(account_id.clone()),
            folder: folder.to_owned(),
            uid_validity: 0,
            uid: 0,
            remote_id: Some(msg.id.clone()),
        },
        date: if msg.received_date_time.is_empty() {
            "1970-01-01T00:00:00Z".to_owned()
        } else {
            msg.received_date_time.clone()
        },
        from: msg
            .from
            .as_ref()
            .map(format_graph_recipient)
            .unwrap_or_default(),
        to: msg
            .to_recipients
            .iter()
            .map(format_graph_recipient)
            .collect(),
        cc: msg
            .cc_recipients
            .iter()
            .map(format_graph_recipient)
            .collect(),
        reply_to: msg.reply_to.first().map(format_graph_recipient),
        subject: msg.subject.clone(),
        message_id: msg
            .internet_message_id
            .clone()
            .unwrap_or_else(|| format!("<{}@graph.invalid>", msg.id)),
        in_reply_to,
        references,
        seen: msg.is_read,
        size_bytes,
        attachments,
    }
}

#[cfg(test)]
mod tests {
    use super::validate_graph_cursor;
    use crate::mail::MailError;

    #[test]
    fn validate_graph_cursor_restricts_to_mail_folder_messages() {
        assert!(validate_graph_cursor("/v1.0/me/mailFolders/inbox/messages?$skip=1").is_ok());
        assert!(
            validate_graph_cursor("/v1.0/me/mailFolders('inbox')/messages?$skiptoken=abc").is_ok()
        );
        for bad in [
            "https://169.254.169.254/latest/meta-data",
            "/v1.0/me/messages/mmsg-2/attachments",
            "/v1.0/me/drive/root/children",
            "/v1.0/me/mailFolders/messages",
            "/v1.0/me/mailFolders/inbox/messages/mmsg-2/attachments",
            "/v1.0/me/mailFoldersEvil/inbox/messages",
            "/v1.0/me/mailFolders/inbox/childFolders/x/messages",
        ] {
            assert!(
                matches!(validate_graph_cursor(bad), Err(MailError::Invalid)),
                "cursor should be rejected: {bad}"
            );
        }
    }
}
