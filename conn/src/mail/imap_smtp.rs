#[cfg(test)]
#[path = "imap_smtp_tests.rs"]
mod tests;

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use async_imap::imap_proto::{
    Address as ImapAddress, Envelope as ImapEnvelope, MailboxDatum, MailboxListData, Response,
    SectionPath, Status,
};
use async_imap::types::{Flag, NameAttribute};
use async_trait::async_trait;
use futures_util::TryStreamExt as _;
use lettre::transport::smtp::authentication::Credentials;
#[cfg(test)]
use lettre::transport::smtp::client::Certificate as LettreCertificate;
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::{AsyncSmtpTransport, AsyncTransport as _, Tokio1Executor};
#[cfg(test)]
use rustls::pki_types::CertificateDer;
use rustls::pki_types::ServerName;
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::{AccountId, AccountProfile, EndpointConfig, TlsMode};
use crate::vault::LocalVault;

use super::mime::{
    MAX_PART_FETCH_BYTES, build_mime_message, decode_body_part, decode_rfc2047_header,
    inspect_bodystructure, parse_thread_headers_from_raw,
};
use super::providers::{
    RawImapFolder, ResolvedMailEndpoints, resolve_endpoints, resolve_folders, resolve_role_folder,
    resolve_wire_folder,
};
use super::{
    Delivery, Envelope, Folder, FolderRole, MailError, MailRef, Mailbox, Message, OutgoingMessage,
    SearchPage, SearchQuery,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const OP_TIMEOUT: Duration = Duration::from_secs(20);
const TOTAL_CALL_TIMEOUT: Duration = Duration::from_secs(40);
const MAX_SEARCH_WINDOW: usize = 200;

#[derive(Clone, Default)]
pub(crate) enum TlsTrust {
    #[default]
    WebPki,
    #[cfg(test)]
    CustomRoots(Vec<CertificateDer<'static>>),
}

#[derive(Clone)]
pub(crate) enum SecretSource {
    Vault(Arc<LocalVault>),
    #[cfg(test)]
    Static(Zeroizing<String>),
}

impl fmt::Debug for SecretSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretSource(<redacted>)")
    }
}

impl SecretSource {
    fn load(&self, account_id: &AccountId) -> Result<Zeroizing<String>, MailError> {
        match self {
            Self::Vault(vault) => vault
                .get_secret(account_id.as_str())
                .map_err(|_| MailError::AuthFailed),
            #[cfg(test)]
            Self::Static(secret) => Ok(secret.clone()),
        }
    }
}

pub(crate) struct ImapSmtpMailbox {
    profile: AccountProfile,
    endpoints: ResolvedMailEndpoints,
    secrets: SecretSource,
    tls_trust: TlsTrust,
}

type ImapSession = async_imap::Session<TlsStream<TcpStream>>;

impl ImapSmtpMailbox {
    pub fn new(
        profile: AccountProfile,
        secrets: SecretSource,
        tls_trust: TlsTrust,
    ) -> Result<Self> {
        let endpoints = resolve_endpoints(&profile)?;
        Ok(Self {
            profile,
            endpoints,
            secrets,
            tls_trust,
        })
    }

    fn build_rustls_config(&self) -> Result<Arc<rustls::ClientConfig>> {
        let mut roots = rustls::RootCertStore::empty();
        match &self.tls_trust {
            TlsTrust::WebPki => {
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            }
            #[cfg(test)]
            TlsTrust::CustomRoots(certs) => {
                for cert in certs {
                    roots.add(cert.clone())?;
                }
            }
        }
        Ok(Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ))
    }

    fn build_smtp_transport(
        &self,
        secret: &Zeroizing<String>,
    ) -> Result<AsyncSmtpTransport<Tokio1Executor>> {
        let smtp = &self.endpoints.smtp;
        #[cfg(test)]
        let tls_builder = {
            let mut b = TlsParameters::builder(smtp.host.clone());
            if let TlsTrust::CustomRoots(certs) = &self.tls_trust {
                for cert in certs {
                    let lettre_cert = LettreCertificate::from_der(cert.as_ref().to_vec())
                        .context("parse test SMTP root cert")?;
                    b = b.add_root_certificate(lettre_cert);
                }
            }
            b
        };
        #[cfg(not(test))]
        let tls_builder = TlsParameters::builder(smtp.host.clone());

        let tls_params = tls_builder
            .build_rustls()
            .context("configure SMTP rustls")?;
        let tls = match smtp.tls {
            TlsMode::ImplicitTls => Tls::Wrapper(tls_params),
            TlsMode::StartTls => Tls::Required(tls_params),
        };
        let creds = Credentials::new(self.profile.email.as_str().to_owned(), secret.to_string());
        Ok(
            AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&smtp.host)
                .port(smtp.port)
                .tls(tls)
                .credentials(creds)
                .timeout(Some(OP_TIMEOUT))
                .build(),
        )
    }

    async fn connect_imap_tls(&self) -> Result<(TlsStream<TcpStream>, String)> {
        let imap: &EndpointConfig = &self.endpoints.imap;
        let tcp = tokio::time::timeout(
            CONNECT_TIMEOUT,
            TcpStream::connect((imap.host.as_str(), imap.port)),
        )
        .await
        .context("IMAP TCP connect timeout")?
        .context("IMAP TCP connect failed")?;

        let tls_config = self.build_rustls_config()?;
        let server_name =
            ServerName::try_from(imap.host.clone()).context("invalid IMAP TLS server name")?;
        let connector = TlsConnector::from(tls_config);

        match imap.tls {
            TlsMode::ImplicitTls => {
                let tls =
                    tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp))
                        .await
                        .context("IMAP TLS handshake timeout")?
                        .context("IMAP TLS handshake failed")?;
                let proto = tls
                    .get_ref()
                    .1
                    .protocol_version()
                    .map(|v| format!("{v:?}"))
                    .unwrap_or_else(|| "unknown".to_owned());
                Ok((tls, proto))
            }
            TlsMode::StartTls => {
                let mut plain = async_imap::Client::new(tcp);
                tokio::time::timeout(OP_TIMEOUT, plain.read_response())
                    .await
                    .context("IMAP greeting timeout")?
                    .context("IMAP greeting failed")?;
                tokio::time::timeout(OP_TIMEOUT, plain.run_command_and_check_ok("STARTTLS", None))
                    .await
                    .context("IMAP STARTTLS timeout")?
                    .context("IMAP STARTTLS rejected")?;
                let tcp = plain.into_inner();
                let tls =
                    tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp))
                        .await
                        .context("IMAP STARTTLS handshake timeout")?
                        .context("IMAP STARTTLS handshake failed")?;
                let proto = tls
                    .get_ref()
                    .1
                    .protocol_version()
                    .map(|v| format!("{v:?}"))
                    .unwrap_or_else(|| "unknown".to_owned());
                Ok((tls, proto))
            }
        }
    }

    async fn connect_and_login(&self) -> Result<ImapSession, MailError> {
        let secret = self.secrets.load(&self.profile.account_id)?;
        let (tls, _) = self
            .connect_imap_tls()
            .await
            .map_err(|_| MailError::Unavailable)?;
        let mut client = async_imap::Client::new(tls);
        if self.endpoints.imap.tls == TlsMode::ImplicitTls {
            tokio::time::timeout(OP_TIMEOUT, client.read_response())
                .await
                .map_err(|_| MailError::Timeout)?
                .map_err(|_| MailError::Unavailable)?
                .ok_or(MailError::Unavailable)?;
        }
        let mut session = tokio::time::timeout(
            OP_TIMEOUT,
            client.login(self.profile.email.as_str(), secret.as_str()),
        )
        .await
        .map_err(|_| MailError::Timeout)?
        .map_err(|_| MailError::AuthFailed)?;

        if self.endpoints.requires_imap_id {
            self.send_imap_id(&mut session).await?;
        }
        Ok(session)
    }

    async fn send_imap_id(&self, session: &mut ImapSession) -> Result<(), MailError> {
        let email = self.profile.email.as_str();
        let tuple = [
            ("name", Some("connectors-gateway")),
            ("version", Some(env!("CARGO_PKG_VERSION"))),
            ("vendor", Some("openmybot")),
            ("contact", Some(email)),
        ];
        tokio::time::timeout(OP_TIMEOUT, session.id(tuple))
            .await
            .map_err(|_| MailError::Timeout)?
            .map_err(|_| MailError::Unavailable)?;
        Ok(())
    }

    async fn fetch_folder_list(&self, session: &mut ImapSession) -> Result<Vec<Folder>, MailError> {
        let tag = tokio::time::timeout(OP_TIMEOUT, session.run_command(r#"LIST "" "*""#))
            .await
            .map_err(|_| MailError::Timeout)?
            .map_err(|_| MailError::Unavailable)?;
        let mut raw = Vec::new();
        loop {
            let resp = tokio::time::timeout(OP_TIMEOUT, session.read_response())
                .await
                .map_err(|_| MailError::Timeout)?
                .map_err(|_| MailError::Unavailable)?
                .ok_or(MailError::Unavailable)?;
            match resp.parsed() {
                Response::MailboxData(MailboxDatum::List(MailboxListData {
                    name_attributes,
                    name,
                    ..
                })) => {
                    raw.push(RawImapFolder {
                        raw_name: name.to_string(),
                        attributes: name_attributes.iter().map(own_name_attr).collect(),
                    });
                }
                Response::Done {
                    tag: done_tag,
                    status,
                    ..
                } if *done_tag == tag => {
                    if *status != Status::Ok {
                        return Err(MailError::Unavailable);
                    }
                    break;
                }
                _ => {}
            }
        }
        Ok(resolve_folders(&raw, &self.endpoints))
    }

    /// Direct step-by-step connection diagnostic probe (zero mail sent, zero secrets emitted).
    pub async fn doctor_probe(&self) -> Value {
        let started = Instant::now();

        // 1. DNS resolution for IMAP & SMTP hosts.
        let dns_step = {
            let t0 = Instant::now();
            let imap_res = tokio::time::timeout(
                CONNECT_TIMEOUT,
                tokio::net::lookup_host((
                    self.endpoints.imap.host.as_str(),
                    self.endpoints.imap.port,
                )),
            )
            .await;
            let smtp_res = tokio::time::timeout(
                CONNECT_TIMEOUT,
                tokio::net::lookup_host((
                    self.endpoints.smtp.host.as_str(),
                    self.endpoints.smtp.port,
                )),
            )
            .await;
            match (imap_res, smtp_res) {
                (Ok(Ok(imap_addrs)), Ok(Ok(smtp_addrs))) => {
                    let imap_ips: Vec<_> = imap_addrs.collect();
                    let smtp_ips: Vec<_> = smtp_addrs.collect();
                    json!({
                        "status": "ok",
                        "elapsed_ms": t0.elapsed().as_millis() as u64,
                        "imap_addresses": imap_ips.len(),
                        "smtp_addresses": smtp_ips.len(),
                        "imap_ipv4": imap_ips.iter().any(|a| a.is_ipv4()),
                        "imap_ipv6": imap_ips.iter().any(|a| a.is_ipv6()),
                    })
                }
                _ => json!({
                    "status": "error",
                    "elapsed_ms": t0.elapsed().as_millis() as u64,
                    "error": "dns_resolve_failed"
                }),
            }
        };

        // 2-5. IMAP TLS -> Auth -> ID -> Folders.
        let mut imap_tls_step = json!({"status": "skipped"});
        let mut imap_auth_step = json!({"status": "skipped"});
        let mut imap_id_step = json!({"status": "skipped"});
        let mut imap_folders_step = json!({"status": "skipped"});

        let secret = self.secrets.load(&self.profile.account_id);
        let t_tls = Instant::now();
        match self.connect_imap_tls().await {
            Ok((tls, tls_version)) => {
                imap_tls_step = json!({
                    "status": "ok",
                    "tls_version": tls_version,
                    "elapsed_ms": t_tls.elapsed().as_millis() as u64,
                });
                let mut client = async_imap::Client::new(tls);
                let greeting_ok = if self.endpoints.imap.tls == TlsMode::ImplicitTls {
                    matches!(
                        tokio::time::timeout(OP_TIMEOUT, client.read_response()).await,
                        Ok(Ok(Some(_)))
                    )
                } else {
                    true
                };
                if !greeting_ok {
                    imap_auth_step = json!({"status": "error", "error": "imap_greeting_failed"});
                } else if let Ok(sec) = &secret {
                    let t_auth = Instant::now();
                    match tokio::time::timeout(
                        OP_TIMEOUT,
                        client.login(self.profile.email.as_str(), sec.as_str()),
                    )
                    .await
                    {
                        Ok(Ok(mut session)) => {
                            imap_auth_step = json!({
                                "status": "ok",
                                "elapsed_ms": t_auth.elapsed().as_millis() as u64,
                            });
                            let id_ok = if self.endpoints.requires_imap_id {
                                let t_id = Instant::now();
                                match self.send_imap_id(&mut session).await {
                                    Ok(()) => {
                                        imap_id_step = json!({
                                            "status": "ok",
                                            "required": true,
                                            "elapsed_ms": t_id.elapsed().as_millis() as u64,
                                        });
                                        true
                                    }
                                    Err(_) => {
                                        imap_id_step = json!({
                                            "status": "error",
                                            "required": true,
                                            "error": "imap_id_failed",
                                        });
                                        false
                                    }
                                }
                            } else {
                                imap_id_step = json!({"status": "skipped", "required": false});
                                true
                            };
                            if id_ok {
                                let t_list = Instant::now();
                                match self.fetch_folder_list(&mut session).await {
                                    Ok(folders) => {
                                        let find_role = |role: FolderRole| {
                                            resolve_role_folder(&folders, role, &self.endpoints)
                                                .and_then(|id| {
                                                    folders
                                                        .iter()
                                                        .find(|f| f.id == id)
                                                        .map(|f| json!({"id": f.id, "display_name": f.display_name}))
                                                })
                                        };
                                        imap_folders_step = json!({
                                            "status": "ok",
                                            "count": folders.len(),
                                            "elapsed_ms": t_list.elapsed().as_millis() as u64,
                                            "roles": {
                                                "inbox": find_role(FolderRole::Inbox),
                                                "drafts": find_role(FolderRole::Drafts),
                                                "sent": find_role(FolderRole::Sent),
                                            }
                                        });
                                    }
                                    Err(_) => {
                                        imap_folders_step = json!({
                                            "status": "error",
                                            "error": "imap_list_failed",
                                        });
                                    }
                                }
                            }
                            let _ = tokio::time::timeout(Duration::from_secs(5), session.logout())
                                .await;
                        }
                        _ => {
                            imap_auth_step = json!({
                                "status": "error",
                                "elapsed_ms": t_auth.elapsed().as_millis() as u64,
                                "error": "imap_auth_failed",
                            });
                        }
                    }
                } else {
                    imap_auth_step = json!({"status": "error", "error": "secret_not_configured"});
                }
            }
            Err(_) => {
                imap_tls_step = json!({
                    "status": "error",
                    "elapsed_ms": t_tls.elapsed().as_millis() as u64,
                    "error": "imap_tls_failed",
                });
            }
        }

        // 6. SMTP TLS + EHLO + AUTH + QUIT (zero mail sent).
        let smtp_step = {
            let t0 = Instant::now();
            match &secret {
                Ok(sec) => match self.build_smtp_transport(sec) {
                    Ok(transport) => {
                        match tokio::time::timeout(OP_TIMEOUT, transport.test_connection()).await {
                            Ok(Ok(true)) => json!({
                                "status": "ok",
                                "elapsed_ms": t0.elapsed().as_millis() as u64,
                                "mail_sent": false,
                            }),
                            _ => json!({
                                "status": "error",
                                "elapsed_ms": t0.elapsed().as_millis() as u64,
                                "error": "smtp_auth_or_tls_failed",
                            }),
                        }
                    }
                    Err(_) => json!({"status": "error", "error": "smtp_config_failed"}),
                },
                Err(_) => json!({"status": "error", "error": "secret_not_configured"}),
            }
        };

        let all_ok = dns_step["status"] == "ok"
            && imap_tls_step["status"] == "ok"
            && imap_auth_step["status"] == "ok"
            && matches!(imap_id_step["status"].as_str(), Some("ok" | "skipped"))
            && imap_folders_step["status"] == "ok"
            && smtp_step["status"] == "ok";

        json!({
            "account_id": self.profile.account_id,
            "provider": self.profile.provider,
            "email": self.profile.email,
            "status": if all_ok { "ok" } else { "error" },
            "elapsed_ms": started.elapsed().as_millis() as u64,
            "steps": {
                "dns_resolve": dns_step,
                "imap_tls_handshake": imap_tls_step,
                "imap_auth": imap_auth_step,
                "imap_id_handshake": imap_id_step,
                "imap_folders": imap_folders_step,
                "smtp_tls_and_auth": smtp_step,
            }
        })
    }

    async fn list_folders_inner(&self) -> Result<Vec<Folder>, MailError> {
        let mut session = self.connect_and_login().await?;
        let folders = self.fetch_folder_list(&mut session).await?;
        let _ = tokio::time::timeout(Duration::from_secs(3), session.logout()).await;
        Ok(folders)
    }

    async fn search_inner(&self, query: SearchQuery) -> Result<SearchPage, MailError> {
        let mut session = self.connect_and_login().await?;
        let folders = self.fetch_folder_list(&mut session).await?;
        let wire_folder = resolve_wire_folder(&folders, &query.folder, &self.endpoints);
        let mbox = tokio::time::timeout(OP_TIMEOUT, session.examine(&wire_folder))
            .await
            .map_err(|_| MailError::Timeout)?
            .map_err(|_| MailError::FolderNotFound)?;
        let uid_validity = mbox.uid_validity.unwrap_or(1);

        let search_expr = build_imap_search_criteria(&query);
        let uid_set = tokio::time::timeout(OP_TIMEOUT, session.uid_search(&search_expr))
            .await
            .map_err(|_| MailError::Timeout)?
            .map_err(|_| MailError::Unavailable)?;

        let mut uids: Vec<u32> = uid_set
            .into_iter()
            .filter(|&uid| query.before_uid.is_none_or(|cursor| uid < cursor))
            .collect();
        // Descending newest-first UID order.
        uids.sort_unstable_by(|a, b| b.cmp(a));
        let has_older_beyond_window = uids.len() > MAX_SEARCH_WINDOW;
        uids.truncate(MAX_SEARCH_WINDOW);

        if uids.is_empty() {
            let _ = tokio::time::timeout(Duration::from_secs(3), session.logout()).await;
            return Ok(SearchPage {
                account: self.profile.account_id.clone(),
                folder: wire_folder,
                uid_validity,
                messages: Vec::new(),
                next_before_uid: None,
                next_page_token: None,
            });
        }

        let seq_list = uids
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let stream = tokio::time::timeout(
            OP_TIMEOUT,
            session.uid_fetch(&seq_list, "(UID FLAGS INTERNALDATE RFC822.SIZE ENVELOPE)"),
        )
        .await
        .map_err(|_| MailError::Timeout)?
        .map_err(|_| MailError::Unavailable)?;
        let fetches: Vec<_> = tokio::time::timeout(OP_TIMEOUT, stream.try_collect())
            .await
            .map_err(|_| MailError::Timeout)?
            .map_err(|_| MailError::Unavailable)?;

        let mut envelopes: Vec<Envelope> = fetches
            .iter()
            .filter_map(|fetch| {
                let uid = fetch.uid?;
                Some(envelope_from_fetch(
                    &self.profile.account_id,
                    &wire_folder,
                    uid_validity,
                    uid,
                    fetch,
                    None,
                    Vec::new(),
                    Vec::new(),
                ))
            })
            .collect();
        envelopes.sort_unstable_by_key(|a| std::cmp::Reverse(a.reference.uid));

        let q_lower = query.query.as_deref().map(str::to_lowercase);
        let from_lower = query.from.as_deref().map(str::to_lowercase);
        let subject_lower = query.subject.as_deref().map(str::to_lowercase);

        let mut matching = envelopes.into_iter().filter(|env| {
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
        });

        let messages: Vec<Envelope> = matching.by_ref().take(query.limit).collect();
        let more_in_window = matching.next().is_some();
        let next_before_uid = if more_in_window {
            messages.last().map(|m| m.reference.uid)
        } else if has_older_beyond_window {
            uids.last().copied()
        } else {
            None
        };

        let _ = tokio::time::timeout(Duration::from_secs(3), session.logout()).await;
        Ok(SearchPage {
            account: self.profile.account_id.clone(),
            folder: wire_folder,
            uid_validity,
            messages,
            next_before_uid,
            next_page_token: None,
        })
    }

    async fn read_inner(&self, reference: MailRef) -> Result<Message, MailError> {
        let mut session = self.connect_and_login().await?;
        let folders = self.fetch_folder_list(&mut session).await?;
        let wire_folder = resolve_wire_folder(&folders, &reference.folder, &self.endpoints);
        let mbox = tokio::time::timeout(OP_TIMEOUT, session.examine(&wire_folder))
            .await
            .map_err(|_| MailError::Timeout)?
            .map_err(|_| MailError::FolderNotFound)?;
        let uid_validity = mbox.uid_validity.unwrap_or(1);
        if uid_validity != reference.uid_validity {
            let _ = tokio::time::timeout(Duration::from_secs(3), session.logout()).await;
            return Err(MailError::StaleReference);
        }

        // Step 1: Fetch metadata + BODYSTRUCTURE + threading headers (never full BODY.PEEK[]).
        let uid_str = reference.uid.to_string();
        let meta_stream = tokio::time::timeout(
            OP_TIMEOUT,
            session.uid_fetch(
                &uid_str,
                "(UID FLAGS INTERNALDATE RFC822.SIZE ENVELOPE BODYSTRUCTURE BODY.PEEK[HEADER.FIELDS (REFERENCES IN-REPLY-TO)])",
            ),
        )
        .await
        .map_err(|_| MailError::Timeout)?
        .map_err(|_| MailError::Unavailable)?;
        let meta_fetches: Vec<_> = tokio::time::timeout(OP_TIMEOUT, meta_stream.try_collect())
            .await
            .map_err(|_| MailError::Timeout)?
            .map_err(|_| MailError::Unavailable)?;
        let meta = meta_fetches
            .into_iter()
            .find(|f| f.uid == Some(reference.uid))
            .ok_or(MailError::NotFound)?;

        let (hdr_in_reply_to, hdr_references) = meta
            .header()
            .map(parse_thread_headers_from_raw)
            .unwrap_or((None, Vec::new()));

        let body_plan = meta
            .bodystructure()
            .map(inspect_bodystructure)
            .unwrap_or_default();

        let envelope = envelope_from_fetch(
            &self.profile.account_id,
            &wire_folder,
            uid_validity,
            reference.uid,
            &meta,
            hdr_in_reply_to,
            hdr_references,
            body_plan.attachments,
        );

        // Step 2: Fetch ONLY the selected text section bounded to <= 256 KiB via BODY.PEEK.
        let body = if let Some(text_plan) = body_plan.best_text {
            let section_str = text_plan.section_string();
            let fetch_query = format!("BODY.PEEK[{section_str}]<0.{MAX_PART_FETCH_BYTES}>");
            let part_stream =
                tokio::time::timeout(OP_TIMEOUT, session.uid_fetch(&uid_str, &fetch_query))
                    .await
                    .map_err(|_| MailError::Timeout)?
                    .map_err(|_| MailError::Unavailable)?;
            let part_fetches: Vec<_> = tokio::time::timeout(OP_TIMEOUT, part_stream.try_collect())
                .await
                .map_err(|_| MailError::Timeout)?
                .map_err(|_| MailError::Unavailable)?;
            let path = SectionPath::Part(text_plan.section.clone(), None);
            let raw_bytes = part_fetches
                .iter()
                .find_map(|f| f.section(&path))
                .ok_or(MailError::Unavailable)?;
            decode_body_part(raw_bytes, &text_plan)
        } else {
            String::new()
        };

        let _ = tokio::time::timeout(Duration::from_secs(3), session.logout()).await;
        Ok(Message { envelope, body })
    }

    async fn create_draft_inner(&self, outgoing: OutgoingMessage) -> Result<MailRef, MailError> {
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
        let raw_mime = mime.formatted();

        let mut session = self.connect_and_login().await?;
        let folders = self.fetch_folder_list(&mut session).await?;
        let drafts_wire = resolve_role_folder(&folders, FolderRole::Drafts, &self.endpoints)
            .ok_or(MailError::FolderNotFound)?;
        tokio::time::timeout(
            OP_TIMEOUT,
            session.append(&drafts_wire, Some("(\\Draft)"), None, &raw_mime),
        )
        .await
        .map_err(|_| MailError::Timeout)?
        .map_err(|_| MailError::Unavailable)?;

        let mbox = tokio::time::timeout(OP_TIMEOUT, session.examine(&drafts_wire))
            .await
            .map_err(|_| MailError::Timeout)?
            .map_err(|_| MailError::Unavailable)?;
        let uid_validity = mbox.uid_validity.unwrap_or(1);
        let uid = mbox
            .uid_next
            .and_then(|next| next.checked_sub(1))
            .filter(|&u| u > 0)
            .unwrap_or_else(|| mbox.exists.max(1));

        let _ = tokio::time::timeout(Duration::from_secs(3), session.logout()).await;
        Ok(MailRef {
            account: Some(self.profile.account_id.clone()),
            folder: drafts_wire,
            uid_validity,
            uid,
            remote_id: None,
        })
    }

    async fn deliver_inner(&self, message_id: &str, outgoing: OutgoingMessage) -> Delivery {
        let Ok(secret) = self.secrets.load(&self.profile.account_id) else {
            return Delivery::Unknown;
        };
        let Ok(mime) = build_mime_message(
            &self.profile.email,
            self.profile.display_name.as_deref(),
            message_id,
            &outgoing,
            false,
        ) else {
            return Delivery::Unknown;
        };
        let sent_copy_bytes = if !self.endpoints.smtp_auto_saves_to_sent {
            Some(mime.formatted())
        } else {
            None
        };
        let Ok(transport) = self.build_smtp_transport(&secret) else {
            return Delivery::Unknown;
        };

        let send_res = tokio::time::timeout(OP_TIMEOUT, transport.send(mime)).await;
        match send_res {
            Ok(Ok(_response)) => {
                // Only append to Sent when server does NOT auto-save sent messages.
                if let Some(raw_bytes) = sent_copy_bytes {
                    let _ = self.append_to_sent(&raw_bytes).await;
                }
                Delivery::Submitted
            }
            // Any error or timeout after connect/DATA may have been accepted by the MTA;
            // record Unknown and never auto-retry.
            _ => Delivery::Unknown,
        }
    }

    async fn append_to_sent(&self, raw_mime: &[u8]) -> Result<(), MailError> {
        let mut session = self.connect_and_login().await?;
        let folders = self.fetch_folder_list(&mut session).await?;
        let sent_wire = resolve_role_folder(&folders, FolderRole::Sent, &self.endpoints)
            .ok_or(MailError::FolderNotFound)?;
        tokio::time::timeout(
            OP_TIMEOUT,
            session.append(&sent_wire, Some("(\\Seen)"), None, raw_mime),
        )
        .await
        .map_err(|_| MailError::Timeout)?
        .map_err(|_| MailError::Unavailable)?;
        let _ = tokio::time::timeout(Duration::from_secs(3), session.logout()).await;
        Ok(())
    }
}

#[async_trait]
impl Mailbox for ImapSmtpMailbox {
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

fn own_name_attr(attr: &NameAttribute<'_>) -> NameAttribute<'static> {
    match attr {
        NameAttribute::NoInferiors => NameAttribute::NoInferiors,
        NameAttribute::NoSelect => NameAttribute::NoSelect,
        NameAttribute::Marked => NameAttribute::Marked,
        NameAttribute::Unmarked => NameAttribute::Unmarked,
        NameAttribute::All => NameAttribute::All,
        NameAttribute::Archive => NameAttribute::Archive,
        NameAttribute::Drafts => NameAttribute::Drafts,
        NameAttribute::Flagged => NameAttribute::Flagged,
        NameAttribute::Junk => NameAttribute::Junk,
        NameAttribute::Sent => NameAttribute::Sent,
        NameAttribute::Trash => NameAttribute::Trash,
        NameAttribute::Extension(ext) => NameAttribute::Extension(ext.to_string().into()),
        _ => NameAttribute::Extension("unknown".into()),
    }
}

fn format_imap_date(iso_ymd: &str) -> Option<String> {
    let year = iso_ymd.get(0..4)?;
    let month: u8 = iso_ymd.get(5..7)?.parse().ok()?;
    let day: u8 = iso_ymd.get(8..10)?.parse().ok()?;
    let mon = match month {
        1 => "Jan",
        2 => "Feb",
        3 => "Mar",
        4 => "Apr",
        5 => "May",
        6 => "Jun",
        7 => "Jul",
        8 => "Aug",
        9 => "Sep",
        10 => "Oct",
        11 => "Nov",
        12 => "Dec",
        _ => return None,
    };
    Some(format!("{day:02}-{mon}-{year}"))
}

fn build_imap_search_criteria(query: &SearchQuery) -> String {
    let mut parts: Vec<String> = Vec::new();
    if query.unseen_only {
        parts.push("UNSEEN".to_owned());
    }
    if let Some(since) = &query.since_date
        && let Some(formatted) = format_imap_date(since.as_str())
    {
        parts.push(format!("SINCE {formatted}"));
    }
    if let Some(before) = &query.before_date
        && let Some(formatted) = format_imap_date(before.as_str())
    {
        parts.push(format!("BEFORE {formatted}"));
    }
    if parts.is_empty() {
        "ALL".to_owned()
    } else {
        parts.join(" ")
    }
}

fn format_imap_address(addr: &ImapAddress<'_>) -> Option<String> {
    let mailbox = addr.mailbox.as_deref().map(decode_rfc2047_header)?;
    let host = addr.host.as_deref().map(decode_rfc2047_header)?;
    let email = format!("{mailbox}@{host}");
    if let Some(name) = addr
        .name
        .as_deref()
        .map(decode_rfc2047_header)
        .filter(|n| !n.trim().is_empty())
    {
        Some(format!("{} <{email}>", name.trim()))
    } else {
        Some(email)
    }
}

fn format_address_list(addrs: Option<&Vec<ImapAddress<'_>>>) -> Vec<String> {
    addrs
        .into_iter()
        .flatten()
        .filter_map(format_imap_address)
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn envelope_from_fetch(
    account_id: &AccountId,
    folder: &str,
    uid_validity: u32,
    uid: u32,
    fetch: &async_imap::types::Fetch,
    header_in_reply_to: Option<String>,
    header_references: Vec<String>,
    attachments: Vec<super::AttachmentMeta>,
) -> Envelope {
    let seen = fetch.flags().any(|f| matches!(f, Flag::Seen));
    let size_bytes = u64::from(fetch.size.unwrap_or(0));
    let env: Option<&ImapEnvelope<'_>> = fetch.envelope();

    let date = fetch
        .internal_date()
        .map(|dt| dt.to_utc().to_rfc3339())
        .or_else(|| {
            env.and_then(|e| e.date.as_deref()).map(|raw| {
                let s = String::from_utf8_lossy(raw);
                mail_parser::DateTime::parse_rfc822(&s)
                    .map(|dt| dt.to_rfc3339())
                    .unwrap_or_else(|| s.into_owned())
            })
        })
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_owned());

    let from = env
        .and_then(|e| e.from.as_ref())
        .and_then(|list| list.first())
        .and_then(format_imap_address)
        .unwrap_or_default();
    let to = format_address_list(env.and_then(|e| e.to.as_ref()));
    let cc = format_address_list(env.and_then(|e| e.cc.as_ref()));
    let reply_to = env
        .and_then(|e| e.reply_to.as_ref())
        .and_then(|list| list.first())
        .and_then(format_imap_address);
    let subject = env
        .and_then(|e| e.subject.as_deref())
        .map(decode_rfc2047_header)
        .unwrap_or_default();
    let message_id = env
        .and_then(|e| e.message_id.as_deref())
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_else(|| format!("<uid-{uid}@unknown.invalid>"));
    let in_reply_to = header_in_reply_to.or_else(|| {
        env.and_then(|e| e.in_reply_to.as_deref())
            .map(|b| String::from_utf8_lossy(b).into_owned())
    });

    Envelope {
        reference: MailRef {
            account: Some(account_id.clone()),
            folder: folder.to_owned(),
            uid_validity,
            uid,
            remote_id: None,
        },
        date,
        from,
        to,
        cc,
        reply_to,
        subject,
        message_id,
        in_reply_to,
        references: header_references,
        seen,
        size_bytes,
        attachments,
    }
}
