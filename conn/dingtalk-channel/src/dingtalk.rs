//! Outbound-only DingTalk Stream WebSocket receiver and private message sender.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt as _, StreamExt as _};
use reqwest::StatusCode;
use reqwest::header::RETRY_AFTER;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::protocol::{
    EventFrame, EventKind, FRAME_MAX, FailureClass, FromPlugin, GapReason, SendErrorCode,
    SkipCounter, SuspendReason, VerifyFailure,
};

pub const PLUGIN_NAME: &str = "openmybot-channel-dingtalk";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const CHANNEL_KIND: &str = "dingtalk";
pub const DEFAULT_DINGTALK_API_BASE: &str = "https://api.dingtalk.com";
const DINGTALK_BOT_TOPIC: &str = "/v1.0/im/bot/messages/get";
const TOKEN_REFRESH_MARGIN_SECS: u64 = 120;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HTTP_BODY_BYTES: usize = 256 * 1024;
const DAEMON_KEY_MAX: usize = 128;

#[derive(Clone)]
pub enum TlsTrust {
    WebPki,
    #[cfg(any(test, feature = "testkit"))]
    CustomRoots(Vec<rustls::pki_types::CertificateDer<'static>>),
}

#[derive(Clone)]
pub struct DingTalkConfig {
    pub api_base: String,
    pub tls_trust: TlsTrust,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl DingTalkConfig {
    pub fn production() -> Self {
        Self {
            api_base: DEFAULT_DINGTALK_API_BASE.to_owned(),
            tls_trust: TlsTrust::WebPki,
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(60),
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("ack_timeout")]
pub struct AckTimeout;

type Waiters = Arc<StdMutex<HashMap<String, oneshot::Sender<()>>>>;

#[derive(Clone)]
pub struct Outbox {
    frames: mpsc::Sender<FromPlugin>,
    waiters: Waiters,
    ack_timeout: Duration,
}

impl Outbox {
    pub fn new(frames: mpsc::Sender<FromPlugin>, waiters: Waiters, ack_timeout: Duration) -> Self {
        Self {
            frames,
            waiters,
            ack_timeout,
        }
    }

    /// Emits an `event` frame and waits for daemon `accepted{event_key}` up to `ack_timeout`.
    pub async fn emit(&self, event: EventFrame) -> Result<(), AckTimeout> {
        let key = event.event_key.clone();
        let (tx, rx) = oneshot::channel();
        self.waiters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.clone(), tx);
        if self.frames.send(FromPlugin::Event(event)).await.is_err() {
            self.waiters
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&key);
            return Err(AckTimeout);
        }
        if let Ok(Ok(())) = timeout(self.ack_timeout, rx).await {
            return Ok(());
        }
        self.waiters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&key);
        Err(AckTimeout)
    }

    pub async fn skipped(&self, counter: SkipCounter) {
        let _ = self.frames.send(FromPlugin::Skipped { counter }).await;
    }

    pub async fn gap(&self, reason: GapReason) {
        let _ = self.frames.send(FromPlugin::Gap { reason }).await;
    }

    pub async fn gap_closed(&self) {
        let _ = self.frames.send(FromPlugin::GapClosed {}).await;
    }

    pub async fn suspend(&self, reason: SuspendReason) {
        let _ = self.frames.send(FromPlugin::Suspend { reason }).await;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendOutcome {
    Sent {
        platform_message_id: Option<String>,
    },
    Failed {
        class: FailureClass,
        code: SendErrorCode,
        retry_after_ms: Option<u64>,
    },
}

struct CachedAccessToken {
    token: Zeroizing<String>,
    expires_at: Instant,
}

#[derive(Clone)]
struct ActiveCredentials {
    client_id: String,
    client_secret: Zeroizing<String>,
}

pub struct DingTalkPlugin {
    api_base: String,
    http: reqwest::Client,
    ws_tls: TlsConnector,
    initial_backoff: Duration,
    max_backoff: Duration,
    creds: Option<ActiveCredentials>,
    token_cache: Arc<Mutex<Option<CachedAccessToken>>>,
    stop_tx: Option<watch::Sender<bool>>,
    receiver_task: Option<JoinHandle<()>>,
}

impl DingTalkPlugin {
    pub fn new(config: DingTalkConfig) -> Result<Self, String> {
        let mut roots = RootCertStore::empty();
        match &config.tls_trust {
            TlsTrust::WebPki => {
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            }
            #[cfg(any(test, feature = "testkit"))]
            TlsTrust::CustomRoots(certs) => {
                for cert in certs {
                    roots
                        .add(cert.clone())
                        .map_err(|_| "invalid_custom_ca".to_owned())?;
                }
            }
        }
        let http_tls = ClientConfig::builder()
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        let mut ws_tls = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        ws_tls.alpn_protocols = vec![b"http/1.1".to_vec()];

        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .tls_backend_preconfigured(http_tls)
            .connect_timeout(CONNECT_TIMEOUT)
            .build()
            .map_err(|_| "http_client_init_failed".to_owned())?;

        Ok(Self {
            api_base: config.api_base.trim_end_matches('/').to_owned(),
            http,
            ws_tls: TlsConnector::from(Arc::new(ws_tls)),
            initial_backoff: config.initial_backoff,
            max_backoff: config.max_backoff,
            creds: None,
            token_cache: Arc::new(Mutex::new(None)),
            stop_tx: None,
            receiver_task: None,
        })
    }

    pub async fn verify(
        &mut self,
        credential: Zeroizing<String>,
        source_key: Option<String>,
    ) -> Result<String, VerifyFailure> {
        let Some(client_id) = source_key else {
            return Err(VerifyFailure::Malformed);
        };
        if !is_valid_credential_field(&client_id, 128)
            || !is_valid_credential_field(credential.as_str(), 256)
        {
            return Err(VerifyFailure::Malformed);
        }
        let _ticket =
            open_stream_connection(&self.http, &self.api_base, &client_id, credential.as_str())
                .await?;
        Ok(client_id)
    }

    pub async fn start(
        &mut self,
        source_key: String,
        credential: Zeroizing<String>,
        outbox: Outbox,
    ) {
        self.stop().await;
        if !is_valid_credential_field(&source_key, 128)
            || !is_valid_credential_field(credential.as_str(), 256)
        {
            outbox.suspend(SuspendReason::CredentialRejected).await;
            return;
        }
        let creds = ActiveCredentials {
            client_id: source_key,
            client_secret: credential,
        };
        self.creds = Some(creds.clone());
        *self.token_cache.lock().await = None;

        let (stop_tx, stop_rx) = watch::channel(false);
        self.stop_tx = Some(stop_tx);
        let http = self.http.clone();
        let ws_tls = self.ws_tls.clone();
        let api_base = self.api_base.clone();
        let initial_backoff = self.initial_backoff;
        let max_backoff = self.max_backoff;

        self.receiver_task = Some(tokio::spawn(async move {
            run_stream_loop(
                http,
                ws_tls,
                api_base,
                creds,
                outbox,
                stop_rx,
                initial_backoff,
                max_backoff,
            )
            .await;
        }));
    }

    pub async fn stop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(mut task) = self.receiver_task.take()
            && timeout(Duration::from_secs(2), &mut task).await.is_err()
        {
            task.abort();
        }
    }

    pub async fn send(
        &mut self,
        chat_key: String,
        body: String,
        _idempotency_key: String,
        send_timeout: Duration,
    ) -> SendOutcome {
        let Some(creds) = self.creds.clone() else {
            return SendOutcome::Failed {
                class: FailureClass::Final,
                code: SendErrorCode::ReceiverInactive,
                retry_after_ms: None,
            };
        };
        let Some(target) = chat_key.strip_prefix("dingtalk:") else {
            return SendOutcome::Failed {
                class: FailureClass::Final,
                code: SendErrorCode::ClientError,
                retry_after_ms: None,
            };
        };
        if target.is_empty() || target.len() > 256 || target.chars().any(char::is_control) {
            return SendOutcome::Failed {
                class: FailureClass::Final,
                code: SendErrorCode::ClientError,
                retry_after_ms: None,
            };
        }

        let deadline = Instant::now() + send_timeout;
        for attempt in 0..2 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return SendOutcome::Failed {
                    class: FailureClass::Retryable,
                    code: SendErrorCode::Unreachable,
                    retry_after_ms: None,
                };
            }
            let token = match self.access_token(&creds, attempt > 0, remaining).await {
                Ok(tok) => tok,
                Err(outcome) => return outcome,
            };

            let send_remaining = deadline.saturating_duration_since(Instant::now());
            if send_remaining.is_zero() {
                return SendOutcome::Failed {
                    class: FailureClass::Retryable,
                    code: SendErrorCode::Unreachable,
                    retry_after_ms: None,
                };
            }

            let url = format!("{}/v1.0/robot/oToMessages/batchSend", self.api_base);
            let msg_param = json!({ "content": body }).to_string();
            let payload = json!({
                "robotCode": creds.client_id,
                "userIds": [target],
                "msgKey": "sampleText",
                "msgParam": msg_param,
            });

            let send_fut = self
                .http
                .post(&url)
                .header("x-acs-dingtalk-access-token", token.as_str())
                .json(&payload)
                .send();

            let resp = match timeout(send_remaining, send_fut).await {
                Ok(Ok(resp)) => resp,
                Ok(Err(err)) => {
                    // Connect errors guarantee the request was never transmitted.
                    let class = if err.is_connect() {
                        FailureClass::Retryable
                    } else {
                        FailureClass::Unknown
                    };
                    return SendOutcome::Failed {
                        class,
                        code: SendErrorCode::Unreachable,
                        retry_after_ms: None,
                    };
                }
                Err(_) => {
                    // Deadline elapsed after transmission started -> ambiguous delivery outcome.
                    return SendOutcome::Failed {
                        class: FailureClass::Unknown,
                        code: SendErrorCode::Unreachable,
                        retry_after_ms: None,
                    };
                }
            };

            let status = resp.status();
            let retry_after_ms = parse_retry_after_ms(resp.headers());
            let body_remaining = deadline.saturating_duration_since(Instant::now());
            let body_bytes = match timeout(body_remaining, read_bounded_body(resp)).await {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(_)) | Err(_) => {
                    return if status.is_success() {
                        SendOutcome::Sent {
                            platform_message_id: None,
                        }
                    } else {
                        SendOutcome::Failed {
                            class: FailureClass::Unknown,
                            code: SendErrorCode::Unreachable,
                            retry_after_ms: None,
                        }
                    };
                }
            };

            if status == StatusCode::UNAUTHORIZED && attempt == 0 {
                *self.token_cache.lock().await = None;
                continue;
            }
            if status.is_success() {
                let platform_message_id = serde_json::from_slice::<Value>(&body_bytes)
                    .ok()
                    .and_then(|v| {
                        v.get("processQueryKey")
                            .or_else(|| v.get("messageId"))
                            .and_then(Value::as_str)
                            .filter(|s| is_valid_daemon_key(s))
                            .map(str::to_owned)
                    });
                return SendOutcome::Sent {
                    platform_message_id,
                };
            }
            if status == StatusCode::TOO_MANY_REQUESTS {
                return SendOutcome::Failed {
                    class: FailureClass::Retryable,
                    code: SendErrorCode::RateLimited,
                    retry_after_ms,
                };
            }
            if status.is_server_error() {
                return SendOutcome::Failed {
                    class: FailureClass::Retryable,
                    code: SendErrorCode::ServerError,
                    retry_after_ms,
                };
            }
            return SendOutcome::Failed {
                class: FailureClass::Final,
                code: SendErrorCode::ClientError,
                retry_after_ms: None,
            };
        }

        SendOutcome::Failed {
            class: FailureClass::Final,
            code: SendErrorCode::ClientError,
            retry_after_ms: None,
        }
    }

    async fn access_token(
        &self,
        creds: &ActiveCredentials,
        force_refresh: bool,
        remaining: Duration,
    ) -> Result<Zeroizing<String>, SendOutcome> {
        let mut cache = self.token_cache.lock().await;
        if !force_refresh
            && let Some(cached) = cache.as_ref()
            && cached.expires_at > Instant::now()
        {
            return Ok(cached.token.clone());
        }

        let deadline = Instant::now() + remaining;
        let url = format!("{}/v1.0/oauth2/accessToken", self.api_base);
        let payload = json!({
            "appKey": creds.client_id,
            "appSecret": creds.client_secret.as_str(),
        });
        let resp = match timeout(remaining, self.http.post(&url).json(&payload).send()).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) | Err(_) => {
                return Err(SendOutcome::Failed {
                    class: FailureClass::Retryable,
                    code: SendErrorCode::Unreachable,
                    retry_after_ms: None,
                });
            }
        };
        let status = resp.status();
        let retry_after_ms = parse_retry_after_ms(resp.headers());
        if status == StatusCode::TOO_MANY_REQUESTS {
            return Err(SendOutcome::Failed {
                class: FailureClass::Retryable,
                code: SendErrorCode::RateLimited,
                retry_after_ms,
            });
        }
        if status.is_server_error() {
            return Err(SendOutcome::Failed {
                class: FailureClass::Retryable,
                code: SendErrorCode::ServerError,
                retry_after_ms,
            });
        }
        if !status.is_success() {
            return Err(SendOutcome::Failed {
                class: FailureClass::Final,
                code: SendErrorCode::ClientError,
                retry_after_ms: None,
            });
        }

        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct TokenResp {
            access_token: String,
            #[serde(default = "default_expire_in")]
            expire_in: u64,
        }

        let body_remaining = deadline.saturating_duration_since(Instant::now());
        let bytes = timeout(body_remaining, read_bounded_body(resp))
            .await
            .map_err(|_| SendOutcome::Failed {
                class: FailureClass::Retryable,
                code: SendErrorCode::Unreachable,
                retry_after_ms: None,
            })?
            .map_err(|_| SendOutcome::Failed {
                class: FailureClass::Retryable,
                code: SendErrorCode::Unreachable,
                retry_after_ms: None,
            })?;
        let parsed: TokenResp =
            serde_json::from_slice(&bytes).map_err(|_| SendOutcome::Failed {
                class: FailureClass::Final,
                code: SendErrorCode::ClientError,
                retry_after_ms: None,
            })?;
        if parsed.access_token.is_empty() {
            return Err(SendOutcome::Failed {
                class: FailureClass::Final,
                code: SendErrorCode::ClientError,
                retry_after_ms: None,
            });
        }
        let margin = (parsed.expire_in / 4).min(TOKEN_REFRESH_MARGIN_SECS);
        let ttl = parsed.expire_in.saturating_sub(margin).max(1);
        let token = Zeroizing::new(parsed.access_token);
        *cache = Some(CachedAccessToken {
            token: token.clone(),
            expires_at: Instant::now() + Duration::from_secs(ttl),
        });
        Ok(token)
    }
}

fn default_expire_in() -> u64 {
    7200
}

struct StreamTicket {
    endpoint: String,
    ticket: Zeroizing<String>,
}

async fn open_stream_connection(
    http: &reqwest::Client,
    api_base: &str,
    client_id: &str,
    client_secret: &str,
) -> Result<StreamTicket, VerifyFailure> {
    let url = format!("{api_base}/v1.0/gateway/connections/open");
    let body = json!({
        "clientId": client_id,
        "clientSecret": client_secret,
        "subscriptions": [
            {"type": "CALLBACK", "topic": DINGTALK_BOT_TOPIC}
        ],
        "ua": format!("{PLUGIN_NAME}/{PLUGIN_VERSION}"),
    });

    let deadline = Instant::now() + CONNECT_TIMEOUT;
    let resp = timeout(CONNECT_TIMEOUT, http.post(&url).json(&body).send())
        .await
        .map_err(|_| VerifyFailure::Unreachable)?
        .map_err(|_| VerifyFailure::Unreachable)?;

    let status = resp.status();
    let body_remaining = deadline.saturating_duration_since(Instant::now());
    let bytes = timeout(body_remaining, read_bounded_body(resp))
        .await
        .map_err(|_| VerifyFailure::Unreachable)?
        .map_err(|_| VerifyFailure::Unreachable)?;

    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        return Err(VerifyFailure::CredentialRejected);
    }
    if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
        return Err(VerifyFailure::Unreachable);
    }
    if !status.is_success() {
        if let Ok(err_val) = serde_json::from_slice::<Value>(&bytes)
            && let Some(code) = err_val.get("code").and_then(Value::as_str)
            && is_auth_error_code(code)
        {
            return Err(VerifyFailure::CredentialRejected);
        }
        return Err(VerifyFailure::Malformed);
    }

    #[derive(Deserialize)]
    struct OpenResp {
        endpoint: String,
        ticket: String,
    }

    let parsed: OpenResp =
        serde_json::from_slice(&bytes).map_err(|_| VerifyFailure::Unreachable)?;
    let endpoint_url = Url::parse(&parsed.endpoint).map_err(|_| VerifyFailure::Unreachable)?;
    if endpoint_url.scheme() != "wss" || parsed.ticket.is_empty() {
        return Err(VerifyFailure::Unreachable);
    }
    Ok(StreamTicket {
        endpoint: parsed.endpoint,
        ticket: Zeroizing::new(parsed.ticket),
    })
}

async fn connect_stream_ws(
    ws_tls: &TlsConnector,
    ticket: &StreamTicket,
) -> Result<tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>, ()> {
    let mut ws_url = Url::parse(&ticket.endpoint).map_err(|_| ())?;
    if ws_url.scheme() != "wss" {
        return Err(());
    }
    ws_url
        .query_pairs_mut()
        .append_pair("ticket", ticket.ticket.as_str());

    let port = ws_url.port_or_known_default().unwrap_or(443);
    let (connect_host, server_name) = match ws_url.host() {
        Some(Host::Domain(domain)) => (
            domain.to_owned(),
            ServerName::try_from(domain.to_owned()).map_err(|_| ())?,
        ),
        Some(Host::Ipv4(v4)) => (
            v4.to_string(),
            ServerName::IpAddress(std::net::IpAddr::V4(v4).into()),
        ),
        Some(Host::Ipv6(v6)) => (
            v6.to_string(),
            ServerName::IpAddress(std::net::IpAddr::V6(v6).into()),
        ),
        None => return Err(()),
    };

    let tcp = timeout(
        CONNECT_TIMEOUT,
        TcpStream::connect((connect_host.as_str(), port)),
    )
    .await
    .map_err(|_| ())?
    .map_err(|_| ())?;
    let tls_stream = timeout(CONNECT_TIMEOUT, ws_tls.connect(server_name, tcp))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    let ws_config = WebSocketConfig::default()
        .max_message_size(Some(FRAME_MAX))
        .max_frame_size(Some(FRAME_MAX));
    let (ws, _) = timeout(
        CONNECT_TIMEOUT,
        tokio_tungstenite::client_async_with_config(ws_url.as_str(), tls_stream, Some(ws_config)),
    )
    .await
    .map_err(|_| ())?
    .map_err(|_| ())?;
    Ok(ws)
}

#[allow(clippy::too_many_arguments)]
async fn run_stream_loop(
    http: reqwest::Client,
    ws_tls: TlsConnector,
    api_base: String,
    creds: ActiveCredentials,
    outbox: Outbox,
    mut stop_rx: watch::Receiver<bool>,
    initial_backoff: Duration,
    max_backoff: Duration,
) {
    let mut in_gap = false;
    let mut backoff = initial_backoff;

    loop {
        if *stop_rx.borrow() {
            return;
        }

        let ticket = tokio::select! {
            biased;
            _ = stop_rx.changed() => return,
            res = open_stream_connection(&http, &api_base, &creds.client_id, creds.client_secret.as_str()) => res,
        };

        let ticket = match ticket {
            Ok(t) => t,
            Err(VerifyFailure::CredentialRejected) => {
                outbox.suspend(SuspendReason::CredentialRejected).await;
                return;
            }
            Err(_) => {
                if !in_gap {
                    outbox.gap(GapReason::ConnectFailed).await;
                    in_gap = true;
                }
                if sleep_with_stop(&mut stop_rx, jitter_duration(backoff)).await {
                    return;
                }
                backoff = (backoff * 2).min(max_backoff);
                continue;
            }
        };

        let ws_res = tokio::select! {
            biased;
            _ = stop_rx.changed() => return,
            res = connect_stream_ws(&ws_tls, &ticket) => res,
        };
        let Ok(mut ws) = ws_res else {
            if !in_gap {
                outbox.gap(GapReason::ConnectFailed).await;
                in_gap = true;
            }
            if sleep_with_stop(&mut stop_rx, jitter_duration(backoff)).await {
                return;
            }
            backoff = (backoff * 2).min(max_backoff);
            continue;
        };

        if in_gap {
            outbox.gap_closed().await;
            in_gap = false;
        }
        backoff = initial_backoff;

        loop {
            let next = tokio::select! {
                biased;
                _ = stop_rx.changed() => {
                    let _ = timeout(WS_WRITE_TIMEOUT, ws.close(None)).await;
                    return;
                }
                item = ws.next() => item,
            };

            let Some(Ok(msg)) = next else {
                break;
            };

            match msg {
                WsMessage::Text(text) => {
                    let action = tokio::select! {
                        biased;
                        _ = stop_rx.changed() => {
                            let _ = timeout(WS_WRITE_TIMEOUT, ws.close(None)).await;
                            return;
                        }
                        act = handle_stream_text(text.as_str(), &outbox) => act,
                    };
                    match action {
                        StreamAction::Reply(reply_json) => {
                            if !matches!(
                                timeout(
                                    WS_WRITE_TIMEOUT,
                                    ws.send(WsMessage::Text(reply_json.into()))
                                )
                                .await,
                                Ok(Ok(()))
                            ) {
                                break;
                            }
                        }
                        StreamAction::NoAck => {}
                        StreamAction::Disconnect => {
                            let _ = timeout(WS_WRITE_TIMEOUT, ws.close(None)).await;
                            break;
                        }
                    }
                }
                WsMessage::Ping(payload) => {
                    if !matches!(
                        timeout(WS_WRITE_TIMEOUT, ws.send(WsMessage::Pong(payload))).await,
                        Ok(Ok(()))
                    ) {
                        break;
                    }
                }
                WsMessage::Close(_) => break,
                _ => {}
            }
        }

        if *stop_rx.borrow() {
            return;
        }
        if !in_gap {
            outbox.gap(GapReason::StreamBroken).await;
            in_gap = true;
        }
        if sleep_with_stop(&mut stop_rx, jitter_duration(backoff)).await {
            return;
        }
        backoff = (backoff * 2).min(max_backoff);
    }
}

enum StreamAction {
    Reply(String),
    NoAck,
    Disconnect,
}

#[derive(Deserialize)]
struct StreamEnvelope {
    #[serde(rename = "type")]
    frame_type: String,
    headers: StreamHeaders,
    #[serde(default)]
    data: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StreamHeaders {
    #[serde(default)]
    message_id: String,
    #[serde(default)]
    topic: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DingTalkBotCallback {
    #[serde(default)]
    msg_id: String,
    #[serde(default)]
    create_at: Option<i64>,
    #[serde(default)]
    conversation_type: String,
    #[serde(default)]
    conversation_id: String,
    #[serde(default)]
    sender_staff_id: Option<String>,
    #[serde(default)]
    sender_id: Option<String>,
    #[serde(default)]
    msgtype: String,
    #[serde(default)]
    text: Option<DingTalkTextBody>,
}

#[derive(Deserialize)]
struct DingTalkTextBody {
    #[serde(default)]
    content: String,
}

fn stream_ack_json(message_id: &str, data: &str) -> String {
    json!({
        "code": 200,
        "headers": {
            "contentType": "application/json",
            "messageId": message_id,
        },
        "message": "OK",
        "data": data,
    })
    .to_string()
}

async fn handle_stream_text(raw: &str, outbox: &Outbox) -> StreamAction {
    let Ok(env) = serde_json::from_str::<StreamEnvelope>(raw) else {
        outbox
            .skipped(SkipCounter::PlatformPayloadUnparseable)
            .await;
        return StreamAction::NoAck;
    };

    match (env.frame_type.as_str(), env.headers.topic.as_str()) {
        ("SYSTEM", "ping") => {
            StreamAction::Reply(stream_ack_json(&env.headers.message_id, &env.data))
        }
        ("SYSTEM", "disconnect") => StreamAction::Disconnect,
        ("CALLBACK", DINGTALK_BOT_TOPIC) => {
            let Some(event) = parse_bot_callback(&env.data) else {
                outbox
                    .skipped(SkipCounter::PlatformPayloadUnparseable)
                    .await;
                return StreamAction::Reply(stream_ack_json(
                    &env.headers.message_id,
                    r#"{"status":"SUCCESS"}"#,
                ));
            };
            // Hold platform ACK strictly until daemon commits and sends `accepted{event_key}`.
            match outbox.emit(event).await {
                Ok(()) => StreamAction::Reply(stream_ack_json(
                    &env.headers.message_id,
                    r#"{"status":"SUCCESS"}"#,
                )),
                Err(AckTimeout) => StreamAction::NoAck,
            }
        }
        _ => {
            outbox.skipped(SkipCounter::UnsupportedUpdate).await;
            if env.headers.message_id.is_empty() {
                StreamAction::NoAck
            } else {
                StreamAction::Reply(stream_ack_json(
                    &env.headers.message_id,
                    r#"{"status":"SUCCESS"}"#,
                ))
            }
        }
    }
}

pub fn parse_bot_callback(raw_data: &str) -> Option<EventFrame> {
    let parsed: DingTalkBotCallback = serde_json::from_str(raw_data).ok()?;
    if !is_valid_daemon_key(&parsed.msg_id) || parsed.conversation_id.is_empty() {
        return None;
    }
    let sender = parsed
        .sender_staff_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| parsed.sender_id.as_deref().filter(|s| !s.is_empty()))
        .map(str::to_owned);
    let private = parsed.conversation_type == "1";
    let chat_key = if private {
        sender.as_ref().map(|s| format!("dingtalk:{s}"))
    } else {
        Some(format!("dingtalk:{}", parsed.conversation_id))
    };
    let text = parsed.text.map(|t| t.content).unwrap_or_default();
    let kind = if parsed.msgtype == "text" {
        EventKind::Text
    } else {
        EventKind::Other
    };
    let occurred_at = parsed.create_at.and_then(format_rfc3339_utc_ms);

    let mut data = BTreeMap::new();
    data.insert("conversationId".to_owned(), parsed.conversation_id.clone());
    data.insert("senderId".to_owned(), sender.clone().unwrap_or_default());
    data.insert("msgId".to_owned(), parsed.msg_id.clone());
    data.insert("msgtype".to_owned(), parsed.msgtype.clone());
    data.insert("text".to_owned(), text.clone());

    Some(EventFrame {
        event_key: parsed.msg_id,
        event_type: "dingtalk.im.bot.message".to_owned(),
        occurred_at,
        private,
        sender_key: sender.map(|s| format!("dingtalk:{s}")),
        chat_key,
        kind,
        text,
        data,
    })
}

fn is_valid_daemon_key(raw: &str) -> bool {
    (1..=DAEMON_KEY_MAX).contains(&raw.len()) && raw.bytes().all(|b| (b' '..=b'~').contains(&b))
}

pub fn format_rfc3339_utc_ms(epoch_ms: i64) -> Option<String> {
    if epoch_ms < 0 {
        return None;
    }
    let total_ms = epoch_ms as u64;
    let secs = total_ms / 1000;
    let millis = total_ms % 1000;
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z"
    ))
}

fn is_valid_credential_field(raw: &str, max_len: usize) -> bool {
    !raw.is_empty() && raw.len() <= max_len && raw.bytes().all(|b| b.is_ascii_graphic())
}

fn is_auth_error_code(code: &str) -> bool {
    matches!(
        code,
        "invalidClient"
            | "InvalidClient"
            | "invalidClientSecret"
            | "invalidAppKey"
            | "InvalidAuthentication"
            | "Forbidden"
            | "40001"
            | "40014"
    )
}

fn parse_retry_after_ms(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    let raw = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    let secs: u64 = raw.parse().ok()?;
    Some(secs.saturating_mul(1000).min(300_000))
}

async fn read_bounded_body(mut resp: reqwest::Response) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|_| ())? {
        if out.len().saturating_add(chunk.len()) > MAX_HTTP_BODY_BYTES {
            return Err(());
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn jitter_duration(base: Duration) -> Duration {
    let mut byte = [0u8; 1];
    let _ = getrandom::getrandom(&mut byte);
    let ms = base.as_millis() as u64;
    let jitter_pct = 75 + (u64::from(byte[0]) % 51); // 75%..=125%
    Duration::from_millis((ms.saturating_mul(jitter_pct) / 100).max(1))
}

async fn sleep_with_stop(stop_rx: &mut watch::Receiver<bool>, dur: Duration) -> bool {
    tokio::select! {
        biased;
        _ = stop_rx.changed() => true,
        _ = tokio::time::sleep(dur) => *stop_rx.borrow(),
    }
}
