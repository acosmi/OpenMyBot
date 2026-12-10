use std::collections::{BTreeMap, HashSet};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use axum::extract::State;
use axum::http::header::RETRY_AFTER;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use axum::{Json, Router};
use futures_util::{SinkExt as _, StreamExt as _};
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::Message as WsMessage;

use crate::dingtalk::{
    CHANNEL_KIND, DingTalkConfig, DingTalkPlugin, PLUGIN_NAME, TlsTrust, format_rfc3339_utc_ms,
    parse_bot_callback,
};
use crate::frame::{FrameError, decode, encode, read_frame, write_frame};
use crate::protocol::{
    EventFrame, EventKind, FRAME_MAX, FailureClass, FromPlugin, GapReason, Limits, PROTOCOL,
    SendErrorCode, SkipCounter, SuspendReason, ToPlugin, VerifyFailure,
};
use crate::run_plugin_io;

fn generate_test_tls() -> Result<(TlsAcceptor, CertificateDer<'static>)> {
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate()?;
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);

    let leaf_params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])?;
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

#[test]
fn plugin_manifest_satisfies_openmybot_schema_boundaries() -> Result<()> {
    let raw = include_str!("../plugin.json");
    assert!(raw.len() < FRAME_MAX);
    let doc: Value = serde_json::from_str(raw)?;
    let root = doc.as_object().expect("manifest root object");

    // Closed top-level Agent Plugins 1.0.0 fields.
    let allowed_root: HashSet<&str> = ["$schema", "name", "version", "description", "extensions"]
        .into_iter()
        .collect();
    for key in root.keys() {
        assert!(
            allowed_root.contains(key.as_str()),
            "unexpected root key: {key}"
        );
    }
    assert_eq!(
        root["$schema"],
        "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json"
    );

    // Name regex: ^[a-z0-9][a-z0-9-]{0,63}$
    let name = root["name"].as_str().expect("name string");
    assert!((1..=64).contains(&name.len()));
    assert!(name.as_bytes()[0].is_ascii_lowercase() || name.as_bytes()[0].is_ascii_digit());
    assert!(
        name.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    );
    assert_eq!(name, PLUGIN_NAME);
    assert!(!root["version"].as_str().unwrap().is_empty());

    let channels = root["extensions"]["org.openmybot"]["channels"]
        .as_object()
        .expect("channels map");
    assert_eq!(channels.len(), 1);

    let (kind, entry) = channels.iter().next().unwrap();
    // channel_kind regex: ^[a-z][a-z0-9_]{0,31}$
    assert!((1..=32).contains(&kind.len()));
    assert!(kind.as_bytes()[0].is_ascii_lowercase());
    assert!(
        kind.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    );
    assert_eq!(kind, CHANNEL_KIND);

    let ch = entry.as_object().expect("channel entry object");
    let allowed_ch: HashSet<&str> = [
        "protocol",
        "command",
        "args",
        "credential_fields",
        "status_note",
    ]
    .into_iter()
    .collect();
    for key in ch.keys() {
        assert!(
            allowed_ch.contains(key.as_str()),
            "unexpected channel key: {key}"
        );
    }
    assert_eq!(ch["protocol"], PROTOCOL);
    let cmd = ch["command"].as_str().expect("command string");
    assert!(cmd.starts_with("./") && !cmd.contains(".."));
    assert_eq!(cmd, "./bin/openmybot-channel-dingtalk");
    assert_eq!(ch["args"], json!([]));

    let fields = ch["credential_fields"]
        .as_array()
        .expect("credential_fields");
    assert_eq!(fields.len(), 2);
    assert_eq!(fields[0], json!({"name": "client_id", "secret": false}));
    assert_eq!(fields[1], json!({"name": "client_secret", "secret": true}));
    assert!(!ch["status_note"].as_str().unwrap().is_empty());
    Ok(())
}

#[tokio::test]
async fn frame_and_protocol_conformance_and_static_s3_invariant() -> Result<()> {
    // 1) Zero-length frame rejected.
    let mut zero_buf = &0u32.to_be_bytes()[..];
    assert!(matches!(
        read_frame(&mut zero_buf).await,
        Err(FrameError::ZeroLength)
    ));

    // 2) Oversized frame (> 1 MiB) rejected on read and write.
    let too_big = ((FRAME_MAX as u32) + 1).to_be_bytes();
    let mut big_buf = &too_big[..];
    assert!(matches!(
        read_frame(&mut big_buf).await,
        Err(FrameError::TooLarge(_))
    ));
    let mut sink = Vec::new();
    let big_payload = vec![b'a'; FRAME_MAX + 1];
    assert!(matches!(
        write_frame(&mut sink, &big_payload).await,
        Err(FrameError::TooLarge(_))
    ));

    // 3) Invalid UTF-8 rejected.
    assert!(matches!(
        decode::<ToPlugin>(&[0xff, 0xfe]),
        Err(FrameError::Utf8)
    ));

    // 4) Duplicate JSON keys rejected at top level and nested level.
    let top_dup = br#"{"type":"stop","type":"stop"}"#;
    assert!(matches!(
        decode::<ToPlugin>(top_dup),
        Err(FrameError::DuplicateKey)
    ));
    let nested_dup = br#"{"type":"hello","protocol":"openmybot-channel/1","channel_kind":"dingtalk","limits":{"send_timeout_ms":1000,"send_timeout_ms":2000,"ack_timeout_ms":500}}"#;
    assert!(matches!(
        decode::<ToPlugin>(nested_dup),
        Err(FrameError::DuplicateKey)
    ));

    // 5) Unknown field and unknown type rejected.
    let unknown_field = br#"{"type":"stop","extra":1}"#;
    assert!(matches!(
        decode::<ToPlugin>(unknown_field),
        Err(FrameError::Json)
    ));
    let unknown_type = br#"{"type":"approve","id":"1"}"#;
    assert!(matches!(
        decode::<ToPlugin>(unknown_type),
        Err(FrameError::Json)
    ));

    // 6) Static Security Invariant S3: zero forbidden words in protocol wire schema keys & type tags.
    let to_samples = vec![
        ToPlugin::Hello {
            protocol: PROTOCOL.to_owned(),
            channel_kind: CHANNEL_KIND.to_owned(),
            limits: Limits {
                send_timeout_ms: 5000,
                ack_timeout_ms: 1000,
            },
        },
        ToPlugin::Verify {
            credential: "c".to_owned(),
            source_key: Some("s".to_owned()),
        },
        ToPlugin::Start {
            source_key: "s".to_owned(),
            credential: "c".to_owned(),
            last_event_key: None,
            last_accepted_at: None,
        },
        ToPlugin::Stop {},
        ToPlugin::Send {
            delivery_id: "d".to_owned(),
            chat_key: "dingtalk:c".to_owned(),
            body: "hi".to_owned(),
            idempotency_key: "k".to_owned(),
        },
        ToPlugin::Accepted {
            event_key: "e".to_owned(),
        },
    ];
    let from_samples = vec![
        FromPlugin::HelloOk {
            plugin_name: PLUGIN_NAME.to_owned(),
            plugin_version: "0.1.0".to_owned(),
            channel_kind: CHANNEL_KIND.to_owned(),
        },
        FromPlugin::Verified {
            source_key: "s".to_owned(),
        },
        FromPlugin::VerifyFailed {
            code: VerifyFailure::CredentialRejected,
        },
        FromPlugin::Event(EventFrame {
            event_key: "e".to_owned(),
            event_type: "dingtalk.im.bot.message".to_owned(),
            occurred_at: Some("2026-12-09T12:00:00.000Z".to_owned()),
            private: true,
            sender_key: Some("dingtalk:u".to_owned()),
            chat_key: Some("dingtalk:c".to_owned()),
            kind: EventKind::Text,
            text: "hi".to_owned(),
            data: BTreeMap::new(),
        }),
        FromPlugin::Skipped {
            counter: SkipCounter::UnsupportedUpdate,
        },
        FromPlugin::Gap {
            reason: GapReason::StreamBroken,
        },
        FromPlugin::GapClosed {},
        FromPlugin::Suspend {
            reason: SuspendReason::CredentialRejected,
        },
        FromPlugin::Sent {
            delivery_id: "d".to_owned(),
            platform_message_id: Some("m".to_owned()),
        },
        FromPlugin::SendFailed {
            delivery_id: "d".to_owned(),
            class: FailureClass::Retryable,
            code: SendErrorCode::RateLimited,
            retry_after_ms: Some(1000),
        },
    ];

    fn collect_keys_and_types(v: &Value, out: &mut Vec<String>) {
        if let Some(obj) = v.as_object() {
            for (k, val) in obj {
                out.push(k.to_ascii_lowercase());
                if k == "type"
                    && let Some(t) = val.as_str()
                {
                    out.push(t.to_ascii_lowercase());
                }
                collect_keys_and_types(val, out);
            }
        }
    }

    let mut tokens = Vec::new();
    for msg in &to_samples {
        let v: Value = serde_json::from_slice(&encode(msg)?)?;
        collect_keys_and_types(&v, &mut tokens);
    }
    for msg in &from_samples {
        let v: Value = serde_json::from_slice(&encode(msg)?)?;
        collect_keys_and_types(&v, &mut tokens);
    }
    for forbidden in ["approve", "deny", "permission", "binding"] {
        assert!(
            !tokens.iter().any(|tok| tok.contains(forbidden)),
            "S3 violation: wire schema contains forbidden term `{forbidden}`"
        );
    }

    // 7) Verify RFC 3339 ms conversion and callback parser.
    assert_eq!(
        format_rfc3339_utc_ms(1_709_164_800_123).as_deref(),
        Some("2024-02-29T00:00:00.123Z")
    );
    let cb = parse_bot_callback(
        r#"{"msgId":"m1","createAt":1709164800123,"conversationType":"1","conversationId":"cid1","senderStaffId":"staff1","msgtype":"text","text":{"content":"hello"}}"#,
    )
    .expect("valid callback");
    assert_eq!(cb.event_key, "m1");
    assert!(cb.private);
    assert_eq!(cb.sender_key.as_deref(), Some("dingtalk:staff1"));
    assert_eq!(cb.chat_key.as_deref(), Some("dingtalk:staff1"));
    assert_eq!(
        cb.data.get("conversationId").map(String::as_str),
        Some("cid1")
    );
    assert_eq!(cb.kind, EventKind::Text);
    assert_eq!(cb.occurred_at.as_deref(), Some("2024-02-29T00:00:00.123Z"));

    // Reject oversized (>128) or NUL-containing msgId to guard daemon KEY_MAX invariant.
    let too_long_id = "x".repeat(129);
    assert!(
        parse_bot_callback(
            &json!({
                "msgId": too_long_id,
                "conversationType": "1",
                "conversationId": "cid1",
                "senderStaffId": "staff1",
                "msgtype": "text"
            })
            .to_string()
        )
        .is_none()
    );
    assert!(
        parse_bot_callback(
            r#"{"msgId":"bad\u0000id","conversationType":"1","conversationId":"cid1","senderStaffId":"staff1","msgtype":"text"}"#
        )
        .is_none()
    );
    Ok(())
}

#[derive(Clone, Copy)]
enum SendMode {
    Ok,
    OkOversizedId,
    RateLimit429,
    Server500,
    Client400,
    DropAfterRead,
}

struct MockDingTalkState {
    expected_client_id: String,
    expected_client_secret: String,
    ws_endpoint: String,
    reject_open_auth: bool,
    send_mode: SendMode,
    send_hits: usize,
    last_send_body: Option<Value>,
    drop_conn_tx: Option<oneshot::Sender<()>>,
}

struct MockHttpsApi {
    base_url: String,
    handle: JoinHandle<()>,
}

impl Drop for MockHttpsApi {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl MockHttpsApi {
    async fn start(acceptor: TlsAcceptor, state: Arc<Mutex<MockDingTalkState>>) -> Result<Self> {
        let router = Router::new()
            .route(
                "/v1.0/gateway/connections/open",
                post(|State(st): State<Arc<Mutex<MockDingTalkState>>>, Json(body): Json<Value>| async move {
                    let guard = st.lock().unwrap();
                    if guard.reject_open_auth
                        || body["clientId"].as_str() != Some(guard.expected_client_id.as_str())
                        || body["clientSecret"].as_str() != Some(guard.expected_client_secret.as_str())
                    {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({"code": "invalidClient", "message": "bad credentials"})),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "endpoint": guard.ws_endpoint,
                            "ticket": "dt-ticket-001"
                        })),
                    )
                }),
            )
            .route(
                "/v1.0/oauth2/accessToken",
                post(|State(st): State<Arc<Mutex<MockDingTalkState>>>, Json(body): Json<Value>| async move {
                    let guard = st.lock().unwrap();
                    if body["appKey"].as_str() != Some(guard.expected_client_id.as_str())
                        || body["appSecret"].as_str() != Some(guard.expected_client_secret.as_str())
                    {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({"code": "invalidAppKey"})),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({"accessToken": "dt-oauth-tok-1", "expireIn": 7200})),
                    )
                }),
            )
            .route(
                "/v1.0/robot/oToMessages/batchSend",
                post(|State(st): State<Arc<Mutex<MockDingTalkState>>>, headers: HeaderMap, Json(body): Json<Value>| async move {
                    let (mode, drop_tx) = {
                        let mut guard = st.lock().unwrap();
                        guard.send_hits += 1;
                        guard.last_send_body = Some(body);
                        if headers
                            .get("x-acs-dingtalk-access-token")
                            .and_then(|v| v.to_str().ok())
                            != Some("dt-oauth-tok-1")
                        {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        let tx = if matches!(guard.send_mode, SendMode::DropAfterRead) {
                            guard.drop_conn_tx.take()
                        } else {
                            None
                        };
                        (guard.send_mode, tx)
                    };
                    match mode {
                        SendMode::Ok => (
                            StatusCode::OK,
                            Json(json!({"processQueryKey": "pqk-msg-001"})),
                        )
                            .into_response(),
                        SendMode::OkOversizedId => (
                            StatusCode::OK,
                            Json(json!({"processQueryKey": "z".repeat(129)})),
                        )
                            .into_response(),
                        SendMode::RateLimit429 => (
                            StatusCode::TOO_MANY_REQUESTS,
                            [(RETRY_AFTER, "3")],
                            Json(json!({"code": "rateLimit"})),
                        )
                            .into_response(),
                        SendMode::Server500 => {
                            (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"code": "err"})))
                                .into_response()
                        }
                        SendMode::Client400 => {
                            (StatusCode::BAD_REQUEST, Json(json!({"code": "invalidParam"})))
                                .into_response()
                        }
                        SendMode::DropAfterRead => {
                            if let Some(tx) = drop_tx {
                                let _ = tx.send(());
                            }
                            std::future::pending::<()>().await;
                            StatusCode::OK.into_response()
                        }
                    }
                }),
            )
            .with_state(Arc::clone(&state));

        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let base_url = format!("https://127.0.0.1:{port}");
        let handle = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let router = router.clone();
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let (drop_tx, drop_rx) = oneshot::channel::<()>();
                    state.lock().unwrap().drop_conn_tx = Some(drop_tx);
                    let conn = http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), TowerToHyperService::new(router));
                    tokio::select! {
                        _ = conn => {}
                        _ = drop_rx => {}
                    }
                });
            }
        });
        Ok(Self { base_url, handle })
    }
}

struct WsServerHandle {
    endpoint: String,
    conn_rx: mpsc::Receiver<(
        mpsc::UnboundedSender<WsMessage>,
        mpsc::UnboundedReceiver<String>,
    )>,
    handle: JoinHandle<()>,
}

impl Drop for WsServerHandle {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl WsServerHandle {
    async fn start(acceptor: TlsAcceptor) -> Result<Self> {
        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let endpoint = format!("wss://127.0.0.1:{port}/stream");
        let (conn_tx, conn_rx) = mpsc::channel(8);
        let handle = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let conn_tx = conn_tx.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let Ok(ws) = tokio_tungstenite::accept_async(tls).await else {
                        return;
                    };
                    let (mut ws_write, mut ws_read) = ws.split();
                    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<WsMessage>();
                    let (in_tx, in_rx) = mpsc::unbounded_channel::<String>();
                    if conn_tx.send((out_tx, in_rx)).await.is_err() {
                        return;
                    }
                    let writer = tokio::spawn(async move {
                        while let Some(msg) = out_rx.recv().await {
                            let is_close = matches!(msg, WsMessage::Close(_));
                            if ws_write.send(msg).await.is_err() || is_close {
                                break;
                            }
                        }
                    });
                    while let Some(Ok(msg)) = ws_read.next().await {
                        if let WsMessage::Text(text) = msg {
                            let _ = in_tx.send(text.to_string());
                        } else if matches!(msg, WsMessage::Close(_)) {
                            break;
                        }
                    }
                    writer.abort();
                });
            }
        });
        Ok(Self {
            endpoint,
            conn_rx,
            handle,
        })
    }
}

async fn send_daemon_frame(writer: &mut tokio::io::DuplexStream, msg: &ToPlugin) -> Result<()> {
    write_frame(writer, &encode(msg)?).await?;
    Ok(())
}

async fn recv_plugin_frame(
    reader: &mut tokio::io::DuplexStream,
    raw_log: &mut Vec<u8>,
) -> Result<FromPlugin> {
    let payload = timeout(Duration::from_secs(5), read_frame(reader))
        .await?
        .map_err(anyhow::Error::from)?
        .ok_or_else(|| anyhow::anyhow!("unexpected EOF from plugin stdout"))?;
    raw_log.extend_from_slice(&payload);
    Ok(decode(&payload)?)
}

#[tokio::test]
async fn e2e_dingtalk_stream_and_outbound_delivery_over_real_tls() -> Result<()> {
    let (acceptor, ca_der) = generate_test_tls()?;
    let mut ws_server = WsServerHandle::start(acceptor.clone()).await?;

    let client_id = "ding-client-01".to_owned();
    let secret_canary = format!("{}-{}", "ding-canary", "998877");

    let api_state = Arc::new(Mutex::new(MockDingTalkState {
        expected_client_id: client_id.clone(),
        expected_client_secret: secret_canary.clone(),
        ws_endpoint: ws_server.endpoint.clone(),
        reject_open_auth: false,
        send_mode: SendMode::Ok,
        send_hits: 0,
        last_send_body: None,
        drop_conn_tx: None,
    }));
    let api_server = MockHttpsApi::start(acceptor, Arc::clone(&api_state)).await?;

    let plugin = DingTalkPlugin::new(DingTalkConfig {
        api_base: api_server.base_url.clone(),
        tls_trust: TlsTrust::CustomRoots(vec![ca_der]),
        initial_backoff: Duration::from_millis(20),
        max_backoff: Duration::from_millis(80),
    })
    .map_err(|e| anyhow::anyhow!(e))?;

    let (mut daemon_tx, plugin_rx) = tokio::io::duplex(64 * 1024);
    let (plugin_tx, mut daemon_rx) = tokio::io::duplex(64 * 1024);
    let plugin_task = tokio::spawn(run_plugin_io(plugin, plugin_rx, plugin_tx));

    let mut raw_stdout_bytes = Vec::new();

    // 1) hello -> hello_ok; verify valid -> verified; verify bad -> credential_rejected; verify missing source_key -> malformed.
    send_daemon_frame(
        &mut daemon_tx,
        &ToPlugin::Hello {
            protocol: PROTOCOL.to_owned(),
            channel_kind: CHANNEL_KIND.to_owned(),
            limits: Limits {
                send_timeout_ms: 2000,
                ack_timeout_ms: 150,
            },
        },
    )
    .await?;
    assert_eq!(
        recv_plugin_frame(&mut daemon_rx, &mut raw_stdout_bytes).await?,
        FromPlugin::HelloOk {
            plugin_name: PLUGIN_NAME.to_owned(),
            plugin_version: "0.1.0".to_owned(),
            channel_kind: CHANNEL_KIND.to_owned(),
        }
    );

    send_daemon_frame(
        &mut daemon_tx,
        &ToPlugin::Verify {
            credential: secret_canary.clone(),
            source_key: Some(client_id.clone()),
        },
    )
    .await?;
    assert_eq!(
        recv_plugin_frame(&mut daemon_rx, &mut raw_stdout_bytes).await?,
        FromPlugin::Verified {
            source_key: client_id.clone(),
        }
    );

    send_daemon_frame(
        &mut daemon_tx,
        &ToPlugin::Verify {
            credential: "wrong-val".to_owned(),
            source_key: Some(client_id.clone()),
        },
    )
    .await?;
    assert_eq!(
        recv_plugin_frame(&mut daemon_rx, &mut raw_stdout_bytes).await?,
        FromPlugin::VerifyFailed {
            code: VerifyFailure::CredentialRejected,
        }
    );

    send_daemon_frame(
        &mut daemon_tx,
        &ToPlugin::Verify {
            credential: secret_canary.clone(),
            source_key: None,
        },
    )
    .await?;
    assert_eq!(
        recv_plugin_frame(&mut daemon_rx, &mut raw_stdout_bytes).await?,
        FromPlugin::VerifyFailed {
            code: VerifyFailure::Malformed,
        }
    );

    // Send before `start` returns Final/ReceiverInactive (matching omb-channels parity).
    send_daemon_frame(
        &mut daemon_tx,
        &ToPlugin::Send {
            delivery_id: "del-inactive".to_owned(),
            chat_key: "dingtalk:staff-alice".to_owned(),
            body: "too early".to_owned(),
            idempotency_key: "idem-0".to_owned(),
        },
    )
    .await?;
    assert_eq!(
        recv_plugin_frame(&mut daemon_rx, &mut raw_stdout_bytes).await?,
        FromPlugin::SendFailed {
            delivery_id: "del-inactive".to_owned(),
            class: FailureClass::Final,
            code: SendErrorCode::ReceiverInactive,
            retry_after_ms: None,
        }
    );

    // 2) start -> WSS connects -> SYSTEM/ping pong -> private CALLBACK held strictly until daemon sends `accepted`.
    send_daemon_frame(
        &mut daemon_tx,
        &ToPlugin::Start {
            source_key: client_id.clone(),
            credential: secret_canary.clone(),
            last_event_key: None,
            last_accepted_at: None,
        },
    )
    .await?;

    let (ws_tx1, mut ws_rx1) = timeout(Duration::from_secs(5), ws_server.conn_rx.recv())
        .await?
        .expect("WS connection 1");

    // 2a) SYSTEM/ping -> pong reply with exact messageId and original data.
    let ping_frame = json!({
        "specVersion": "1.0",
        "type": "SYSTEM",
        "headers": {"messageId": "ping-1", "topic": "ping"},
        "data": "{\"opaque\":\"abc\"}"
    })
    .to_string();
    ws_tx1.send(WsMessage::Text(ping_frame.into()))?;
    let pong_raw = timeout(Duration::from_secs(3), ws_rx1.recv())
        .await?
        .expect("pong frame");
    let pong: Value = serde_json::from_str(&pong_raw)?;
    assert_eq!(pong["code"], 200);
    assert_eq!(pong["headers"]["messageId"], "ping-1");
    assert_eq!(pong["data"], "{\"opaque\":\"abc\"}");

    // 2b) Private CALLBACK text message -> platform ACK strictly held until daemon sends `accepted`.
    let cb1_data = json!({
        "msgId": "dt-msg-1",
        "createAt": 1_796_817_600_500i64,
        "conversationType": "1",
        "conversationId": "conv-priv-1",
        "senderStaffId": "staff-alice",
        "msgtype": "text",
        "text": {"content": "你好钉钉"}
    })
    .to_string();
    let cb1 = json!({
        "specVersion": "1.0",
        "type": "CALLBACK",
        "headers": {"messageId": "stream-msg-1", "topic": "/v1.0/im/bot/messages/get"},
        "data": cb1_data
    })
    .to_string();
    ws_tx1.send(WsMessage::Text(cb1.into()))?;

    let ev1 = recv_plugin_frame(&mut daemon_rx, &mut raw_stdout_bytes).await?;
    let private_chat_key = match ev1 {
        FromPlugin::Event(ev) => {
            assert_eq!(ev.event_key, "dt-msg-1");
            assert_eq!(ev.event_type, "dingtalk.im.bot.message");
            assert!(ev.private);
            assert_eq!(ev.sender_key.as_deref(), Some("dingtalk:staff-alice"));
            assert_eq!(ev.chat_key.as_deref(), Some("dingtalk:staff-alice"));
            assert_eq!(
                ev.data.get("conversationId").map(String::as_str),
                Some("conv-priv-1")
            );
            assert_eq!(ev.kind, EventKind::Text);
            assert_eq!(ev.text, "你好钉钉");
            assert_eq!(ev.data.get("msgId").map(String::as_str), Some("dt-msg-1"));
            assert!(
                ev.occurred_at
                    .as_deref()
                    .is_some_and(|s| s.ends_with(".500Z"))
            );
            ev.chat_key.expect("private event chat_key")
        }
        other => panic!("expected Event, got {other:?}"),
    };

    // Confirm NO platform ACK arrived BEFORE `accepted`!
    assert!(
        timeout(Duration::from_millis(50), ws_rx1.recv())
            .await
            .is_err(),
        "platform ACK must NOT be sent before daemon accepted"
    );

    send_daemon_frame(
        &mut daemon_tx,
        &ToPlugin::Accepted {
            event_key: "dt-msg-1".to_owned(),
        },
    )
    .await?;
    let ack1_raw = timeout(Duration::from_secs(3), ws_rx1.recv())
        .await?
        .expect("platform ACK after accepted");
    let ack1: Value = serde_json::from_str(&ack1_raw)?;
    assert_eq!(ack1["code"], 200);
    assert_eq!(ack1["headers"]["messageId"], "stream-msg-1");

    // 3) Timeout without `accepted` -> ZERO platform ACK sent!
    let cb_unack_data = json!({
        "msgId": "dt-msg-unack",
        "createAt": 1_796_817_601_000i64,
        "conversationType": "1",
        "conversationId": "conv-priv-1",
        "senderId": "uid-bob",
        "msgtype": "text",
        "text": {"content": "unacked"}
    })
    .to_string();
    let cb_unack = json!({
        "specVersion": "1.0",
        "type": "CALLBACK",
        "headers": {"messageId": "stream-msg-unack", "topic": "/v1.0/im/bot/messages/get"},
        "data": cb_unack_data
    })
    .to_string();
    ws_tx1.send(WsMessage::Text(cb_unack.into()))?;
    let ev_unack = recv_plugin_frame(&mut daemon_rx, &mut raw_stdout_bytes).await?;
    assert!(matches!(ev_unack, FromPlugin::Event(e) if e.event_key == "dt-msg-unack"));
    // Wait beyond ack_timeout_ms (150ms) and assert ZERO platform ACK is emitted.
    assert!(
        timeout(Duration::from_millis(240), ws_rx1.recv())
            .await
            .is_err(),
        "platform ACK must NOT be sent on ack timeout"
    );

    // 4) Non-private group chat (`private: false`, `kind: other`) AND malformed/unsupported (`skipped` + immediate ACK).
    let cb_grp_data = json!({
        "msgId": "dt-msg-grp",
        "createAt": 1_796_817_602_000i64,
        "conversationType": "2",
        "conversationId": "conv-grp-1",
        "senderId": "uid-carol",
        "msgtype": "picture"
    })
    .to_string();
    let cb_grp = json!({
        "specVersion": "1.0",
        "type": "CALLBACK",
        "headers": {"messageId": "stream-msg-grp", "topic": "/v1.0/im/bot/messages/get"},
        "data": cb_grp_data
    })
    .to_string();
    ws_tx1.send(WsMessage::Text(cb_grp.into()))?;
    let ev_grp = recv_plugin_frame(&mut daemon_rx, &mut raw_stdout_bytes).await?;
    assert!(matches!(
        ev_grp,
        FromPlugin::Event(ref e)
            if e.event_key == "dt-msg-grp"
                && !e.private
                && e.chat_key.as_deref() == Some("dingtalk:conv-grp-1")
                && e.kind == EventKind::Other
    ));
    send_daemon_frame(
        &mut daemon_tx,
        &ToPlugin::Accepted {
            event_key: "dt-msg-grp".to_owned(),
        },
    )
    .await?;
    let ack_grp_raw = timeout(Duration::from_secs(3), ws_rx1.recv())
        .await?
        .expect("group ACK");
    assert_eq!(
        serde_json::from_str::<Value>(&ack_grp_raw)?["headers"]["messageId"],
        "stream-msg-grp"
    );

    // Malformed CALLBACK -> Skipped{PlatformPayloadUnparseable} + immediate ACK.
    let cb_bad = json!({
        "specVersion": "1.0",
        "type": "CALLBACK",
        "headers": {"messageId": "stream-msg-bad", "topic": "/v1.0/im/bot/messages/get"},
        "data": "{not-valid-json"
    })
    .to_string();
    ws_tx1.send(WsMessage::Text(cb_bad.into()))?;
    assert_eq!(
        recv_plugin_frame(&mut daemon_rx, &mut raw_stdout_bytes).await?,
        FromPlugin::Skipped {
            counter: SkipCounter::PlatformPayloadUnparseable,
        }
    );
    let ack_bad_raw = timeout(Duration::from_secs(3), ws_rx1.recv())
        .await?
        .expect("immediate ACK on malformed");
    assert_eq!(
        serde_json::from_str::<Value>(&ack_bad_raw)?["headers"]["messageId"],
        "stream-msg-bad"
    );

    // Unsupported topic -> Skipped{UnsupportedUpdate} + immediate ACK.
    let cb_unsup = json!({
        "specVersion": "1.0",
        "type": "EVENT",
        "headers": {"messageId": "stream-msg-unsup", "topic": "/v1.0/other/event"},
        "data": "{}"
    })
    .to_string();
    ws_tx1.send(WsMessage::Text(cb_unsup.into()))?;
    assert_eq!(
        recv_plugin_frame(&mut daemon_rx, &mut raw_stdout_bytes).await?,
        FromPlugin::Skipped {
            counter: SkipCounter::UnsupportedUpdate,
        }
    );
    let ack_unsup_raw = timeout(Duration::from_secs(3), ws_rx1.recv())
        .await?
        .expect("immediate ACK on unsupported");
    assert_eq!(
        serde_json::from_str::<Value>(&ack_unsup_raw)?["headers"]["messageId"],
        "stream-msg-unsup"
    );

    // 5) SYSTEM/disconnect -> Gap{StreamBroken} -> automatic reconnect -> GapClosed{}.
    let disc = json!({
        "specVersion": "1.0",
        "type": "SYSTEM",
        "headers": {"messageId": "disc-1", "topic": "disconnect"},
        "data": "{}"
    })
    .to_string();
    ws_tx1.send(WsMessage::Text(disc.into()))?;
    assert_eq!(
        recv_plugin_frame(&mut daemon_rx, &mut raw_stdout_bytes).await?,
        FromPlugin::Gap {
            reason: GapReason::StreamBroken,
        }
    );
    let (ws_tx2, _ws_rx2) = timeout(Duration::from_secs(5), ws_server.conn_rx.recv())
        .await?
        .expect("WS connection 2 after reconnect");
    assert_eq!(
        recv_plugin_frame(&mut daemon_rx, &mut raw_stdout_bytes).await?,
        FromPlugin::GapClosed {}
    );

    // 6) Outbound `send`: feed exact `ev.chat_key` from step 2b into ToPlugin::Send!
    send_daemon_frame(
        &mut daemon_tx,
        &ToPlugin::Send {
            delivery_id: "del-ok".to_owned(),
            chat_key: private_chat_key.clone(),
            body: "回复测试".to_owned(),
            idempotency_key: "idem-1".to_owned(),
        },
    )
    .await?;
    assert_eq!(
        recv_plugin_frame(&mut daemon_rx, &mut raw_stdout_bytes).await?,
        FromPlugin::Sent {
            delivery_id: "del-ok".to_owned(),
            platform_message_id: Some("pqk-msg-001".to_owned()),
        }
    );
    {
        let st = api_state.lock().unwrap();
        let sent_body = st.last_send_body.as_ref().expect("captured send body");
        assert_eq!(sent_body["robotCode"], client_id);
        assert_eq!(sent_body["userIds"], json!(["staff-alice"]));
    }

    // Oversized platform_message_id (>128 bytes) falls back cleanly to None (KEY_MAX guard).
    api_state.lock().unwrap().send_mode = SendMode::OkOversizedId;
    send_daemon_frame(
        &mut daemon_tx,
        &ToPlugin::Send {
            delivery_id: "del-long-id".to_owned(),
            chat_key: private_chat_key.clone(),
            body: "oversized id test".to_owned(),
            idempotency_key: "idem-1b".to_owned(),
        },
    )
    .await?;
    assert_eq!(
        recv_plugin_frame(&mut daemon_rx, &mut raw_stdout_bytes).await?,
        FromPlugin::Sent {
            delivery_id: "del-long-id".to_owned(),
            platform_message_id: None,
        }
    );

    api_state.lock().unwrap().send_mode = SendMode::RateLimit429;
    send_daemon_frame(
        &mut daemon_tx,
        &ToPlugin::Send {
            delivery_id: "del-429".to_owned(),
            chat_key: private_chat_key.clone(),
            body: "rate limited".to_owned(),
            idempotency_key: "idem-2".to_owned(),
        },
    )
    .await?;
    assert_eq!(
        recv_plugin_frame(&mut daemon_rx, &mut raw_stdout_bytes).await?,
        FromPlugin::SendFailed {
            delivery_id: "del-429".to_owned(),
            class: FailureClass::Retryable,
            code: SendErrorCode::RateLimited,
            retry_after_ms: Some(3000),
        }
    );

    api_state.lock().unwrap().send_mode = SendMode::Server500;
    send_daemon_frame(
        &mut daemon_tx,
        &ToPlugin::Send {
            delivery_id: "del-500".to_owned(),
            chat_key: "dingtalk:staff-alice".to_owned(),
            body: "server err".to_owned(),
            idempotency_key: "idem-3".to_owned(),
        },
    )
    .await?;
    assert_eq!(
        recv_plugin_frame(&mut daemon_rx, &mut raw_stdout_bytes).await?,
        FromPlugin::SendFailed {
            delivery_id: "del-500".to_owned(),
            class: FailureClass::Retryable,
            code: SendErrorCode::ServerError,
            retry_after_ms: None,
        }
    );

    api_state.lock().unwrap().send_mode = SendMode::Client400;
    send_daemon_frame(
        &mut daemon_tx,
        &ToPlugin::Send {
            delivery_id: "del-400".to_owned(),
            chat_key: "dingtalk:staff-alice".to_owned(),
            body: "client err".to_owned(),
            idempotency_key: "idem-4".to_owned(),
        },
    )
    .await?;
    assert_eq!(
        recv_plugin_frame(&mut daemon_rx, &mut raw_stdout_bytes).await?,
        FromPlugin::SendFailed {
            delivery_id: "del-400".to_owned(),
            class: FailureClass::Final,
            code: SendErrorCode::ClientError,
            retry_after_ms: None,
        }
    );

    // Post-send TCP/TLS drop -> FailureClass::Unknown and ZERO auto-retry (hits increment by exactly 1).
    let hits_before_drop = api_state.lock().unwrap().send_hits;
    api_state.lock().unwrap().send_mode = SendMode::DropAfterRead;
    send_daemon_frame(
        &mut daemon_tx,
        &ToPlugin::Send {
            delivery_id: "del-drop".to_owned(),
            chat_key: "dingtalk:staff-alice".to_owned(),
            body: "ambiguous".to_owned(),
            idempotency_key: "idem-5".to_owned(),
        },
    )
    .await?;
    assert_eq!(
        recv_plugin_frame(&mut daemon_rx, &mut raw_stdout_bytes).await?,
        FromPlugin::SendFailed {
            delivery_id: "del-drop".to_owned(),
            class: FailureClass::Unknown,
            code: SendErrorCode::Unreachable,
            retry_after_ms: None,
        }
    );
    assert_eq!(api_state.lock().unwrap().send_hits, hits_before_drop + 1);

    // 7) Auth revocation on reconnect -> Gap{StreamBroken} then Suspend{CredentialRejected}.
    api_state.lock().unwrap().reject_open_auth = true;
    ws_tx2.send(WsMessage::Close(None))?;
    assert_eq!(
        recv_plugin_frame(&mut daemon_rx, &mut raw_stdout_bytes).await?,
        FromPlugin::Gap {
            reason: GapReason::StreamBroken,
        }
    );
    assert_eq!(
        recv_plugin_frame(&mut daemon_rx, &mut raw_stdout_bytes).await?,
        FromPlugin::Suspend {
            reason: SuspendReason::CredentialRejected,
        }
    );

    // 8) Stop + clean EOF shutdown + zero secret canary leakage in stdout frames!
    send_daemon_frame(&mut daemon_tx, &ToPlugin::Stop {}).await?;
    drop(daemon_tx);
    plugin_task.await??;

    assert!(
        !raw_stdout_bytes
            .windows(secret_canary.len())
            .any(|w| w == secret_canary.as_bytes()),
        "client_secret leaked in plugin stdout frames"
    );
    Ok(())
}
