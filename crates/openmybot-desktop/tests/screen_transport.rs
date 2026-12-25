//! Real loopback TCP (`127.0.0.1:0`) end-to-end tests for Desktop screen transport and
//! policy-to-capability live re-read (`spec revision R487`).
#![cfg(all(
    feature = "desktop-local-runtime",
    any(target_os = "macos", target_os = "windows")
))]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use futures_util::{SinkExt as _, StreamExt as _};
use http::header::{CONTENT_SECURITY_POLICY, HOST, ORIGIN};
use http::{HeaderName, HeaderValue, Method, Request, StatusCode};
use openmybot_application::{
    ChannelCursor, ChannelReader, OpenMyBotApplication, PortError, UiPreferenceAdministration,
    UiPreferenceAdministrationError,
};
use openmybot_computer::screen::{
    DEFAULT_SCREEN_VIEWERS_PER_STREAM, SCREEN_VIEWER_PROTOCOL, ScreenHub, ScreenSessionService,
    testing::attach_test_stream,
};
use openmybot_contracts::auth::{AuthContext, AuthGeneration, Role};
use openmybot_contracts::command::ChannelSummary;
use openmybot_contracts::ids::{
    ActorId, ComputerGeneration, ComputerId, DeploymentId, TabId, TenantId,
};
use openmybot_contracts::screen::ScreenSessionTicket;
use openmybot_contracts::ui::{UiPreferences, UpdateUiPreferences};
use openmybot_desktop::{
    DesktopScreenTransport, DesktopScreenUnbindHook, DesktopTauriProtocol, InProcessTransport,
    desktop_main_webview_origin,
};
use openmybot_infra::db::pool::{DatabaseConfig, DatabasePool};
use openmybot_infra::recovery_control::RecoveryReadGate;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Error as WsError;
use tokio_tungstenite::tungstenite::Message as ClientMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Default)]
struct EmptyChannels;

#[async_trait]
impl ChannelReader for EmptyChannels {
    async fn list_visible_channels(
        &self,
        _actor: &ActorId,
        _limit: u32,
        _cursor: Option<ChannelCursor>,
    ) -> Result<Vec<ChannelSummary>, PortError> {
        Ok(Vec::new())
    }
}

#[derive(Clone, Default)]
struct DefaultUiPreferences;

#[async_trait]
impl UiPreferenceAdministration for DefaultUiPreferences {
    async fn get(
        &self,
        _auth: &AuthContext,
    ) -> Result<UiPreferences, UiPreferenceAdministrationError> {
        Ok(UiPreferences::default())
    }

    async fn update(
        &self,
        _auth: &AuthContext,
        _update: UpdateUiPreferences,
    ) -> Result<UiPreferences, UiPreferenceAdministrationError> {
        Ok(UiPreferences::default())
    }
}

fn temp_dist() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "openmybot-screen-transport-e2e-{}-{}",
        std::process::id(),
        TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).expect("create temp dist");
    fs::write(
        dir.join("index.html"),
        "<!doctype html><html lang=\"en\"><head>\
         <script type=\"module\" src=\"/openmybot-bootstrap.mjs\"></script>\
         </head><body></body></html>",
    )
    .expect("write index");
    fs::write(dir.join("openmybot-bootstrap.mjs"), "export {};").expect("write js");
    dir
}

fn test_auth() -> AuthContext {
    AuthContext::for_test(
        DeploymentId::new("dep-screen-e2e"),
        TenantId::new("ten-screen-e2e"),
        ActorId::new("actor-screen-e2e"),
        [Role::Admin],
        AuthGeneration::new(2),
        true,
    )
}

async fn connect_ws(
    addr: std::net::SocketAddr,
    url: &str,
    host: &str,
    origin: Option<&str>,
    protocols: Option<&str>,
) -> Result<
    (
        tokio_tungstenite::WebSocketStream<TcpStream>,
        http::Response<Option<Vec<u8>>>,
    ),
    WsError,
> {
    let stream = TcpStream::connect(addr).await.expect("tcp connect");
    let mut req = url.into_client_request().expect("client request");
    req.headers_mut()
        .insert(HOST, HeaderValue::from_str(host).unwrap());
    if let Some(origin) = origin {
        req.headers_mut()
            .insert(ORIGIN, HeaderValue::from_str(origin).unwrap());
    }
    if let Some(protocols) = protocols {
        req.headers_mut().insert(
            HeaderName::from_static("sec-websocket-protocol"),
            HeaderValue::from_str(protocols).unwrap(),
        );
    }
    tokio_tungstenite::client_async(req, stream).await
}

struct TestUpstreamGuard;

impl openmybot_contracts::request_binding::HostRequestBindingGuard for TestUpstreamGuard {
    fn verify_current<'a>(
        &'a self,
        _auth: &'a AuthContext,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<
                        (),
                        openmybot_contracts::request_binding::HostRequestBindingError,
                    >,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async { Ok(()) })
    }

    fn verify_current_before<'a>(
        &'a self,
        _auth: &'a AuthContext,
        _deadline: std::time::Instant,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<
                        (),
                        openmybot_contracts::request_binding::HostRequestBindingError,
                    >,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async { Ok(()) })
    }
}

fn bound_test_auth() -> (
    openmybot_contracts::request_binding::RequestBindingOwnerLease,
    AuthContext,
) {
    let base = test_auth();
    let (lease, issuer) =
        openmybot_contracts::request_binding::RequestBindingOwnerLease::for_trusted_host(
            openmybot_contracts::request_binding::HostRequestBindingKind::ServerSession,
        );
    let session_identity =
        openmybot_contracts::request_binding::ServerSessionBindingIdentity::from_verified_row(
            "sess-screen-e2e".to_owned(),
            base.actor().clone(),
            "tok-screen-e2e".to_owned(),
            time::OffsetDateTime::now_utc(),
            base.auth_generation(),
        );
    let upstream = issuer
        .bind_server_session(&base, session_identity, Arc::new(TestUpstreamGuard))
        .expect("bind upstream");
    let auth = base
        .with_verified_request_binding(upstream)
        .expect("attach upstream");
    (lease, auth)
}

async fn issue_ticket(protocol: &DesktopTauriProtocol) -> ScreenSessionTicket {
    let resp = protocol
        .handle(
            "main",
            Request::builder()
                .method(Method::POST)
                .uri("/api/screen/sessions")
                .body(
                    serde_json::to_vec(&serde_json::json!({
                        "computerId": "comp-e2e",
                        "computerGeneration": 4,
                        "tabId": "tab-e2e"
                    }))
                    .unwrap(),
                )
                .unwrap(),
        )
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    serde_json::from_slice::<ScreenSessionTicket>(resp.body()).expect("ticket")
}

#[tokio::test]
async fn real_loopback_listener_enforces_csp_handshake_streaming_input_reject_and_window_unbind() {
    let dist = temp_dist();
    let (_lease, auth) = bound_test_auth();
    let hub = ScreenHub::new(DEFAULT_SCREEN_VIEWERS_PER_STREAM).expect("hub");
    let feed = attach_test_stream(
        &hub,
        &auth,
        ComputerId::new("comp-e2e"),
        ComputerGeneration::new(4),
        TabId::new("tab-e2e"),
    )
    .await
    .expect("attach test stream");
    let app = Arc::new(
        OpenMyBotApplication::new(EmptyChannels)
            .with_ui_preferences(Arc::new(DefaultUiPreferences))
            .with_screen_sessions(Arc::new(ScreenSessionService::new(hub.clone()))),
    );
    let pool =
        DatabasePool::build_unprobed(&DatabaseConfig::new("127.0.0.1", 1, "postgres", "postgres"))
            .expect("unprobed pool");
    let gate = RecoveryReadGate::outside_recovery_domain(&pool, auth.deployment(), auth.tenant());
    let protocol = Arc::new(
        DesktopTauriProtocol::open(&dist, Arc::new(InProcessTransport::new(app)))
            .expect("open protocol")
            .with_recovery_read_gate(gate, &pool, &auth)
            .expect("recovery gate"),
    );

    let unbound_calls = Arc::new(Mutex::new(Vec::<(String, u64)>::new()));
    let recorded = Arc::clone(&unbound_calls);
    let hook: DesktopScreenUnbindHook = Arc::new(move |label, binding_id| {
        recorded
            .lock()
            .unwrap()
            .push((label.to_owned(), binding_id));
    });
    let screen =
        DesktopScreenTransport::bind(Arc::clone(&protocol), hub, "wrokbot", "main", Some(hook))
            .await
            .expect("bind loopback listener");

    let port = screen.port();
    assert_ne!(port, 0);
    let expected_ws_url = format!("ws://127.0.0.1:{port}/api/screen");
    assert_eq!(screen.ws_url(), expected_ws_url);
    let origin = desktop_main_webview_origin("wrokbot").expect("origin");
    assert_eq!(screen.allowed_origin(), origin);

    protocol
        .bind_window("main", auth, Some(Duration::from_secs(60)))
        .expect("bind main");

    // CSP header carries the exact bound loopback port, no wildcard.
    let index_resp = protocol
        .handle(
            "main",
            Request::builder()
                .method(Method::GET)
                .uri("/")
                .body(Vec::new())
                .unwrap(),
        )
        .await;
    assert_eq!(index_resp.status(), StatusCode::OK);
    let csp = index_resp.headers()[CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap();
    assert!(csp.contains(&format!("connect-src 'self' ws://127.0.0.1:{port};")));

    let ticket1 = issue_ticket(&protocol).await;
    assert_eq!(ticket1.ws_url(), Some(expected_ws_url.as_str()));
    let valid_proto1 = format!("{SCREEN_VIEWER_PROTOCOL}, {}", ticket1.ticket_protocol());
    let host_hdr = format!("127.0.0.1:{port}");

    // Negative TCP handshakes: wrong Origin (403), query string (400), wrong Host (403).
    let wrong_origin = connect_ws(
        screen.local_addr(),
        &expected_ws_url,
        &host_hdr,
        Some("https://attacker.example"),
        Some(&valid_proto1),
    )
    .await
    .unwrap_err();
    assert!(matches!(wrong_origin, WsError::Http(resp) if resp.status() == StatusCode::FORBIDDEN));

    let with_query = connect_ws(
        screen.local_addr(),
        &format!("{expected_ws_url}?ticket=leak"),
        &host_hdr,
        Some(&origin),
        Some(&valid_proto1),
    )
    .await
    .unwrap_err();
    assert!(matches!(with_query, WsError::Http(resp) if resp.status() == StatusCode::BAD_REQUEST));

    let wrong_host = connect_ws(
        screen.local_addr(),
        &expected_ws_url,
        &format!("localhost:{port}"),
        Some(&origin),
        Some(&valid_proto1),
    )
    .await
    .unwrap_err();
    assert!(matches!(wrong_host, WsError::Http(resp) if resp.status() == StatusCode::FORBIDDEN));

    // Valid TCP handshake upgrades, selects ONLY base protocol, streams frames, rejects inbound input.
    let (mut ws1, resp1) = connect_ws(
        screen.local_addr(),
        &expected_ws_url,
        &host_hdr,
        Some(&origin),
        Some(&valid_proto1),
    )
    .await
    .expect("upgrade 1");
    assert_eq!(resp1.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(
        resp1
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok()),
        Some(SCREEN_VIEWER_PROTOCOL)
    );
    let frame1 = ws1.next().await.unwrap().unwrap();
    assert!(matches!(frame1, ClientMessage::Binary(b) if &b[..8] == b"OBSCRN01"));
    feed.publish(2, 16.0);
    let frame2 = ws1.next().await.unwrap().unwrap();
    assert!(matches!(frame2, ClientMessage::Binary(b) if &b[..8] == b"OBSCRN01"));

    // Replay of ticket1 fails 404 before 101.
    let replay = connect_ws(
        screen.local_addr(),
        &expected_ws_url,
        &host_hdr,
        Some(&origin),
        Some(&valid_proto1),
    )
    .await
    .unwrap_err();
    assert!(matches!(replay, WsError::Http(resp) if resp.status() == StatusCode::NOT_FOUND));

    // Inbound Text on ws1 closes with 1008 screen_input_not_enabled.
    ws1.send(ClientMessage::Text("nope".into())).await.unwrap();
    let close1 = ws1.next().await.unwrap().unwrap();
    assert!(
        matches!(close1, ClientMessage::Close(Some(ref f)) if f.code == CloseCode::Policy && f.reason == "screen_input_not_enabled")
    );

    // Connect a second live viewer, then unbind main window -> closes 1008 screen_revoked + hook fires.
    let ticket2 = issue_ticket(&protocol).await;
    let valid_proto2 = format!("{SCREEN_VIEWER_PROTOCOL}, {}", ticket2.ticket_protocol());
    let (mut ws2, _) = connect_ws(
        screen.local_addr(),
        &expected_ws_url,
        &host_hdr,
        Some(&origin),
        Some(&valid_proto2),
    )
    .await
    .expect("upgrade 2");
    let _initial2 = ws2.next().await.unwrap().unwrap();

    assert!(protocol.unbind_window("main").unwrap());
    assert_eq!(
        unbound_calls.lock().unwrap().as_slice(),
        &[("main".to_owned(), 1)]
    );
    let close2 = ws2.next().await.unwrap().unwrap();
    assert!(
        matches!(close2, ClientMessage::Close(Some(ref f)) if f.code == CloseCode::Policy && f.reason == "screen_revoked")
    );

    screen.shutdown().await;
    fs::remove_dir_all(dist).unwrap();
}

#[cfg(target_os = "macos")]
mod policy_capability_reread_pg {
    use super::*;
    use openmybot_contracts::policy::{
        ActionPolicyDocument, ActionPolicyMode, ActionPolicyResponse,
    };
    use openmybot_domain::policy::CompiledActionPolicy;
    use openmybot_domain::runtime_capabilities::{
        BindingClaim, BridgeSourceFact, CapabilityId, CapabilityState, ConfigFact, Evidence,
        HostMode, ImplementationSet, LocalConfirmationFact, ModelKeyFact, ModelSourceFacts,
        PermissionFact, PolicyFact, Presence, ProviderFact, ReasonCode, RuntimeCapabilityFacts,
        RuntimeCapabilityRequest, SessionLiveness, SourceFact, WindowBindingClaim,
        project_runtime_capabilities,
    };
    use openmybot_infra::db::fresh;
    use openmybot_infra::db::pool;
    use openmybot_infra::policy::PolicyStore;

    mod harness {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-support/postgres_harness.rs"
        ));
    }

    fn acting_policy_fact(compiled: &CompiledActionPolicy) -> PolicyFact {
        match compiled {
            CompiledActionPolicy::Unconfigured => PolicyFact::Unconfigured,
            CompiledActionPolicy::Configured(rules) => {
                if rules.allow().is_empty() && rules.deny().is_empty() {
                    PolicyFact::Empty
                } else {
                    PolicyFact::Configured
                }
            }
        }
    }

    fn project_browser(compiled: &CompiledActionPolicy) -> (CapabilityState, ReasonCode) {
        let unsupported = Presence::Absent;
        let facts = RuntimeCapabilityFacts {
            implementations: ImplementationSet {
                workspace: Presence::Present {
                    independent_api: Evidence::Present,
                    release_dependency: Evidence::Present,
                },
                agent_tools: unsupported,
                model_custom_v1: unsupported,
                model_selection_v2: unsupported,
                model_sdk_gateway: unsupported,
                model_account_bridge: unsupported,
                browser_control: Presence::Present {
                    independent_api: Evidence::Present,
                    release_dependency: Evidence::Present,
                },
                native_control: unsupported,
                pixel_egress: unsupported,
                local_confirmation: Presence::Absent,
                backup_restore: unsupported,
                dynamic_sso: Presence::Absent,
                device_pairing: unsupported,
            },
            acting_policy: acting_policy_fact(compiled),
            model_key: ModelKeyFact::Present,
            custom_model: ModelSourceFacts {
                key: ModelKeyFact::Unknown,
                provider: ProviderFact::Unknown,
            },
            sdk_model: ModelSourceFacts {
                key: ModelKeyFact::Unknown,
                provider: ProviderFact::Unknown,
            },
            bridge_model: ModelSourceFacts {
                key: ModelKeyFact::Unknown,
                provider: ProviderFact::Unknown,
            },
            custom_model_config: ConfigFact::Missing,
            selection_v2_config: ConfigFact::Missing,
            sdk_gateway_config: ConfigFact::Missing,
            account_bridge_config: ConfigFact::Missing,
            account_bridge_source: BridgeSourceFact::Unknown,
            backup_config: ConfigFact::Missing,
            sso_config: ConfigFact::Missing,
            sso_provider: ProviderFact::Unknown,
            pairing_config: ConfigFact::Missing,
            model_provider: ProviderFact::Available,
            computer_source: SourceFact::Present,
            native_source: SourceFact::Unknown,
            screen_source: SourceFact::Unknown,
            os_capture: PermissionFact::Unknown,
            os_accessibility: PermissionFact::Unknown,
            os_input: PermissionFact::Unknown,
            pixel_model_consent: PermissionFact::Unknown,
            product_permissions: [PermissionFact::Granted; 13],
            local_confirmation: LocalConfirmationFact::Unavailable,
        };
        let binding = BindingClaim::declare(
            ActorId::new("owner-pol-cap"),
            AuthGeneration::new(1),
            HostMode::DesktopLocal,
            SessionLiveness::Active,
            Some(WindowBindingClaim::declare("main", 1).expect("window claim")),
        )
        .expect("binding claim");
        let runtime = std::num::NonZeroU64::new(1).expect("runtime epoch");
        let report = project_runtime_capabilities(RuntimeCapabilityRequest {
            current_runtime: runtime,
            observed_runtime: runtime,
            current_binding: &binding,
            observed_binding: &binding,
            revision: "rev-policy-reread",
            facts: &facts,
        })
        .expect("browser_control projection");
        let status = report.status(CapabilityId::BrowserControl);
        (status.state(), status.reason_code())
    }

    #[tokio::test]
    #[ignore = "requires OPENBOT_TEST_DATABASE_URL PostgreSQL 17.11"]
    async fn saving_policy_over_desktop_route_persists_to_postgres_and_updates_capability_projection()
     {
        let admin = harness::admin_config("desktop_policy_cap_reread");
        harness::with_temp_database(&admin, "deskpolcap", |config| async move {
            let pool = pool::connect(&config.with_max_pool_size(6))
                .await
                .expect("connect pool");
            let mut client = pool.get().await.expect("client");
            fresh::apply(&mut client).await.expect("fresh schema");
            drop(client);

            let dep = DeploymentId::new("dep-pol-cap");
            let ten = TenantId::new("ten-pol-cap");
            let actor = ActorId::new("owner-pol-cap");
            let policy_store = PolicyStore::postgres(pool.clone(), None);
            policy_store.load().await.expect("load policy");

            let dist = temp_dist();
            let app = Arc::new(
                OpenMyBotApplication::new(EmptyChannels).with_policy(policy_store.clone()),
            );
            let protocol = Arc::new(
                DesktopTauriProtocol::open(&dist, Arc::new(InProcessTransport::new(app)))
                    .expect("open protocol"),
            );
            let auth =
                AuthContext::for_test(dep, ten, actor, [Role::Admin], AuthGeneration::new(1), true);
            protocol
                .bind_window("main", auth, Some(Duration::from_secs(60)))
                .expect("bind");

            // Before saving: GET returns null and projection reports policy_unconfigured.
            let get_before = protocol
                .handle(
                    "main",
                    Request::builder()
                        .method(Method::GET)
                        .uri("/api/computers/policy")
                        .body(Vec::new())
                        .unwrap(),
                )
                .await;
            assert_eq!(get_before.status(), StatusCode::OK);
            assert_eq!(
                serde_json::from_slice::<ActionPolicyResponse>(get_before.body()).unwrap(),
                ActionPolicyResponse { policy: None }
            );
            assert_eq!(
                project_browser(&policy_store.compiled()),
                (
                    CapabilityState::Unconfigured,
                    ReasonCode::PolicyUnconfigured
                )
            );

            // Save policy via Desktop PUT /api/computers/policy (matching Server PolicyBody DTO).
            let put_resp = protocol
                .handle(
                    "main",
                    Request::builder()
                        .method(Method::PUT)
                        .uri("/api/computers/policy")
                        .body(
                            br#"{"mode":"enforce","deny":[],"allow":["intent == 'read'"]}"#
                                .to_vec(),
                        )
                        .unwrap(),
                )
                .await;
            assert_eq!(put_resp.status(), StatusCode::OK);
            let saved: ActionPolicyResponse =
                serde_json::from_slice(put_resp.body()).expect("saved response");
            assert_eq!(
                saved.policy,
                Some(ActionPolicyDocument {
                    mode: ActionPolicyMode::Enforce,
                    deny: Vec::new(),
                    allow: vec!["intent == 'read'".to_owned()],
                })
            );

            // Fresh PolicyStore re-reads directly from PG 17.11 and projection transitions to ready.
            let fresh_store = PolicyStore::postgres(pool.clone(), None);
            fresh_store.load().await.expect("reload from postgres");
            assert_eq!(
                project_browser(&fresh_store.compiled()),
                (CapabilityState::Ready, ReasonCode::CurrentChecksAvailable)
            );

            fs::remove_dir_all(dist).unwrap();
            Ok(())
        })
        .await;
    }
}
