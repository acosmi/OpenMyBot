//! Desktop custom-protocol routes for SDK gateway login, connection listing, and local disconnect
//! (`spec revision R490`).

use openmybot_contracts::auth::Role;
use openmybot_contracts::sdk_gateway_login::{
    BeginSdkGatewayLogin, DisconnectSdkGatewayConnection, DisconnectSdkGatewayConnectionBody,
};

use super::{
    API_BODY_MAX_BYTES, AppCommand, AppError, AppReply, DesktopTauriProtocol, Method, Request,
    Response, SensitiveWriteReason, StatusCode, WindowAuthority, empty_response, error_response,
    json_response, json_response_with_status, parse_sensitive_body, percent_decode_segment,
    sensitive_body_error_response,
};

const LOGINS_PATH: &str = "/api/me/sdk-gateway-logins";
const PREWARM_PATH: &str = "/api/me/sdk-gateway-logins/prewarm";
const CONNECTIONS_PATH: &str = "/api/me/sdk-gateway-connections";

pub(super) fn owns_path(path: &str) -> bool {
    path == LOGINS_PATH
        || path.starts_with("/api/me/sdk-gateway-logins/")
        || path == CONNECTIONS_PATH
        || path.starts_with("/api/me/sdk-gateway-connections/")
}

enum MatchedRoute<'a> {
    BeginLogin,
    PrewarmLogin,
    GetLogin { raw_login_id: &'a str },
    CancelLogin { raw_login_id: &'a str },
    ListConnections,
    DisconnectConnection { raw_connection_id: &'a str },
}

fn match_route(path: &str) -> Option<MatchedRoute<'_>> {
    if path == LOGINS_PATH {
        return Some(MatchedRoute::BeginLogin);
    }
    if path == PREWARM_PATH {
        return Some(MatchedRoute::PrewarmLogin);
    }
    if let Some(rest) = path.strip_prefix("/api/me/sdk-gateway-logins/") {
        if let Some(raw_login_id) = rest
            .strip_suffix("/cancel")
            .filter(|id| !id.is_empty() && !id.contains('/'))
        {
            return Some(MatchedRoute::CancelLogin { raw_login_id });
        }
        if !rest.is_empty() && !rest.contains('/') {
            return Some(MatchedRoute::GetLogin { raw_login_id: rest });
        }
        return None;
    }
    if path == CONNECTIONS_PATH {
        return Some(MatchedRoute::ListConnections);
    }
    if let Some(rest) = path.strip_prefix("/api/me/sdk-gateway-connections/") {
        if let Some(raw_connection_id) = rest
            .strip_suffix("/disconnect")
            .filter(|id| !id.is_empty() && !id.contains('/'))
        {
            return Some(MatchedRoute::DisconnectConnection { raw_connection_id });
        }
        return None;
    }
    None
}

impl DesktopTauriProtocol {
    pub(super) async fn sdk_gateway_login(
        &self,
        label: &str,
        mut request: Request<Vec<u8>>,
        authority: WindowAuthority,
    ) -> Response<Vec<u8>> {
        if let Err(error) = self.sdk_gateway_login_binding_current(label, &authority) {
            request.body_mut().fill(0);
            return error_response(error);
        }
        if !(authority.auth.has_role(Role::User) || authority.auth.has_role(Role::Admin)) {
            request.body_mut().fill(0);
            return error_response(AppError::NotVisible);
        }
        let path = request.uri().path().to_owned();
        let Some(route) = match_route(&path) else {
            request.body_mut().fill(0);
            return empty_response(StatusCode::NOT_FOUND);
        };
        let expected_method = match route {
            MatchedRoute::GetLogin { .. } | MatchedRoute::ListConnections => Method::GET,
            MatchedRoute::BeginLogin
            | MatchedRoute::PrewarmLogin
            | MatchedRoute::CancelLogin { .. }
            | MatchedRoute::DisconnectConnection { .. } => Method::POST,
        };
        if request.method() != expected_method {
            request.body_mut().fill(0);
            return empty_response(StatusCode::METHOD_NOT_ALLOWED);
        }
        let write = matches!(
            route,
            MatchedRoute::BeginLogin
                | MatchedRoute::CancelLogin { .. }
                | MatchedRoute::DisconnectConnection { .. }
        );
        // All three mutating POST write routes require fresh native window authority BEFORE body
        // parsing; the two GET polling routes and the stateless prewarm route deliberately do not
        // require freshness (`spec revision R495`).
        if write && !authority.is_fresh() {
            request.body_mut().fill(0);
            return error_response(AppError::SensitiveWriteRefused {
                reason: SensitiveWriteReason::SessionNotFresh,
            });
        }
        if request.uri().query().is_some() {
            request.body_mut().fill(0);
            return error_response(AppError::MalformedPayload { field: "query" });
        }

        let (command, created) = match route {
            MatchedRoute::BeginLogin => {
                let input = match parse_sensitive_body::<BeginSdkGatewayLogin>(
                    &mut request,
                    API_BODY_MAX_BYTES,
                ) {
                    Ok(input) => input,
                    Err(error) => return sensitive_body_error_response(error),
                };
                (AppCommand::BeginSdkGatewayLogin(input), true)
            }
            MatchedRoute::PrewarmLogin => {
                if !request.body().is_empty() {
                    request.body_mut().fill(0);
                    return error_response(AppError::MalformedPayload { field: "body" });
                }
                (AppCommand::PrewarmSdkGatewayLogin, false)
            }
            MatchedRoute::GetLogin { raw_login_id } => {
                if !request.body().is_empty() {
                    request.body_mut().fill(0);
                    return error_response(AppError::MalformedPayload { field: "body" });
                }
                let Some(login_id) = percent_decode_segment(raw_login_id) else {
                    return error_response(AppError::NotVisible);
                };
                (AppCommand::GetSdkGatewayLogin { login_id }, false)
            }
            MatchedRoute::CancelLogin { raw_login_id } => {
                if !request.body().is_empty() {
                    request.body_mut().fill(0);
                    return error_response(AppError::MalformedPayload { field: "body" });
                }
                let Some(login_id) = percent_decode_segment(raw_login_id) else {
                    return error_response(AppError::NotVisible);
                };
                (AppCommand::CancelSdkGatewayLogin { login_id }, false)
            }
            MatchedRoute::ListConnections => {
                if !request.body().is_empty() {
                    request.body_mut().fill(0);
                    return error_response(AppError::MalformedPayload { field: "body" });
                }
                (AppCommand::ListSdkGatewayConnections, false)
            }
            MatchedRoute::DisconnectConnection { raw_connection_id } => {
                let Some(connection_id) = percent_decode_segment(raw_connection_id) else {
                    request.body_mut().fill(0);
                    return error_response(AppError::MalformedPayload {
                        field: "connection_id",
                    });
                };
                let body = match parse_sensitive_body::<DisconnectSdkGatewayConnectionBody>(
                    &mut request,
                    API_BODY_MAX_BYTES,
                ) {
                    Ok(body) => body,
                    Err(error) => return sensitive_body_error_response(error),
                };
                (
                    AppCommand::DisconnectSdkGatewayConnection(DisconnectSdkGatewayConnection {
                        connection_id,
                        expected_revision: body.expected_revision,
                    }),
                    false,
                )
            }
        };

        if let Err(error) = self.sdk_gateway_login_binding_current(label, &authority) {
            return error_response(error);
        }
        let result = self
            .transport
            .execute(authority.auth.clone(), command)
            .await;
        if let Err(error) = self.sdk_gateway_login_binding_current(label, &authority) {
            return if write
                && (result.is_ok()
                    || matches!(
                        result,
                        Err(AppError::ReconciliationRequired { accepted: true })
                    ))
            {
                error_response(AppError::ReconciliationRequired { accepted: true })
            } else {
                error_response(error)
            };
        }

        match result {
            Ok(AppReply::SdkGatewayLogin(login)) if created => {
                json_response_with_status(&login, StatusCode::CREATED)
            }
            Ok(AppReply::SdkGatewayLogin(login)) => json_response(&login),
            Ok(AppReply::SdkGatewayLoginPrewarmed) => empty_response(StatusCode::NO_CONTENT),
            Ok(AppReply::SdkGatewayConnections(list)) => json_response(&list),
            Ok(AppReply::SdkGatewayDisconnected(disconnected)) => json_response(&disconnected),
            Err(error) => error_response(error),
            Ok(_) => error_response(unavailable()),
        }
    }

    fn sdk_gateway_login_binding_current(
        &self,
        label: &str,
        admitted: &WindowAuthority,
    ) -> Result<(), AppError> {
        match self.authority(label) {
            Ok(Some(current))
                if current.binding_id == admitted.binding_id && !admitted.closed.is_cancelled() =>
            {
                Ok(())
            }
            Ok(_) => Err(AppError::Unauthenticated),
            Err(_) => Err(AppError::DependencyUnavailable {
                dependency: "desktop_window_authority",
            }),
        }
    }
}

const fn unavailable() -> AppError {
    AppError::DependencyUnavailable {
        dependency: "sdk_gateway_login",
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;
    use http::header::CACHE_CONTROL;
    use openmybot_application::cursor::ChannelCursor;
    use openmybot_application::sdk_gateway_login::SdkGatewayLoginAdministration;
    use openmybot_application::{
        ApplicationService, ChannelReader, OpenMyBotApplication, PortError,
    };
    use openmybot_contracts::auth::{AuthContext, AuthContextBuilder, AuthGeneration};
    use openmybot_contracts::command::ChannelSummary;
    use openmybot_contracts::ids::{ActorId, DeploymentId, TenantId};
    use openmybot_contracts::sdk_gateway_login::{
        SdkGatewayConnectionList, SdkGatewayConnectionState, SdkGatewayConnectionSummary,
        SdkGatewayDisconnected, SdkGatewayLogin, SdkGatewayLoginState, SdkGatewayVendorRevocation,
    };
    use serde_json::{Value, json};
    use time::OffsetDateTime;

    use super::*;
    use crate::transport::InProcessTransport;

    const SAMPLE_ID: &str = "01234567-89ab-7def-8123-456789abcdef";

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

    struct StubLoginService;

    #[async_trait]
    impl SdkGatewayLoginAdministration for StubLoginService {
        async fn begin_login(
            &self,
            _auth: &AuthContext,
            _input: BeginSdkGatewayLogin,
        ) -> Result<SdkGatewayLogin, AppError> {
            Ok(SdkGatewayLogin {
                login_id: SAMPLE_ID.to_owned(),
                state: SdkGatewayLoginState::Starting,
                expires_at: OffsetDateTime::UNIX_EPOCH,
                connection_id: None,
            })
        }

        async fn prewarm_login(&self, _auth: &AuthContext) -> Result<(), AppError> {
            Ok(())
        }

        async fn get_login(
            &self,
            _auth: &AuthContext,
            login_id: String,
        ) -> Result<SdkGatewayLogin, AppError> {
            Ok(SdkGatewayLogin {
                login_id,
                state: SdkGatewayLoginState::Waiting,
                expires_at: OffsetDateTime::UNIX_EPOCH,
                connection_id: None,
            })
        }

        async fn cancel_login(
            &self,
            _auth: &AuthContext,
            login_id: String,
        ) -> Result<SdkGatewayLogin, AppError> {
            Ok(SdkGatewayLogin {
                login_id,
                state: SdkGatewayLoginState::Cancelled,
                expires_at: OffsetDateTime::UNIX_EPOCH,
                connection_id: None,
            })
        }

        async fn list_connections(
            &self,
            _auth: &AuthContext,
        ) -> Result<SdkGatewayConnectionList, AppError> {
            Ok(SdkGatewayConnectionList {
                connections: vec![SdkGatewayConnectionSummary {
                    connection_id: SAMPLE_ID.to_owned(),
                    revision: 1,
                    name: "Work".to_owned(),
                    state: SdkGatewayConnectionState::Ready,
                    enabled: true,
                    needs_login: false,
                }],
                truncated: false,
            })
        }

        async fn disconnect_connection(
            &self,
            _auth: &AuthContext,
            input: DisconnectSdkGatewayConnection,
        ) -> Result<SdkGatewayDisconnected, AppError> {
            Ok(SdkGatewayDisconnected {
                connection_id: input.connection_id,
                vendor_revocation: SdkGatewayVendorRevocation::NotAttempted,
            })
        }
    }

    fn test_protocol(fresh: Option<Duration>) -> (DesktopTauriProtocol, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "openmybot-sdk-login-route-{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).expect("dist dir");
        std::fs::write(
            dir.join("index.html"),
            "<!doctype html><html lang=\"en\"><head><script type=\"module\" src=\"/openmybot-bootstrap.mjs\"></script></head><body></body></html>",
        )
        .expect("index");
        std::fs::write(dir.join("openmybot-bootstrap.mjs"), "export {};").expect("bootstrap");
        let app: Arc<dyn ApplicationService> = Arc::new(
            OpenMyBotApplication::new(EmptyChannels)
                .with_sdk_gateway_login(Arc::new(StubLoginService)),
        );
        let transport = Arc::new(InProcessTransport::new(app));
        let protocol = DesktopTauriProtocol::open(&dir, transport).expect("open protocol");
        let auth = AuthContextBuilder::from_verified_session(
            DeploymentId::new("dep"),
            TenantId::new("ten"),
            ActorId::new("owner"),
            AuthGeneration::new(1),
            true,
        )
        .with_roles([Role::Admin, Role::User])
        .build();
        protocol
            .bind_window("main", auth, fresh)
            .expect("bind window");
        (protocol, dir)
    }

    #[tokio::test]
    async fn routes_enforce_freshness_methods_status_codes_and_no_store() {
        let (stale_protocol, stale_dir) = test_protocol(None);

        // Stale window: 3 POST write routes return 401 BEFORE JSON parsing (even with invalid JSON).
        for (uri, body) in [
            ("/api/me/sdk-gateway-logins", b"{not-json".to_vec()),
            (
                &format!("/api/me/sdk-gateway-logins/{SAMPLE_ID}/cancel"),
                Vec::new(),
            ),
            (
                &format!("/api/me/sdk-gateway-connections/{SAMPLE_ID}/disconnect"),
                b"{not-json".to_vec(),
            ),
        ] {
            let req = Request::builder()
                .method(Method::POST)
                .uri(uri)
                .body(body)
                .expect("req");
            let resp = stale_protocol.handle("main", req).await;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "uri={uri}");
            let payload: Value = serde_json::from_slice(resp.body()).expect("json");
            assert_eq!(
                payload["code"],
                "identity_sensitive_write_session_not_fresh"
            );
        }

        // Stale window: 2 GET routes and stateless POST prewarm remain allowed without freshness.
        for uri in [
            format!("/api/me/sdk-gateway-logins/{SAMPLE_ID}"),
            "/api/me/sdk-gateway-connections".to_owned(),
        ] {
            let req = Request::builder()
                .method(Method::GET)
                .uri(&uri)
                .body(Vec::new())
                .expect("req");
            let resp = stale_protocol.handle("main", req).await;
            assert_eq!(resp.status(), StatusCode::OK, "uri={uri}");
            assert_eq!(resp.headers()[CACHE_CONTROL], "no-store");
        }
        let stale_prewarm = stale_protocol
            .handle(
                "main",
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/me/sdk-gateway-logins/prewarm")
                    .body(Vec::new())
                    .expect("prewarm req"),
            )
            .await;
        assert_eq!(stale_prewarm.status(), StatusCode::NO_CONTENT);
        assert_eq!(stale_prewarm.headers()[CACHE_CONTROL], "no-store");
        assert!(stale_prewarm.body().is_empty());
        let _ = std::fs::remove_dir_all(stale_dir);

        // Fresh window: all 5 routes succeed with expected status codes and no-store.
        let (fresh_protocol, fresh_dir) = test_protocol(Some(Duration::from_secs(60)));
        let begin_resp = fresh_protocol
            .handle(
                "main",
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/me/sdk-gateway-logins")
                    .body(json!({"name": "Work"}).to_string().into_bytes())
                    .expect("begin req"),
            )
            .await;
        assert_eq!(begin_resp.status(), StatusCode::CREATED);
        assert_eq!(begin_resp.headers()[CACHE_CONTROL], "no-store");
        let begin_json: Value = serde_json::from_slice(begin_resp.body()).expect("begin json");
        assert_eq!(begin_json["state"], "starting");

        let cancel_resp = fresh_protocol
            .handle(
                "main",
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/me/sdk-gateway-logins/{SAMPLE_ID}/cancel"))
                    .body(Vec::new())
                    .expect("cancel req"),
            )
            .await;
        assert_eq!(cancel_resp.status(), StatusCode::OK);
        assert_eq!(cancel_resp.headers()[CACHE_CONTROL], "no-store");

        let disconnect_resp = fresh_protocol
            .handle(
                "main",
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "/api/me/sdk-gateway-connections/{SAMPLE_ID}/disconnect"
                    ))
                    .body(json!({"expectedRevision": 1}).to_string().into_bytes())
                    .expect("disconnect req"),
            )
            .await;
        assert_eq!(disconnect_resp.status(), StatusCode::OK);
        assert_eq!(disconnect_resp.headers()[CACHE_CONTROL], "no-store");
        let disc_json: Value = serde_json::from_slice(disconnect_resp.body()).expect("disc json");
        assert_eq!(disc_json["vendorRevocation"], "not_attempted");

        // Omitted name `{}` and blank spaces `{"name": "   "}` normalize to `"Acosmi"` (201);
        // control characters remain rejected with 400 `name` (`spec revision R494`).
        for body in [
            b"{}".to_vec(),
            json!({"name": "   "}).to_string().into_bytes(),
        ] {
            let defaulted_resp = fresh_protocol
                .handle(
                    "main",
                    Request::builder()
                        .method(Method::POST)
                        .uri("/api/me/sdk-gateway-logins")
                        .body(body)
                        .expect("defaulted begin req"),
                )
                .await;
            assert_eq!(defaulted_resp.status(), StatusCode::CREATED);
            assert_eq!(defaulted_resp.headers()[CACHE_CONTROL], "no-store");
        }
        let bad_name_resp = fresh_protocol
            .handle(
                "main",
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/me/sdk-gateway-logins")
                    .body(json!({"name": "bad\nname"}).to_string().into_bytes())
                    .expect("bad name req"),
            )
            .await;
        assert_eq!(bad_name_resp.status(), StatusCode::BAD_REQUEST);

        // Wrong method on prewarm returns 405; non-empty body or query returns 400.
        let prewarm_get = fresh_protocol
            .handle(
                "main",
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/me/sdk-gateway-logins/prewarm")
                    .body(Vec::new())
                    .expect("prewarm get"),
            )
            .await;
        assert_eq!(prewarm_get.status(), StatusCode::METHOD_NOT_ALLOWED);

        let prewarm_body = fresh_protocol
            .handle(
                "main",
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/me/sdk-gateway-logins/prewarm")
                    .body(b"{}".to_vec())
                    .expect("prewarm body"),
            )
            .await;
        assert_eq!(prewarm_body.status(), StatusCode::BAD_REQUEST);

        let prewarm_query = fresh_protocol
            .handle(
                "main",
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/me/sdk-gateway-logins/prewarm?x=1")
                    .body(Vec::new())
                    .expect("prewarm query"),
            )
            .await;
        assert_eq!(prewarm_query.status(), StatusCode::BAD_REQUEST);

        // Wrong method on disconnect returns 405 (DELETE is NOT accepted for SDK gateway).
        let delete_resp = fresh_protocol
            .handle(
                "main",
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!(
                        "/api/me/sdk-gateway-connections/{SAMPLE_ID}/disconnect"
                    ))
                    .body(Vec::new())
                    .expect("delete req"),
            )
            .await;
        assert_eq!(delete_resp.status(), StatusCode::METHOD_NOT_ALLOWED);

        let _ = std::fs::remove_dir_all(fresh_dir);
    }
}
