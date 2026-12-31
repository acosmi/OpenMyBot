//! Desktop custom-protocol routes for SDK gateway model catalog refresh and listing
//! (`spec revision R489`).

use std::io::{self, Write};

use openmybot_contracts::auth::Role;
use openmybot_contracts::sdk_gateway_model_catalog::{
    GetSdkGatewayQuotaSummary, MAX_SDK_GATEWAY_MODEL_CATALOG_RESPONSE_BYTES,
    MAX_SDK_GATEWAY_QUOTA_SUMMARY_RESPONSE_BYTES, RefreshSdkGatewayModelCatalog,
    RefreshSdkGatewayModelCatalogBody, SdkGatewayModelCatalogPageRequest,
    SetSdkGatewayWindowContinuePreferenceBody, SetSdkGatewayWindowContinuePreferenceRequest,
    valid_sdk_gateway_catalog_cursor, valid_sdk_gateway_uuid,
};

use super::{
    API_BODY_MAX_BYTES, AppCommand, AppError, AppReply, DesktopTauriProtocol, Method, Request,
    Response, StatusCode, WindowAuthority, empty_response, error_response, json_response,
    parse_sensitive_body, percent_decode_segment, response, sensitive_body_error_response,
};

const LIST_PATH: &str = "/api/me/sdk-gateway-model-catalog";

pub(super) fn owns_list_path(path: &str) -> bool {
    path == LIST_PATH || path.starts_with("/api/me/sdk-gateway-model-catalog/")
}

pub(super) fn extract_refresh_connection_id(path: &str) -> Option<&str> {
    path.strip_prefix("/api/me/sdk-gateway-connections/")
        .and_then(|rest| rest.strip_suffix("/model-catalog/refresh"))
        .filter(|id| !id.is_empty() && !id.contains('/'))
}

pub(super) fn extract_quota_summary_connection_id(path: &str) -> Option<&str> {
    path.strip_prefix("/api/me/sdk-gateway-connections/")
        .and_then(|rest| rest.strip_suffix("/quota-summary"))
        .filter(|id| !id.is_empty() && !id.contains('/'))
}

pub(super) fn extract_window_continue_pref_connection_id(path: &str) -> Option<&str> {
    path.strip_prefix("/api/me/sdk-gateway-connections/")
        .and_then(|rest| rest.strip_suffix("/window-continue-pref"))
        .filter(|id| !id.is_empty() && !id.contains('/'))
}

impl DesktopTauriProtocol {
    pub(super) async fn sdk_gateway_model_catalog_list(
        &self,
        label: &str,
        mut request: Request<Vec<u8>>,
        authority: WindowAuthority,
    ) -> Response<Vec<u8>> {
        if let Err(error) = self.sdk_catalog_binding_current(label, &authority) {
            request.body_mut().fill(0);
            return error_response(error);
        }
        if !(authority.auth.has_role(Role::User) || authority.auth.has_role(Role::Admin)) {
            request.body_mut().fill(0);
            return error_response(AppError::NotVisible);
        }
        if request.uri().path() != LIST_PATH {
            request.body_mut().fill(0);
            return empty_response(StatusCode::NOT_FOUND);
        }
        if request.method() != Method::GET {
            request.body_mut().fill(0);
            return empty_response(StatusCode::METHOD_NOT_ALLOWED);
        }
        let input = match parse_raw_query(request.uri().query()) {
            Ok(input) => input,
            Err(error) => {
                request.body_mut().fill(0);
                return error_response(error);
            }
        };
        if !request.body().is_empty() {
            request.body_mut().fill(0);
            return error_response(AppError::MalformedPayload { field: "body" });
        }
        if let Err(error) = self.sdk_catalog_binding_current(label, &authority) {
            return error_response(error);
        }
        let result = self
            .transport
            .execute(
                authority.auth.clone(),
                AppCommand::ListSdkGatewayModelCatalog(input),
            )
            .await;
        if let Err(error) = self.sdk_catalog_binding_current(label, &authority) {
            return error_response(error);
        }
        match result {
            Ok(AppReply::SdkGatewayModelCatalog(page)) => {
                let mut encoded = Vec::new();
                if serde_json::to_writer(
                    BoundedWriter::new(&mut encoded, MAX_SDK_GATEWAY_MODEL_CATALOG_RESPONSE_BYTES),
                    &page,
                )
                .is_err()
                {
                    return error_response(unavailable());
                }
                response(StatusCode::OK, "application/json", encoded, true)
            }
            Err(error) => error_response(error),
            Ok(_) => error_response(unavailable()),
        }
    }

    pub(super) async fn sdk_gateway_model_catalog_refresh(
        &self,
        label: &str,
        mut request: Request<Vec<u8>>,
        authority: WindowAuthority,
        raw_connection_id: &str,
    ) -> Response<Vec<u8>> {
        if let Err(error) = self.sdk_catalog_binding_current(label, &authority) {
            request.body_mut().fill(0);
            return error_response(error);
        }
        if !(authority.auth.has_role(Role::User) || authority.auth.has_role(Role::Admin)) {
            request.body_mut().fill(0);
            return error_response(AppError::NotVisible);
        }
        if request.method() != Method::POST {
            request.body_mut().fill(0);
            return empty_response(StatusCode::METHOD_NOT_ALLOWED);
        }
        if request.uri().query().is_some() {
            request.body_mut().fill(0);
            return error_response(AppError::MalformedPayload { field: "query" });
        }
        let Some(connection_id) = percent_decode_segment(raw_connection_id) else {
            request.body_mut().fill(0);
            return error_response(AppError::MalformedPayload {
                field: "connection_id",
            });
        };
        let body = match parse_sensitive_body::<RefreshSdkGatewayModelCatalogBody>(
            &mut request,
            API_BODY_MAX_BYTES,
        ) {
            Ok(body) => body,
            Err(error) => return sensitive_body_error_response(error),
        };
        if let Err(error) = self.sdk_catalog_binding_current(label, &authority) {
            return error_response(error);
        }
        let result = self
            .transport
            .execute(
                authority.auth.clone(),
                AppCommand::RefreshSdkGatewayModelCatalog(RefreshSdkGatewayModelCatalog {
                    connection_id,
                    expected_connection_revision: body.expected_connection_revision,
                }),
            )
            .await;
        if let Err(error) = self.sdk_catalog_binding_current(label, &authority) {
            return if result.is_ok()
                || matches!(
                    result,
                    Err(AppError::ReconciliationRequired { accepted: true })
                ) {
                error_response(AppError::ReconciliationRequired { accepted: true })
            } else {
                error_response(error)
            };
        }
        match result {
            Ok(AppReply::SdkGatewayModelCatalogRefresh(receipt)) => json_response(&receipt),
            Err(error) => error_response(error),
            Ok(_) => error_response(unavailable()),
        }
    }

    pub(super) async fn sdk_gateway_quota_summary(
        &self,
        label: &str,
        mut request: Request<Vec<u8>>,
        authority: WindowAuthority,
        raw_connection_id: &str,
    ) -> Response<Vec<u8>> {
        if let Err(error) = self.sdk_catalog_binding_current(label, &authority) {
            request.body_mut().fill(0);
            return error_response(error);
        }
        if !(authority.auth.has_role(Role::User) || authority.auth.has_role(Role::Admin)) {
            request.body_mut().fill(0);
            return error_response(AppError::NotVisible);
        }
        if request.method() != Method::GET {
            request.body_mut().fill(0);
            return empty_response(StatusCode::METHOD_NOT_ALLOWED);
        }
        if request.uri().query().is_some() {
            request.body_mut().fill(0);
            return error_response(AppError::MalformedPayload { field: "query" });
        }
        if !request.body().is_empty() {
            request.body_mut().fill(0);
            return error_response(AppError::MalformedPayload { field: "body" });
        }
        let Some(connection_id) = percent_decode_segment(raw_connection_id)
            .filter(|decoded| valid_sdk_gateway_uuid(decoded))
        else {
            request.body_mut().fill(0);
            return error_response(AppError::MalformedPayload {
                field: "connection_id",
            });
        };
        if let Err(error) = self.sdk_catalog_binding_current(label, &authority) {
            return error_response(error);
        }
        let result = self
            .transport
            .execute(
                authority.auth.clone(),
                AppCommand::GetSdkGatewayQuotaSummary(GetSdkGatewayQuotaSummary { connection_id }),
            )
            .await;
        if let Err(error) = self.sdk_catalog_binding_current(label, &authority) {
            return error_response(error);
        }
        match result {
            Ok(AppReply::SdkGatewayQuotaSummary(summary)) => {
                let mut encoded = Vec::new();
                if serde_json::to_writer(
                    BoundedWriter::new(&mut encoded, MAX_SDK_GATEWAY_QUOTA_SUMMARY_RESPONSE_BYTES),
                    &summary,
                )
                .is_err()
                {
                    return error_response(unavailable());
                }
                response(StatusCode::OK, "application/json", encoded, true)
            }
            Err(error) => error_response(error),
            Ok(_) => error_response(unavailable()),
        }
    }

    pub(super) async fn sdk_gateway_window_continue_pref(
        &self,
        label: &str,
        mut request: Request<Vec<u8>>,
        authority: WindowAuthority,
        raw_connection_id: &str,
    ) -> Response<Vec<u8>> {
        if let Err(error) = self.sdk_catalog_binding_current(label, &authority) {
            request.body_mut().fill(0);
            return error_response(error);
        }
        if !(authority.auth.has_role(Role::User) || authority.auth.has_role(Role::Admin)) {
            request.body_mut().fill(0);
            return error_response(AppError::NotVisible);
        }
        if request.method() != Method::POST {
            request.body_mut().fill(0);
            return empty_response(StatusCode::METHOD_NOT_ALLOWED);
        }
        if request.uri().query().is_some() {
            request.body_mut().fill(0);
            return error_response(AppError::MalformedPayload { field: "query" });
        }
        let Some(connection_id) = percent_decode_segment(raw_connection_id)
            .filter(|decoded| valid_sdk_gateway_uuid(decoded))
        else {
            request.body_mut().fill(0);
            return error_response(AppError::MalformedPayload {
                field: "connection_id",
            });
        };
        let body = match parse_sensitive_body::<SetSdkGatewayWindowContinuePreferenceBody>(
            &mut request,
            API_BODY_MAX_BYTES,
        ) {
            Ok(body) => body,
            Err(error) => return sensitive_body_error_response(error),
        };
        if let Err(error) = self.sdk_catalog_binding_current(label, &authority) {
            return error_response(error);
        }
        let result = self
            .transport
            .execute(
                authority.auth.clone(),
                AppCommand::SetSdkGatewayWindowContinuePreference(
                    SetSdkGatewayWindowContinuePreferenceRequest {
                        connection_id,
                        enabled: body.enabled,
                    },
                ),
            )
            .await;
        if let Err(error) = self.sdk_catalog_binding_current(label, &authority) {
            return if result.is_ok()
                || matches!(
                    result,
                    Err(AppError::ReconciliationRequired { accepted: true })
                ) {
                error_response(AppError::ReconciliationRequired { accepted: true })
            } else {
                error_response(error)
            };
        }
        match result {
            Ok(AppReply::SdkGatewayWindowContinuePreference(reply)) => json_response(&reply),
            Err(error) => error_response(error),
            Ok(_) => error_response(unavailable()),
        }
    }

    fn sdk_catalog_binding_current(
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

fn parse_raw_query(query: Option<&str>) -> Result<SdkGatewayModelCatalogPageRequest, AppError> {
    let cursor = match query {
        None | Some("") => None,
        Some(raw) => {
            let Some(hex) = raw.strip_prefix("cursor=") else {
                return Err(AppError::MalformedPayload { field: "query" });
            };
            if !valid_sdk_gateway_catalog_cursor(hex) {
                return Err(AppError::MalformedPayload { field: "query" });
            }
            Some(hex.to_owned())
        }
    };
    Ok(SdkGatewayModelCatalogPageRequest { cursor })
}

struct BoundedWriter<'a> {
    buf: &'a mut Vec<u8>,
    limit: usize,
}

impl<'a> BoundedWriter<'a> {
    fn new(buf: &'a mut Vec<u8>, limit: usize) -> Self {
        Self { buf, limit }
    }
}

impl Write for BoundedWriter<'_> {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.len() > self.limit.saturating_sub(self.buf.len()) {
            return Err(io::Error::other(
                "sdk_gateway_model_catalog_response_too_large",
            ));
        }
        self.buf.extend_from_slice(input);
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

const fn unavailable() -> AppError {
    AppError::DependencyUnavailable {
        dependency: "sdk_gateway_model_catalog",
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;
    use http::header::CACHE_CONTROL;
    use openmybot_application::cursor::ChannelCursor;
    use openmybot_application::sdk_gateway_model_catalog::{
        SdkGatewayModelCatalog, SdkGatewayModelCatalogError,
    };
    use openmybot_application::{
        ApplicationService, ChannelReader, OpenMyBotApplication, PortError,
    };
    use openmybot_contracts::auth::{AuthContext, AuthContextBuilder, AuthGeneration};
    use openmybot_contracts::command::ChannelSummary;
    use openmybot_contracts::ids::{ActorId, DeploymentId, TenantId};
    use openmybot_contracts::model_connections::ModelConnectionSource;
    use openmybot_contracts::sdk_gateway_model_catalog::{
        GetSdkGatewayQuotaSummary, MAX_SDK_GATEWAY_QUOTA_SUMMARY_RESPONSE_BYTES,
        SDK_GATEWAY_MODEL_CATALOG_PAGE_SIZE, SdkGatewayFreePool, SdkGatewayModelCatalogEntry,
        SdkGatewayModelCatalogPage, SdkGatewayModelCatalogRefresh, SdkGatewayModelProtocol,
        SdkGatewayQuotaSummaryResponse, SdkGatewaySubscriptionPool, SdkGatewayWindowLimit,
        encode_sdk_gateway_catalog_cursor,
    };
    use serde_json::{Value, json};

    use super::*;

    const CONN: &str = "01234567-89ab-4def-8123-456789abcdef";

    struct EmptyChannels;

    #[async_trait]
    impl ChannelReader for EmptyChannels {
        async fn list_visible_channels(
            &self,
            _: &ActorId,
            _: u32,
            _: Option<ChannelCursor>,
        ) -> Result<Vec<ChannelSummary>, PortError> {
            panic!("sdk gateway model catalog routes must not reach the channel port")
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum RecordedCall {
        Refresh {
            actor: String,
            input: RefreshSdkGatewayModelCatalog,
        },
        List {
            actor: String,
            request: SdkGatewayModelCatalogPageRequest,
        },
        QuotaSummary {
            actor: String,
            input: GetSdkGatewayQuotaSummary,
        },
        WindowContinuePref {
            actor: String,
            input: SetSdkGatewayWindowContinuePreferenceRequest,
        },
    }

    #[derive(Default)]
    struct StubCatalogState {
        calls: Mutex<Vec<RecordedCall>>,
        refresh_reply:
            Mutex<Option<Result<SdkGatewayModelCatalogRefresh, SdkGatewayModelCatalogError>>>,
        list_reply: Mutex<Option<Result<SdkGatewayModelCatalogPage, SdkGatewayModelCatalogError>>>,
        quota_reply:
            Mutex<Option<Result<SdkGatewayQuotaSummaryResponse, SdkGatewayModelCatalogError>>>,
        window_continue_pref_reply: Mutex<
            Option<
                Result<
                    openmybot_contracts::sdk_gateway_model_catalog::SdkGatewayWindowContinuePreferenceResponse,
                    SdkGatewayModelCatalogError,
                >,
            >,
        >,
    }

    #[derive(Clone, Default)]
    struct StubCatalog(Arc<StubCatalogState>);

    #[async_trait]
    impl SdkGatewayModelCatalog for StubCatalog {
        async fn refresh(
            &self,
            auth: &AuthContext,
            input: &RefreshSdkGatewayModelCatalog,
        ) -> Result<SdkGatewayModelCatalogRefresh, SdkGatewayModelCatalogError> {
            self.0.calls.lock().unwrap().push(RecordedCall::Refresh {
                actor: auth.actor().as_str().to_owned(),
                input: input.clone(),
            });
            self.0
                .refresh_reply
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| {
                    Ok(SdkGatewayModelCatalogRefresh {
                        connection_id: CONN.to_owned(),
                        connection_revision: input.expected_connection_revision,
                        total: 2,
                        added: 2,
                        changed: 0,
                        retired: 0,
                        rejected: 1,
                    })
                })
        }

        async fn list(
            &self,
            auth: &AuthContext,
            request: &SdkGatewayModelCatalogPageRequest,
        ) -> Result<SdkGatewayModelCatalogPage, SdkGatewayModelCatalogError> {
            self.0.calls.lock().unwrap().push(RecordedCall::List {
                actor: auth.actor().as_str().to_owned(),
                request: request.clone(),
            });
            self.0
                .list_reply
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| {
                    Ok(SdkGatewayModelCatalogPage {
                        models: vec![SdkGatewayModelCatalogEntry {
                            source: ModelConnectionSource::SdkGateway,
                            connection_id: CONN.to_owned(),
                            connection_revision: 1,
                            model_id: format!("sdk_gateway:{CONN}:claude-sonnet-4"),
                            catalog_revision: 1,
                            name: "Claude Sonnet 4".to_owned(),
                            protocol: SdkGatewayModelProtocol::AnthropicMessages,
                            model: "claude-sonnet-4".to_owned(),
                            image_input: None,
                            enabled: true,
                            free_pool_eligible: Some(true),
                            supported_thinking_efforts: None,
                            default_thinking_effort: None,
                            vendor_brand: None,
                        }],
                        next_cursor: None,
                    })
                })
        }

        async fn get_quota_summary(
            &self,
            auth: &AuthContext,
            input: &GetSdkGatewayQuotaSummary,
        ) -> Result<SdkGatewayQuotaSummaryResponse, SdkGatewayModelCatalogError> {
            self.0
                .calls
                .lock()
                .unwrap()
                .push(RecordedCall::QuotaSummary {
                    actor: auth.actor().as_str().to_owned(),
                    input: input.clone(),
                });
            self.0
                .quota_reply
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| {
                    Ok(SdkGatewayQuotaSummaryResponse {
                        schema_version: 1,
                        connection_id: CONN.to_owned(),
                        free_total_etu: 500,
                        credit_unit: Some("OFFICIAL_CNY".to_owned()),
                        subscription_pool: Some(SdkGatewaySubscriptionPool {
                            quota: 100_000,
                            used: 25_000,
                            remaining: 75_000,
                            expires_at: None,
                            unit: "MICRO_CREDIT".to_owned(),
                            booster_remaining: None,
                            booster_count: None,
                            booster_next_expires_at: None,
                        }),
                        free_pool: Some(SdkGatewayFreePool {
                            quota: 50_000,
                            used: 10_000,
                            remaining: 40_000,
                            expires_at: None,
                            unit: "MICRO_CREDIT".to_owned(),
                            eligible_models: vec!["claude-sonnet-4".to_owned()],
                        }),
                        window_limits: Some(vec![SdkGatewayWindowLimit {
                            kind: "FIVE_HOUR".to_owned(),
                            limit_credits: 20_000,
                            used_credits: 5_000,
                            reset_at: None,
                            overridable: Some(true),
                            five_hour_soft_continuing: Some(false),
                            inflight_held_credits: Some(0),
                        }]),
                        window_five_hour_continue_enabled: Some(true),
                    })
                })
        }

        async fn set_window_continue_preference(
            &self,
            auth: &AuthContext,
            input: &SetSdkGatewayWindowContinuePreferenceRequest,
        ) -> Result<
            openmybot_contracts::sdk_gateway_model_catalog::SdkGatewayWindowContinuePreferenceResponse,
            SdkGatewayModelCatalogError,
        >{
            self.0
                .calls
                .lock()
                .unwrap()
                .push(RecordedCall::WindowContinuePref {
                    actor: auth.actor().as_str().to_owned(),
                    input: input.clone(),
                });
            self.0
                .window_continue_pref_reply
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| {
                    Ok(
                        openmybot_contracts::sdk_gateway_model_catalog::SdkGatewayWindowContinuePreferenceResponse {
                            connection_id: CONN.to_owned(),
                            enabled: input.enabled,
                        },
                    )
                })
        }
    }

    struct HostFixture {
        protocol: Arc<DesktopTauriProtocol>,
        catalog: StubCatalog,
        root: PathBuf,
    }

    impl HostFixture {
        fn new(fresh: Option<Duration>) -> Self {
            let catalog = StubCatalog::default();
            let app: Arc<dyn ApplicationService> = Arc::new(
                OpenMyBotApplication::new(EmptyChannels)
                    .with_sdk_gateway_model_catalog(Arc::new(catalog.clone())),
            );
            let root = std::env::temp_dir()
                .join(format!("wrok-sdk-catalog-framing-{}", uuid::Uuid::now_v7()));
            std::fs::create_dir(&root).unwrap();
            std::fs::write(
                root.join("index.html"),
                "<!doctype html><html lang=\"en\"><head><script type=\"module\" src=\"/openmybot-bootstrap.mjs\"></script></head><body></body></html>",
            )
            .unwrap();
            std::fs::write(root.join("openmybot-bootstrap.mjs"), "export {};").unwrap();
            let protocol = Arc::new(
                DesktopTauriProtocol::open(&root, Arc::new(crate::InProcessTransport::new(app)))
                    .unwrap(),
            );
            protocol
                .bind_window(
                    "main",
                    AuthContextBuilder::from_verified_session(
                        DeploymentId::new("desktop-dep"),
                        TenantId::new("desktop-ten"),
                        ActorId::new("owner"),
                        AuthGeneration::new(3),
                        false,
                    )
                    .with_roles([Role::User])
                    .build(),
                    fresh,
                )
                .unwrap();
            Self {
                protocol,
                catalog,
                root,
            }
        }

        async fn send(&self, method: Method, uri: &str, body: Vec<u8>) -> Response<Vec<u8>> {
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .body(body)
                .unwrap();
            self.protocol.handle("main", req).await
        }
    }

    impl Drop for HostFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[tokio::test]
    async fn desktop_sdk_catalog_routes_enforce_methods_raw_query_no_store_non_fresh_refresh_and_256k_cap()
     {
        // Non-fresh window (`fresh = None`) MUST still succeed on refresh (auto-refresh in UI does not require fresh re-auth).
        let fixture = HostFixture::new(None);

        // Unbound window -> 401
        let unauth_req = Request::builder()
            .method(Method::GET)
            .uri(LIST_PATH)
            .body(Vec::new())
            .unwrap();
        assert_eq!(
            fixture
                .protocol
                .handle("unbound", unauth_req)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let unauth_quota_req = Request::builder()
            .method(Method::GET)
            .uri(format!(
                "/api/me/sdk-gateway-connections/{CONN}/quota-summary"
            ))
            .body(Vec::new())
            .unwrap();
        assert_eq!(
            fixture
                .protocol
                .handle("unbound", unauth_quota_req)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );

        // Refresh POST succeeds with 200 + Cache-Control: no-store
        let refresh_uri = format!("/api/me/sdk-gateway-connections/{CONN}/model-catalog/refresh");
        let res = fixture
            .send(
                Method::POST,
                &refresh_uri,
                serde_json::to_vec(&json!({"expectedConnectionRevision": 2})).unwrap(),
            )
            .await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers()
                .get(CACHE_CONTROL)
                .and_then(|h| h.to_str().ok()),
            Some("no-store")
        );
        let refresh_json: Value = serde_json::from_slice(res.body()).unwrap();
        assert_eq!(refresh_json["connectionId"], CONN);
        assert_eq!(refresh_json["connectionRevision"], 2);
        assert_eq!(refresh_json["total"], 2);

        // Refresh method/query/body/route-isolation boundaries
        assert_eq!(
            fixture
                .send(Method::GET, &refresh_uri, Vec::new())
                .await
                .status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            fixture
                .send(Method::HEAD, &refresh_uri, Vec::new())
                .await
                .status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            fixture
                .send(
                    Method::POST,
                    &format!("{refresh_uri}?extra=1"),
                    serde_json::to_vec(&json!({"expectedConnectionRevision": 1})).unwrap(),
                )
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            fixture
                .send(
                    Method::POST,
                    &refresh_uri,
                    serde_json::to_vec(&json!({"expectedConnectionRevision": 0})).unwrap(),
                )
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            fixture
                .send(
                    Method::POST,
                    &refresh_uri,
                    serde_json::to_vec(&json!({"expectedConnectionRevision": 1, "extra": 1}))
                        .unwrap(),
                )
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            fixture
                .send(
                    Method::POST,
                    &refresh_uri,
                    vec![b' '; API_BODY_MAX_BYTES + 1]
                )
                .await
                .status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        // Unknown sibling `/api/me/sdk-gateway-connections/{id}/unknown` path stays 404.
        assert_eq!(
            fixture
                .send(
                    Method::GET,
                    &format!("/api/me/sdk-gateway-connections/{CONN}/unknown"),
                    Vec::new(),
                )
                .await
                .status(),
            StatusCode::NOT_FOUND
        );

        // Quota summary GET succeeds with 200 + Cache-Control: no-store and enforces closed framing.
        let quota_uri = format!("/api/me/sdk-gateway-connections/{CONN}/quota-summary");
        let quota_res = fixture.send(Method::GET, &quota_uri, Vec::new()).await;
        assert_eq!(quota_res.status(), StatusCode::OK);
        assert_eq!(
            quota_res
                .headers()
                .get(CACHE_CONTROL)
                .and_then(|h| h.to_str().ok()),
            Some("no-store")
        );
        let quota_json: Value = serde_json::from_slice(quota_res.body()).unwrap();
        assert_eq!(quota_json["schemaVersion"], 1);
        assert_eq!(quota_json["connectionId"], CONN);
        assert_eq!(quota_json["freeTotalEtu"], 500);
        assert_eq!(quota_json["creditUnit"], "OFFICIAL_CNY");
        assert!(quota_json.get("paidTotalEtu").is_none());
        assert!(quota_json.get("freeBuckets").is_none());
        assert_eq!(
            fixture
                .send(Method::HEAD, &quota_uri, Vec::new())
                .await
                .status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            fixture
                .send(Method::POST, &quota_uri, Vec::new())
                .await
                .status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            fixture
                .send(Method::GET, &format!("{quota_uri}?extra=1"), Vec::new())
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            fixture
                .send(Method::GET, &quota_uri, b"{}".to_vec())
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            fixture
                .send(
                    Method::GET,
                    "/api/me/sdk-gateway-connections/not-a-uuid/quota-summary",
                    Vec::new(),
                )
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );

        // List GET: HEAD -> 405, non-empty body -> 400, subpath -> 404
        assert_eq!(
            fixture
                .send(Method::HEAD, LIST_PATH, Vec::new())
                .await
                .status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            fixture
                .send(Method::POST, LIST_PATH, Vec::new())
                .await
                .status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
        assert_eq!(
            fixture
                .send(Method::GET, LIST_PATH, b"{}".to_vec())
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            fixture
                .send(
                    Method::GET,
                    "/api/me/sdk-gateway-model-catalog/extra",
                    Vec::new()
                )
                .await
                .status(),
            StatusCode::NOT_FOUND
        );

        // Three invalid raw query shapes -> 400 malformed_payload (zero port calls!)
        let valid_cursor =
            encode_sdk_gateway_catalog_cursor(&format!("sdk_gateway:{CONN}:claude-sonnet-4"));
        let calls_before = fixture.catalog.0.calls.lock().unwrap().len();
        for bad_query in [
            // (1) Unknown/extra query parameter or percent-encoded `=`
            format!("{LIST_PATH}?limit=10"),
            format!("{LIST_PATH}?cursor={valid_cursor}&limit=10"),
            format!("{LIST_PATH}?cursor%3D{valid_cursor}"),
            // (2) Odd-length / uppercase / non-hex / >1024 hex cursor
            format!("{LIST_PATH}?cursor=abc"),
            format!("{LIST_PATH}?cursor={}", valid_cursor.to_ascii_uppercase()),
            format!("{LIST_PATH}?cursor={}", "61".repeat(513)),
            // (3) Valid lowercase hex decoding to non-SDK model_id shape
            format!(
                "{LIST_PATH}?cursor={}",
                encode_sdk_gateway_catalog_cursor(&format!("custom:{CONN}"))
            ),
        ] {
            let bad_res = fixture.send(Method::GET, &bad_query, Vec::new()).await;
            assert_eq!(bad_res.status(), StatusCode::BAD_REQUEST, "{bad_query}");
            let body: Value = serde_json::from_slice(bad_res.body()).unwrap();
            assert_eq!(body["code"], "malformed_payload", "{bad_query}");
        }
        assert_eq!(fixture.catalog.0.calls.lock().unwrap().len(), calls_before);

        // Valid empty query and valid hex cursor query -> 200 + no-store
        let ok_res = fixture.send(Method::GET, LIST_PATH, Vec::new()).await;
        assert_eq!(ok_res.status(), StatusCode::OK);
        assert_eq!(
            ok_res
                .headers()
                .get(CACHE_CONTROL)
                .and_then(|h| h.to_str().ok()),
            Some("no-store")
        );
        let ok_cursor_res = fixture
            .send(
                Method::GET,
                &format!("{LIST_PATH}?cursor={valid_cursor}"),
                Vec::new(),
            )
            .await;
        assert_eq!(ok_cursor_res.status(), StatusCode::OK);

        // Worst-case 100-item valid page with JSON-escaped characters fits within the 256 KiB cap,
        // and BoundedWriter enforces the exact MAX_SDK_GATEWAY_MODEL_CATALOG_RESPONSE_BYTES ceiling.
        let heavy_name = "\"".repeat(200);
        let models: Vec<_> = (0..SDK_GATEWAY_MODEL_CATALOG_PAGE_SIZE)
            .map(|idx| {
                let model = format!("m{idx:03}-{}", "\\".repeat(458));
                SdkGatewayModelCatalogEntry {
                    source: ModelConnectionSource::SdkGateway,
                    connection_id: CONN.to_owned(),
                    connection_revision: 1,
                    model_id: format!("sdk_gateway:{CONN}:{model}"),
                    catalog_revision: 1,
                    name: heavy_name.clone(),
                    protocol: SdkGatewayModelProtocol::OpenaiChatCompletions,
                    model,
                    image_input: Some(true),
                    enabled: true,
                    free_pool_eligible: Some(false),
                    supported_thinking_efforts: None,
                    default_thinking_effort: None,
                    vendor_brand: None,
                }
            })
            .collect();
        let next_cursor = Some(encode_sdk_gateway_catalog_cursor(
            &models.last().unwrap().model_id,
        ));
        let max_valid_page = SdkGatewayModelCatalogPage {
            models,
            next_cursor,
        };
        assert!(max_valid_page.is_valid());
        *fixture.catalog.0.list_reply.lock().unwrap() = Some(Ok(max_valid_page));
        let max_res = fixture.send(Method::GET, LIST_PATH, Vec::new()).await;
        assert_eq!(max_res.status(), StatusCode::OK);
        assert!(max_res.body().len() <= MAX_SDK_GATEWAY_MODEL_CATALOG_RESPONSE_BYTES);

        let mut capped = vec![0; MAX_SDK_GATEWAY_MODEL_CATALOG_RESPONSE_BYTES - 1];
        assert!(
            BoundedWriter::new(&mut capped, MAX_SDK_GATEWAY_MODEL_CATALOG_RESPONSE_BYTES)
                .write_all(b"xy")
                .is_err()
        );
        assert_eq!(
            capped.len(),
            MAX_SDK_GATEWAY_MODEL_CATALOG_RESPONSE_BYTES - 1
        );
        assert!(
            BoundedWriter::new(&mut capped, MAX_SDK_GATEWAY_MODEL_CATALOG_RESPONSE_BYTES)
                .write_all(b"x")
                .is_ok()
        );
        assert_eq!(capped.len(), MAX_SDK_GATEWAY_MODEL_CATALOG_RESPONSE_BYTES);

        let mut quota_capped = vec![0; MAX_SDK_GATEWAY_QUOTA_SUMMARY_RESPONSE_BYTES - 1];
        assert!(
            BoundedWriter::new(
                &mut quota_capped,
                MAX_SDK_GATEWAY_QUOTA_SUMMARY_RESPONSE_BYTES
            )
            .write_all(b"xy")
            .is_err()
        );
        assert!(
            BoundedWriter::new(
                &mut quota_capped,
                MAX_SDK_GATEWAY_QUOTA_SUMMARY_RESPONSE_BYTES
            )
            .write_all(b"x")
            .is_ok()
        );
        assert_eq!(
            quota_capped.len(),
            MAX_SDK_GATEWAY_QUOTA_SUMMARY_RESPONSE_BYTES
        );
    }

    #[tokio::test]
    async fn window_continue_pref_route_enforces_post_uuid_body_and_no_fresh_requirement() {
        let fixture = HostFixture::new(None);
        let path = format!("/api/me/sdk-gateway-connections/{CONN}/window-continue-pref");

        // GET -> 405
        let res_get = fixture.send(Method::GET, &path, Vec::new()).await;
        assert_eq!(res_get.status(), StatusCode::METHOD_NOT_ALLOWED);

        // Query string rejected -> 400
        let res_query = fixture
            .send(
                Method::POST,
                &format!("{path}?foo=1"),
                br#"{"enabled":false}"#.to_vec(),
            )
            .await;
        assert_eq!(res_query.status(), StatusCode::BAD_REQUEST);

        // Invalid UUID rejected -> 400
        let res_uuid = fixture
            .send(
                Method::POST,
                "/api/me/sdk-gateway-connections/not-a-uuid/window-continue-pref",
                br#"{"enabled":false}"#.to_vec(),
            )
            .await;
        assert_eq!(res_uuid.status(), StatusCode::BAD_REQUEST);

        // Extra field rejected -> 400
        let res_extra = fixture
            .send(
                Method::POST,
                &path,
                br#"{"enabled":false,"source":"evil"}"#.to_vec(),
            )
            .await;
        assert_eq!(res_extra.status(), StatusCode::BAD_REQUEST);

        // Valid POST works without requiring is_fresh()
        let res_ok = fixture
            .send(Method::POST, &path, br#"{"enabled":false}"#.to_vec())
            .await;
        assert_eq!(res_ok.status(), StatusCode::OK);
        let decoded: openmybot_contracts::sdk_gateway_model_catalog::SdkGatewayWindowContinuePreferenceResponse =
            serde_json::from_slice(res_ok.body()).unwrap();
        assert_eq!(decoded.connection_id, CONN);
        assert!(!decoded.enabled);
    }
}
