//! Desktop custom-protocol routes and macOS system browser opener for built-in Account Bridge
//! administration and persisted model catalog queries (`spec revision R486`).

use std::io::{self, Write};

use async_trait::async_trait;
use openmybot_application::account_bridge::{
    AccountBridgeBrowserOpenError, AccountBridgeBrowserOpener, validate_account_bridge_https_url,
};
use openmybot_contracts::account_bridge::{
    AccountBridgeModelCatalogPageRequest, BeginAccountBridgeLogin,
    DisconnectAccountBridgeConnection, DisconnectAccountBridgeConnectionBody,
    GetAccountBridgeUsageSummary, MAX_ACCOUNT_BRIDGE_MODEL_CATALOG_RESPONSE_BYTES,
    MAX_ACCOUNT_BRIDGE_USAGE_SUMMARY_RESPONSE_BYTES, RefreshAccountBridgeModelCatalog,
    RefreshAccountBridgeModelCatalogBody, valid_account_bridge_catalog_cursor,
};
use openmybot_contracts::auth::Role;

use super::{
    API_BODY_MAX_BYTES, AppCommand, AppError, AppReply, DesktopTauriProtocol, Method, Request,
    Response, SensitiveWriteReason, StatusCode, WindowAuthority, empty_response, error_response,
    json_response, json_response_with_status, parse_sensitive_body, percent_decode_segment,
    response, sensitive_body_error_response,
};

const CONNECTIONS_PATH: &str = "/api/me/account-bridge-connections";
const LOGINS_PATH: &str = "/api/me/account-bridge-logins";
const CATALOG_PATH: &str = "/api/me/account-bridge-model-catalog";

/// Native host browser opener using `/usr/bin/open` directly without a shell and with a 5-second
/// wait ceiling on macOS; fail-closed on unsupported targets.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemBrowserOpener;

#[async_trait]
impl AccountBridgeBrowserOpener for SystemBrowserOpener {
    async fn open_https_url(&self, https_url: &str) -> Result<(), AccountBridgeBrowserOpenError> {
        if !validate_account_bridge_https_url(https_url) {
            return Err(AccountBridgeBrowserOpenError::Unavailable);
        }
        crate::system_browser::open_https_url_in_system_browser_sync(
            https_url,
            crate::system_browser::SYSTEM_BROWSER_OPEN_TIMEOUT,
        )
        .map_err(|_| AccountBridgeBrowserOpenError::Unavailable)
    }
}

pub(super) fn owns_path(path: &str) -> bool {
    path == CONNECTIONS_PATH
        || path.starts_with("/api/me/account-bridge-connections/")
        || path == LOGINS_PATH
        || path.starts_with("/api/me/account-bridge-logins/")
        || path == CATALOG_PATH
        || path.starts_with("/api/me/account-bridge-model-catalog/")
}

enum MatchedRoute<'a> {
    ListConnections,
    DisconnectConnection { raw_id: &'a str },
    RefreshCatalog { raw_id: &'a str },
    UsageSummary { raw_id: &'a str },
    BeginLogin,
    GetLogin { raw_attempt_id: &'a str },
    CancelLogin { raw_attempt_id: &'a str },
    ListCatalog,
}

fn match_route(path: &str) -> Option<MatchedRoute<'_>> {
    if path == CONNECTIONS_PATH {
        return Some(MatchedRoute::ListConnections);
    }
    if let Some(rest) = path.strip_prefix("/api/me/account-bridge-connections/") {
        if let Some(raw_id) = rest
            .strip_suffix("/model-catalog/refresh")
            .filter(|id| !id.is_empty() && !id.contains('/'))
        {
            return Some(MatchedRoute::RefreshCatalog { raw_id });
        }
        if let Some(raw_id) = rest
            .strip_suffix("/usage-summary")
            .filter(|id| !id.is_empty() && !id.contains('/'))
        {
            return Some(MatchedRoute::UsageSummary { raw_id });
        }
        if !rest.is_empty() && !rest.contains('/') {
            return Some(MatchedRoute::DisconnectConnection { raw_id: rest });
        }
        return None;
    }
    if path == LOGINS_PATH {
        return Some(MatchedRoute::BeginLogin);
    }
    if let Some(rest) = path.strip_prefix("/api/me/account-bridge-logins/") {
        if let Some(raw_attempt_id) = rest
            .strip_suffix("/cancel")
            .filter(|id| !id.is_empty() && !id.contains('/'))
        {
            return Some(MatchedRoute::CancelLogin { raw_attempt_id });
        }
        if !rest.is_empty() && !rest.contains('/') {
            return Some(MatchedRoute::GetLogin {
                raw_attempt_id: rest,
            });
        }
        return None;
    }
    if path == CATALOG_PATH {
        return Some(MatchedRoute::ListCatalog);
    }
    None
}

impl DesktopTauriProtocol {
    pub(super) async fn account_bridge(
        &self,
        label: &str,
        mut request: Request<Vec<u8>>,
        authority: WindowAuthority,
    ) -> Response<Vec<u8>> {
        if let Err(error) = self.account_bridge_binding_current(label, &authority) {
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
            MatchedRoute::ListConnections
            | MatchedRoute::GetLogin { .. }
            | MatchedRoute::ListCatalog
            | MatchedRoute::UsageSummary { .. } => Method::GET,
            MatchedRoute::DisconnectConnection { .. } => Method::DELETE,
            MatchedRoute::RefreshCatalog { .. }
            | MatchedRoute::BeginLogin
            | MatchedRoute::CancelLogin { .. } => Method::POST,
        };
        if request.method() != expected_method {
            request.body_mut().fill(0);
            return empty_response(StatusCode::METHOD_NOT_ALLOWED);
        }
        let write = request.method() != Method::GET;
        // All 4 write routes enforce fresh native window authority BEFORE any JSON parsing;
        // the 4 GET read/polling routes deliberately do not require freshness so long-running
        // browser 2FA polls and read-only usage queries never fail mid-session.
        if write && !authority.is_fresh() {
            request.body_mut().fill(0);
            return error_response(AppError::SensitiveWriteRefused {
                reason: SensitiveWriteReason::SessionNotFresh,
            });
        }

        let command = match route {
            MatchedRoute::ListConnections => {
                if request.uri().query().is_some() {
                    request.body_mut().fill(0);
                    return error_response(AppError::MalformedPayload { field: "query" });
                }
                if !request.body().is_empty() {
                    request.body_mut().fill(0);
                    return error_response(AppError::MalformedPayload { field: "body" });
                }
                AppCommand::ListAccountBridgeConnections
            }
            MatchedRoute::DisconnectConnection { raw_id } => {
                if request.uri().query().is_some() {
                    request.body_mut().fill(0);
                    return error_response(AppError::MalformedPayload { field: "query" });
                }
                let Some(connection_id) = percent_decode_segment(raw_id) else {
                    request.body_mut().fill(0);
                    return error_response(AppError::MalformedPayload {
                        field: "connection_id",
                    });
                };
                let body = match parse_sensitive_body::<DisconnectAccountBridgeConnectionBody>(
                    &mut request,
                    API_BODY_MAX_BYTES,
                ) {
                    Ok(body) => body,
                    Err(error) => return sensitive_body_error_response(error),
                };
                AppCommand::DisconnectAccountBridgeConnection(DisconnectAccountBridgeConnection {
                    connection_id,
                    expected_connection_revision: body.expected_connection_revision,
                })
            }
            MatchedRoute::RefreshCatalog { raw_id } => {
                if request.uri().query().is_some() {
                    request.body_mut().fill(0);
                    return error_response(AppError::MalformedPayload { field: "query" });
                }
                let Some(connection_id) = percent_decode_segment(raw_id) else {
                    request.body_mut().fill(0);
                    return error_response(AppError::MalformedPayload {
                        field: "connection_id",
                    });
                };
                let body = match parse_sensitive_body::<RefreshAccountBridgeModelCatalogBody>(
                    &mut request,
                    API_BODY_MAX_BYTES,
                ) {
                    Ok(body) => body,
                    Err(error) => return sensitive_body_error_response(error),
                };
                AppCommand::RefreshAccountBridgeModelCatalog(RefreshAccountBridgeModelCatalog {
                    connection_id,
                    expected_connection_revision: body.expected_connection_revision,
                })
            }
            MatchedRoute::BeginLogin => {
                if request.uri().query().is_some() {
                    request.body_mut().fill(0);
                    return error_response(AppError::MalformedPayload { field: "query" });
                }
                let input = match parse_sensitive_body::<BeginAccountBridgeLogin>(
                    &mut request,
                    API_BODY_MAX_BYTES,
                ) {
                    Ok(input) => input,
                    Err(error) => return sensitive_body_error_response(error),
                };
                AppCommand::BeginAccountBridgeLogin(input)
            }
            MatchedRoute::GetLogin { raw_attempt_id } => {
                if request.uri().query().is_some() {
                    request.body_mut().fill(0);
                    return error_response(AppError::MalformedPayload { field: "query" });
                }
                if !request.body().is_empty() {
                    request.body_mut().fill(0);
                    return error_response(AppError::MalformedPayload { field: "body" });
                }
                let Some(attempt_id) = percent_decode_segment(raw_attempt_id) else {
                    return error_response(AppError::MalformedPayload {
                        field: "attempt_id",
                    });
                };
                AppCommand::GetAccountBridgeLogin { attempt_id }
            }
            MatchedRoute::CancelLogin { raw_attempt_id } => {
                if request.uri().query().is_some() {
                    request.body_mut().fill(0);
                    return error_response(AppError::MalformedPayload { field: "query" });
                }
                if !request.body().is_empty() {
                    request.body_mut().fill(0);
                    return error_response(AppError::MalformedPayload { field: "body" });
                }
                let Some(attempt_id) = percent_decode_segment(raw_attempt_id) else {
                    return error_response(AppError::MalformedPayload {
                        field: "attempt_id",
                    });
                };
                AppCommand::CancelAccountBridgeLogin { attempt_id }
            }
            MatchedRoute::ListCatalog => {
                if !request.body().is_empty() {
                    request.body_mut().fill(0);
                    return error_response(AppError::MalformedPayload { field: "body" });
                }
                let input = match parse_catalog_query(request.uri().query()) {
                    Ok(input) => input,
                    Err(error) => return error_response(error),
                };
                AppCommand::ListAccountBridgeModelCatalog(input)
            }
            MatchedRoute::UsageSummary { raw_id } => {
                if request.uri().query().is_some() {
                    request.body_mut().fill(0);
                    return error_response(AppError::MalformedPayload { field: "query" });
                }
                if !request.body().is_empty() {
                    request.body_mut().fill(0);
                    return error_response(AppError::MalformedPayload { field: "body" });
                }
                let Some(connection_id) = percent_decode_segment(raw_id) else {
                    return error_response(AppError::MalformedPayload {
                        field: "connection_id",
                    });
                };
                let input = GetAccountBridgeUsageSummary { connection_id };
                if !input.is_valid() {
                    return error_response(AppError::MalformedPayload {
                        field: "connection_id",
                    });
                }
                AppCommand::GetAccountBridgeUsageSummary(input)
            }
        };

        if let Err(error) = self.account_bridge_binding_current(label, &authority) {
            return error_response(error);
        }
        let is_begin_login = matches!(command, AppCommand::BeginAccountBridgeLogin(_));
        let is_list_catalog = matches!(command, AppCommand::ListAccountBridgeModelCatalog(_));
        let result = self
            .transport
            .execute(authority.auth.clone(), command)
            .await;
        if let Err(error) = self.account_bridge_binding_current(label, &authority) {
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
            Ok(AppReply::AccountBridgeConnections(list)) => json_response(&list),
            Ok(AppReply::AccountBridgeLoginAttempt(attempt)) => {
                if is_begin_login {
                    json_response_with_status(&attempt, StatusCode::CREATED)
                } else {
                    json_response(&attempt)
                }
            }
            Ok(AppReply::AccountBridgeConnectionDisconnected(receipt)) => json_response(&receipt),
            Ok(AppReply::AccountBridgeModelCatalogRefresh(receipt)) => json_response(&receipt),
            Ok(AppReply::AccountBridgeModelCatalog(page)) if is_list_catalog => {
                let mut encoded = Vec::new();
                if serde_json::to_writer(
                    BoundedWriter {
                        buf: &mut encoded,
                        max: MAX_ACCOUNT_BRIDGE_MODEL_CATALOG_RESPONSE_BYTES,
                    },
                    &page,
                )
                .is_err()
                {
                    return error_response(unavailable());
                }
                response(StatusCode::OK, "application/json", encoded, true)
            }
            Ok(AppReply::AccountBridgeUsageSummary(summary)) => {
                let mut encoded = Vec::new();
                if serde_json::to_writer(
                    BoundedWriter {
                        buf: &mut encoded,
                        max: MAX_ACCOUNT_BRIDGE_USAGE_SUMMARY_RESPONSE_BYTES,
                    },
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

    fn account_bridge_binding_current(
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

fn parse_catalog_query(
    query: Option<&str>,
) -> Result<AccountBridgeModelCatalogPageRequest, AppError> {
    let mut connection_id: Option<String> = None;
    let mut include_retired: Option<bool> = None;
    let mut cursor: Option<String> = None;
    if let Some(raw) = query
        && !raw.is_empty()
    {
        for pair in raw.split('&') {
            let Some((key, value)) = pair.split_once('=') else {
                return Err(AppError::MalformedPayload { field: "query" });
            };
            match key {
                "connectionId" => {
                    if connection_id.is_some() {
                        return Err(AppError::MalformedPayload { field: "query" });
                    }
                    let decoded = percent_decode_segment(value)
                        .ok_or(AppError::MalformedPayload { field: "query" })?;
                    connection_id = Some(decoded);
                }
                "includeRetired" => {
                    if include_retired.is_some() {
                        return Err(AppError::MalformedPayload { field: "query" });
                    }
                    include_retired = match value {
                        "true" => Some(true),
                        "false" => Some(false),
                        _ => return Err(AppError::MalformedPayload { field: "query" }),
                    };
                }
                "cursor" => {
                    if cursor.is_some() || !valid_account_bridge_catalog_cursor(value) {
                        return Err(AppError::MalformedPayload { field: "query" });
                    }
                    cursor = Some(value.to_owned());
                }
                _ => return Err(AppError::MalformedPayload { field: "query" }),
            }
        }
    }
    let request = AccountBridgeModelCatalogPageRequest {
        connection_id,
        include_retired: include_retired.unwrap_or(false),
        cursor,
    };
    if !request.is_valid() {
        return Err(AppError::MalformedPayload { field: "query" });
    }
    Ok(request)
}

struct BoundedWriter<'a> {
    buf: &'a mut Vec<u8>,
    max: usize,
}

impl Write for BoundedWriter<'_> {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.len() > self.max.saturating_sub(self.buf.len()) {
            return Err(io::Error::other("account_bridge_response_too_large"));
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
        dependency: "account_bridge",
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;
    use http::header::CACHE_CONTROL;
    use openmybot_application::account_bridge::AccountBridgeAdministration;
    use openmybot_application::cursor::ChannelCursor;
    use openmybot_application::{
        ApplicationService, ChannelReader, OpenMyBotApplication, PortError,
    };
    use openmybot_contracts::account_bridge::{
        AccountBridgeConnection, AccountBridgeConnectionDisconnected, AccountBridgeConnectionList,
        AccountBridgeConnectionState, AccountBridgeConnector, AccountBridgeLoginAttempt,
        AccountBridgeLoginAttemptState, AccountBridgeLoginChallenge,
        AccountBridgeModelCatalogEntry, AccountBridgeModelCatalogPage,
        AccountBridgeModelCatalogRefresh, AccountBridgeRemoteRevocation,
        AccountBridgeUsageSummaryResponse, encode_account_bridge_catalog_cursor,
    };
    use openmybot_contracts::auth::{AuthContext, AuthContextBuilder, AuthGeneration};
    use openmybot_contracts::command::ChannelSummary;
    use openmybot_contracts::ids::{ActorId, DeploymentId, TenantId};
    use openmybot_contracts::model_connections::ModelConnectionSource;
    use serde_json::{Value, json};
    use time::OffsetDateTime;

    use super::*;

    const CONN: &str = "01950000-0000-7000-8000-000000000001";
    const ATTEMPT: &str = "01950000-0000-7000-8000-000000000002";

    struct EmptyChannels;

    #[async_trait]
    impl ChannelReader for EmptyChannels {
        async fn list_visible_channels(
            &self,
            _: &ActorId,
            _: u32,
            _: Option<ChannelCursor>,
        ) -> Result<Vec<ChannelSummary>, PortError> {
            panic!("account bridge routes must not reach the channel port")
        }
    }

    #[derive(Clone, Default)]
    struct StubBridge {
        calls: Arc<Mutex<Vec<String>>>,
        oversized_catalog: bool,
        oversized_usage: bool,
    }

    #[async_trait]
    impl AccountBridgeAdministration for StubBridge {
        async fn list_connections(
            &self,
            _auth: &AuthContext,
        ) -> Result<AccountBridgeConnectionList, AppError> {
            self.calls.lock().unwrap().push("list_connections".into());
            Ok(AccountBridgeConnectionList {
                connections: vec![AccountBridgeConnection {
                    id: CONN.to_owned(),
                    source: ModelConnectionSource::AccountBridge,
                    name: "OpenAI".to_owned(),
                    connector: AccountBridgeConnector::Openai,
                    account_id: "acct-1".to_owned(),
                    enabled: true,
                    revision: 1,
                    credential_generation: 1,
                    state: AccountBridgeConnectionState::Ready,
                    needs_login: false,
                    created_at: OffsetDateTime::UNIX_EPOCH,
                    updated_at: OffsetDateTime::UNIX_EPOCH,
                }],
            })
        }

        async fn begin_login(
            &self,
            _auth: &AuthContext,
            input: BeginAccountBridgeLogin,
        ) -> Result<AccountBridgeLoginAttempt, AppError> {
            self.calls.lock().unwrap().push("begin_login".into());
            Ok(AccountBridgeLoginAttempt {
                attempt_id: ATTEMPT.to_owned(),
                connector: input.connector,
                connection_id: input.connection_id,
                state: AccountBridgeLoginAttemptState::Pending,
                challenge: Some(AccountBridgeLoginChallenge::Browser),
                connection: None,
                created_at: OffsetDateTime::UNIX_EPOCH,
                expires_at: OffsetDateTime::UNIX_EPOCH + time::Duration::minutes(10),
                completed_at: None,
            })
        }

        async fn get_login(
            &self,
            _auth: &AuthContext,
            attempt_id: String,
        ) -> Result<AccountBridgeLoginAttempt, AppError> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("get_login:{attempt_id}"));
            Ok(AccountBridgeLoginAttempt {
                attempt_id,
                connector: AccountBridgeConnector::Openai,
                connection_id: None,
                state: AccountBridgeLoginAttemptState::Pending,
                challenge: Some(AccountBridgeLoginChallenge::DeviceCode {
                    verification_url: "https://vendor.example/device".to_owned(),
                    user_code: "WXYZ-9999".to_owned(),
                }),
                connection: None,
                created_at: OffsetDateTime::UNIX_EPOCH,
                expires_at: OffsetDateTime::UNIX_EPOCH + time::Duration::minutes(10),
                completed_at: None,
            })
        }

        async fn cancel_login(
            &self,
            _auth: &AuthContext,
            attempt_id: String,
        ) -> Result<AccountBridgeLoginAttempt, AppError> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("cancel_login:{attempt_id}"));
            Ok(AccountBridgeLoginAttempt {
                attempt_id,
                connector: AccountBridgeConnector::Openai,
                connection_id: None,
                state: AccountBridgeLoginAttemptState::Cancelled,
                challenge: None,
                connection: None,
                created_at: OffsetDateTime::UNIX_EPOCH,
                expires_at: OffsetDateTime::UNIX_EPOCH + time::Duration::minutes(10),
                completed_at: Some(OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(5)),
            })
        }

        async fn disconnect_connection(
            &self,
            _auth: &AuthContext,
            input: DisconnectAccountBridgeConnection,
        ) -> Result<AccountBridgeConnectionDisconnected, AppError> {
            self.calls.lock().unwrap().push(format!(
                "disconnect:{}:{}",
                input.connection_id, input.expected_connection_revision
            ));
            Ok(AccountBridgeConnectionDisconnected {
                connection_id: CONN.to_owned(),
                connector: AccountBridgeConnector::Openai,
                revision: input.expected_connection_revision + 1,
                credential_generation: 2,
                local_disconnected: true,
                remote_revocation: AccountBridgeRemoteRevocation::NotSupported,
            })
        }

        async fn refresh_model_catalog(
            &self,
            _auth: &AuthContext,
            input: RefreshAccountBridgeModelCatalog,
        ) -> Result<AccountBridgeModelCatalogRefresh, AppError> {
            self.calls.lock().unwrap().push(format!(
                "refresh_catalog:{}:{}",
                input.connection_id, input.expected_connection_revision
            ));
            Ok(AccountBridgeModelCatalogRefresh {
                connection_id: CONN.to_owned(),
                connection_revision: input.expected_connection_revision,
                active_count: 1,
                retired_count: 0,
                refreshed_at: OffsetDateTime::UNIX_EPOCH,
            })
        }

        async fn list_model_catalog(
            &self,
            _auth: &AuthContext,
            request: AccountBridgeModelCatalogPageRequest,
        ) -> Result<AccountBridgeModelCatalogPage, AppError> {
            self.calls.lock().unwrap().push(format!(
                "list_catalog:{:?}:{}",
                request.connection_id, request.include_retired
            ));
            let count = if self.oversized_catalog { 250 } else { 1 };
            let mut models = Vec::with_capacity(count);
            for i in 0..count {
                let model = if self.oversized_catalog {
                    format!("m-{i:03}-{}", "x".repeat(440))
                } else {
                    "gpt-5".to_owned()
                };
                let name = if self.oversized_catalog {
                    "N".repeat(200)
                } else {
                    "GPT-5".to_owned()
                };
                models.push(AccountBridgeModelCatalogEntry {
                    source: ModelConnectionSource::AccountBridge,
                    connection_id: CONN.to_owned(),
                    connection_revision: 1,
                    connector: AccountBridgeConnector::Openai,
                    model_id: format!("account_bridge:{CONN}:{model}"),
                    catalog_revision: 1,
                    name,
                    model,
                    image_input: None,
                    retired: false,
                    enabled: true,
                    supported_thinking_efforts: None,
                    default_thinking_effort: None,
                    vendor_brand: Some(AccountBridgeConnector::Openai.vendor_brand()),
                });
            }
            let next_cursor = if self.oversized_catalog {
                Some(encode_account_bridge_catalog_cursor(
                    &models.last().unwrap().model_id,
                ))
            } else {
                None
            };
            Ok(AccountBridgeModelCatalogPage {
                models,
                next_cursor,
            })
        }

        async fn get_usage_summary(
            &self,
            _auth: &AuthContext,
            input: GetAccountBridgeUsageSummary,
        ) -> Result<AccountBridgeUsageSummaryResponse, AppError> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("usage_summary:{}", input.connection_id));
            if uuid::Uuid::parse_str(&input.connection_id).is_err() {
                return Err(AppError::MalformedPayload {
                    field: "connection_id",
                });
            }
            if self.oversized_usage {
                let mut oversized = AccountBridgeUsageSummaryResponse::unsupported(
                    input.connection_id,
                    AccountBridgeConnector::Qwen,
                    "2026-12-30T15:00:00Z".to_owned(),
                );
                oversized.limiting_window_label = Some("L".repeat(70_000));
                return Ok(oversized);
            }
            Ok(AccountBridgeUsageSummaryResponse::unsupported(
                input.connection_id,
                AccountBridgeConnector::Qwen,
                "2026-12-30T15:00:00Z".to_owned(),
            ))
        }
    }

    struct HostFixture {
        protocol: Arc<DesktopTauriProtocol>,
        stub: StubBridge,
        root: PathBuf,
    }

    impl HostFixture {
        fn new(fresh: Option<Duration>, roles: &[Role], oversized_catalog: bool) -> Self {
            Self::build(fresh, roles, oversized_catalog, false, true)
        }

        fn new_oversized_usage() -> Self {
            Self::build(None, &[Role::User], false, true, true)
        }

        fn new_without_bridge() -> Self {
            Self::build(None, &[Role::User], false, false, false)
        }

        fn build(
            fresh: Option<Duration>,
            roles: &[Role],
            oversized_catalog: bool,
            oversized_usage: bool,
            with_bridge: bool,
        ) -> Self {
            let stub = StubBridge {
                calls: Arc::new(Mutex::new(Vec::new())),
                oversized_catalog,
                oversized_usage,
            };
            let base = OpenMyBotApplication::new(EmptyChannels);
            let app: Arc<dyn ApplicationService> = if with_bridge {
                Arc::new(base.with_account_bridge(Arc::new(stub.clone())))
            } else {
                Arc::new(base)
            };
            let root = std::env::temp_dir().join(format!(
                "wrok-account-bridge-framing-{}",
                uuid::Uuid::now_v7()
            ));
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
                    .with_roles(roles.iter().copied())
                    .build(),
                    fresh,
                )
                .unwrap();
            Self {
                protocol,
                stub,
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
    async fn desktop_account_bridge_write_routes_require_fresh_session_while_get_routes_do_not() {
        let non_fresh = HostFixture::new(None, &[Role::User], false);
        // All 3 GET routes succeed without fresh local confirmation.
        let list_resp = non_fresh
            .send(
                Method::GET,
                "/api/me/account-bridge-connections",
                Vec::new(),
            )
            .await;
        assert_eq!(list_resp.status(), StatusCode::OK);
        assert_eq!(list_resp.headers()[CACHE_CONTROL], "no-store");

        let poll_resp = non_fresh
            .send(
                Method::GET,
                &format!("/api/me/account-bridge-logins/{ATTEMPT}"),
                Vec::new(),
            )
            .await;
        assert_eq!(poll_resp.status(), StatusCode::OK);
        let poll_json: Value = serde_json::from_slice(poll_resp.body()).unwrap();
        assert_eq!(poll_json["challenge"]["method"], "device_code");
        assert_eq!(poll_json["challenge"]["userCode"], "WXYZ-9999");

        let cat_resp = non_fresh
            .send(
                Method::GET,
                &format!(
                    "/api/me/account-bridge-model-catalog?connectionId={CONN}&includeRetired=false"
                ),
                Vec::new(),
            )
            .await;
        assert_eq!(cat_resp.status(), StatusCode::OK);

        // All 4 write routes fail with 401 identity_sensitive_write_session_not_fresh BEFORE JSON parse.
        let calls_before = non_fresh.stub.calls.lock().unwrap().len();
        for (method, uri, body) in [
            (
                Method::POST,
                "/api/me/account-bridge-logins",
                b"{malformed".to_vec(),
            ),
            (
                Method::POST,
                &format!("/api/me/account-bridge-logins/{ATTEMPT}/cancel"),
                Vec::new(),
            ),
            (
                Method::DELETE,
                &format!("/api/me/account-bridge-connections/{CONN}"),
                b"{malformed".to_vec(),
            ),
            (
                Method::POST,
                &format!("/api/me/account-bridge-connections/{CONN}/model-catalog/refresh"),
                b"{malformed".to_vec(),
            ),
        ] {
            let resp = non_fresh.send(method, uri, body).await;
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            let payload: Value = serde_json::from_slice(resp.body()).unwrap();
            assert_eq!(
                payload["code"],
                "identity_sensitive_write_session_not_fresh"
            );
        }
        assert_eq!(non_fresh.stub.calls.lock().unwrap().len(), calls_before);
    }

    #[tokio::test]
    async fn desktop_account_bridge_fresh_writes_and_role_and_size_boundaries() {
        let fresh = HostFixture::new(Some(Duration::from_secs(60)), &[Role::User], false);
        let begin = fresh
            .send(
                Method::POST,
                "/api/me/account-bridge-logins",
                json!({"connector": "openai"}).to_string().into_bytes(),
            )
            .await;
        assert_eq!(begin.status(), StatusCode::CREATED);
        let begin_json: Value = serde_json::from_slice(begin.body()).unwrap();
        assert_eq!(begin_json["challenge"], json!({"method": "browser"}));

        let cancel = fresh
            .send(
                Method::POST,
                &format!("/api/me/account-bridge-logins/{ATTEMPT}/cancel"),
                Vec::new(),
            )
            .await;
        assert_eq!(cancel.status(), StatusCode::OK);

        let refresh = fresh
            .send(
                Method::POST,
                &format!("/api/me/account-bridge-connections/{CONN}/model-catalog/refresh"),
                json!({"expectedConnectionRevision": 1})
                    .to_string()
                    .into_bytes(),
            )
            .await;
        assert_eq!(refresh.status(), StatusCode::OK);

        let disconnect = fresh
            .send(
                Method::DELETE,
                &format!("/api/me/account-bridge-connections/{CONN}"),
                json!({"expectedConnectionRevision": 1})
                    .to_string()
                    .into_bytes(),
            )
            .await;
        assert_eq!(disconnect.status(), StatusCode::OK);
        let disc_json: Value = serde_json::from_slice(disconnect.body()).unwrap();
        assert_eq!(disc_json["localDisconnected"], true);
        assert_eq!(disc_json["remoteRevocation"], "not_supported");

        // Roleless actor receives 404 not_visible.
        let roleless = HostFixture::new(Some(Duration::from_secs(60)), &[], false);
        let denied = roleless
            .send(
                Method::GET,
                "/api/me/account-bridge-connections",
                Vec::new(),
            )
            .await;
        assert_eq!(denied.status(), StatusCode::NOT_FOUND);

        // Unknown query parameter rejected with 400.
        let bad_q = fresh
            .send(
                Method::GET,
                "/api/me/account-bridge-model-catalog?unknown=1",
                Vec::new(),
            )
            .await;
        assert_eq!(bad_q.status(), StatusCode::BAD_REQUEST);

        // Oversized catalog page (>256 KiB) fails closed with 503.
        let huge = HostFixture::new(None, &[Role::User], true);
        let huge_resp = huge
            .send(
                Method::GET,
                "/api/me/account-bridge-model-catalog",
                Vec::new(),
            )
            .await;
        assert_eq!(huge_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        // SystemBrowserOpener rejects non-https and leading-dash URLs without spawning.
        let opener = SystemBrowserOpener;
        assert_eq!(
            opener.open_https_url("http://example.test").await,
            Err(AccountBridgeBrowserOpenError::Unavailable)
        );
        assert_eq!(
            opener.open_https_url("-a https://example.test").await,
            Err(AccountBridgeBrowserOpenError::Unavailable)
        );
    }

    #[tokio::test]
    async fn desktop_account_bridge_usage_summary_route_boundaries() {
        let non_fresh = HostFixture::new(None, &[Role::User], false);
        let usage_path = format!("/api/me/account-bridge-connections/{CONN}/usage-summary");

        // 1. GET succeeds without fresh write authority and disables caching.
        let ok = non_fresh.send(Method::GET, &usage_path, Vec::new()).await;
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(ok.headers()[CACHE_CONTROL], "no-store");
        let ok_json: Value = serde_json::from_slice(ok.body()).unwrap();
        assert_eq!(ok_json["connectionId"], CONN);
        assert_eq!(
            non_fresh.stub.calls.lock().unwrap().as_slice(),
            &[format!("usage_summary:{CONN}")]
        );

        // 2-5. Invalid percent-encoding, query string, body, and wrong HTTP methods fail BEFORE StubBridge.
        let calls_before = non_fresh.stub.calls.lock().unwrap().len();
        for (method, uri, body, expected_status) in [
            (
                Method::GET,
                "/api/me/account-bridge-connections/%ZZ/usage-summary",
                Vec::new(),
                StatusCode::BAD_REQUEST,
            ),
            (
                Method::GET,
                &format!("{usage_path}?foo=1"),
                Vec::new(),
                StatusCode::BAD_REQUEST,
            ),
            (
                Method::GET,
                &usage_path,
                b"{}".to_vec(),
                StatusCode::BAD_REQUEST,
            ),
            (
                Method::POST,
                &usage_path,
                Vec::new(),
                StatusCode::METHOD_NOT_ALLOWED,
            ),
            (
                Method::DELETE,
                &usage_path,
                Vec::new(),
                StatusCode::METHOD_NOT_ALLOWED,
            ),
        ] {
            let resp = non_fresh.send(method, uri, body).await;
            assert_eq!(resp.status(), expected_status, "uri={uri}");
        }
        assert_eq!(non_fresh.stub.calls.lock().unwrap().len(), calls_before);

        // Non-UUID connection_id returns 400.
        let bad_uuid = non_fresh
            .send(
                Method::GET,
                "/api/me/account-bridge-connections/not-a-uuid/usage-summary",
                Vec::new(),
            )
            .await;
        assert_eq!(bad_uuid.status(), StatusCode::BAD_REQUEST);

        // Roleless actor receives 404.
        let roleless = HostFixture::new(None, &[], false);
        let denied = roleless.send(Method::GET, &usage_path, Vec::new()).await;
        assert_eq!(denied.status(), StatusCode::NOT_FOUND);

        // Unassembled account bridge port returns 503.
        let unassembled = HostFixture::new_without_bridge();
        let unavail = unassembled.send(Method::GET, &usage_path, Vec::new()).await;
        assert_eq!(unavail.status(), StatusCode::SERVICE_UNAVAILABLE);

        // Oversized response (> 64 KiB) fails closed with 503.
        let huge = HostFixture::new_oversized_usage();
        let huge_resp = huge.send(Method::GET, &usage_path, Vec::new()).await;
        assert_eq!(huge_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}
