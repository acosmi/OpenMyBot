//! Desktop adapter bridging [`AccountBridgeSupervisor`] to both the Stage 2 domain port
//! ([`openmybot_application::account_bridge::AccountBridgePlugin`]) and the semantic-neutral Infra
//! v2 provider transport ([`openmybot_infra::provider::account_bridge::AccountBridgeRuntimeTransport`])
//! (`spec revision R486`).
//!
//! All `wrokbot-account-bridge/1` wire frame construction, `requestId` attribution, and exhaustive
//! error-code mapping stay localized here while `openmybot-infra` remains free of the Desktop plugin
//! protocol dependency. An atomic `closed` latch prevents concurrent management or inference calls
//! from respawning a new plugin generation once application shutdown begins.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use openmybot_account_bridge::error::ErrorCode;
use openmybot_account_bridge::protocol::{
    Connector, HostFrame, InferOutcome, LoginChallenge, PluginFrame, RevokeOutcome, TokenSet,
};
use openmybot_application::account_bridge::{
    AccountBridgeFetchedModel, AccountBridgePlugin, AccountBridgePluginChallenge,
    AccountBridgePluginError, AccountBridgePluginPoll, AccountBridgePluginRefreshed, Uuid,
};
use openmybot_contracts::account_bridge::{AccountBridgeConnector, AccountBridgeRemoteRevocation};
use openmybot_domain::runtime_capabilities::BridgeSourceFact;
use openmybot_domain::vault::SecretBytes;
use openmybot_infra::provider::account_bridge::{
    AccountBridgeErrorCode, AccountBridgeInferFrame, AccountBridgeInferFrameStream,
    AccountBridgeInferUsage, AccountBridgeRefreshReply, AccountBridgeRuntimeTransport,
    AccountBridgeTransportError,
};
use serde_json::{Map, Value};

use crate::account_bridge_supervisor::{
    AccountBridgeError, AccountBridgeHelloState, AccountBridgeInferStream, AccountBridgeSupervisor,
};

/// Reviewed plugin executable SHA-256 attested by archived 6-connector real-machine `A2-2`
/// evidence (`spec revision R494` / `§7.3a R486` #10).
///
/// Remains `None` until complete 6-connector `A2-2` evidence is archived and bound via a reviewed
/// PR; any subsequent plugin binary change automatically drops `a2_2_proven` back to `false`.
pub const ATTESTED_A2_2_PLUGIN_SHA256: Option<&str> = None;

fn matches_attested_plugin_sha256(
    attested: Option<&str>,
    actual_executable_sha256: Option<&str>,
) -> bool {
    match (attested, actual_executable_sha256) {
        (Some(expected), Some(actual))
            if expected.len() == 64
                && expected
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')) =>
        {
            expected == actual
        }
        _ => false,
    }
}

/// Single Desktop-owned adapter wrapping [`AccountBridgeSupervisor`] with a permanent shutdown
/// latch shared across administration (`AccountBridgePlugin`), model inference
/// (`AccountBridgeRuntimeTransport`), and lifecycle shutdown.
pub struct AccountBridgeDesktopAdapter {
    supervisor: Arc<AccountBridgeSupervisor>,
    a2_2_proven: bool,
    closed: AtomicBool,
}

impl AccountBridgeDesktopAdapter {
    /// Wrap a verified [`AccountBridgeSupervisor`] for Desktop Local administration and inference.
    /// Production construction binds `a2_2_proven` strictly to [`ATTESTED_A2_2_PLUGIN_SHA256`]
    /// matching the staged executable SHA-256 (`false` while `None` or on any plugin rebuild).
    #[must_use]
    pub fn new(supervisor: Arc<AccountBridgeSupervisor>) -> Self {
        let a2_2_proven = matches_attested_plugin_sha256(
            ATTESTED_A2_2_PLUGIN_SHA256,
            supervisor.release().executable_sha256_hex().as_deref(),
        );
        Self {
            supervisor,
            a2_2_proven,
            closed: AtomicBool::new(false),
        }
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn new_with_provenance(
        supervisor: Arc<AccountBridgeSupervisor>,
        a2_2_proven: bool,
    ) -> Self {
        Self {
            supervisor,
            a2_2_proven,
            closed: AtomicBool::new(false),
        }
    }

    /// Borrow the underlying [`AccountBridgeSupervisor`].
    #[must_use]
    pub fn supervisor(&self) -> &Arc<AccountBridgeSupervisor> {
        &self.supervisor
    }

    /// Whether observing source health currently requires a read-only disk digest verification.
    #[must_use]
    pub(crate) fn needs_disk_digest_check(&self) -> bool {
        !self.is_closed() && self.supervisor.hello_state() == AccountBridgeHelloState::Untested
    }

    /// Non-effectful observation of [`BridgeSourceFact`] for async capability collection
    /// (`spec revision R486`). Never spawns a plugin subprocess. When `hello_state` is `Untested`,
    /// performs a read-only `O_NOFOLLOW` SHA-256 verification of the staged release tree and
    /// checks blocked/digest failure before `!a2_2_proven`.
    #[must_use]
    pub fn observe_source_fact(&self) -> BridgeSourceFact {
        if self.is_closed() {
            return BridgeSourceFact::Unknown;
        }
        match self.supervisor.hello_state() {
            AccountBridgeHelloState::Blocked => return BridgeSourceFact::Blocked,
            AccountBridgeHelloState::Untested => {
                if self.supervisor.release().verify_on_disk().is_err() {
                    self.supervisor.mark_disk_digest_blocked_if_untested();
                    if self.supervisor.hello_state() == AccountBridgeHelloState::Blocked {
                        return BridgeSourceFact::Blocked;
                    }
                }
            }
            AccountBridgeHelloState::Verified => {}
        }
        if self.a2_2_proven {
            BridgeSourceFact::Available
        } else {
            BridgeSourceFact::Unknown
        }
    }

    /// Pure atomic in-memory observation of [`BridgeSourceFact`] for synchronous tail checks
    /// (`spec revision R486`). Performs zero disk I/O and zero subprocess launches.
    #[must_use]
    pub fn observe_memory_source_fact(&self) -> BridgeSourceFact {
        if self.is_closed() {
            return BridgeSourceFact::Unknown;
        }
        match self.supervisor.hello_state() {
            AccountBridgeHelloState::Blocked => BridgeSourceFact::Blocked,
            AccountBridgeHelloState::Untested | AccountBridgeHelloState::Verified => {
                if self.a2_2_proven {
                    BridgeSourceFact::Available
                } else {
                    BridgeSourceFact::Unknown
                }
            }
        }
    }

    /// Permanently latch shutdown so no concurrent request can respawn a plugin generation, then
    /// stop any live child process within [`crate::account_bridge_supervisor::SHUTDOWN_GRACE`].
    pub async fn shutdown(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.supervisor.shutdown().await;
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
}

impl std::fmt::Debug for AccountBridgeDesktopAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountBridgeDesktopAdapter")
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

struct SupervisorInferStream {
    expected_request_id: String,
    load_request_id: String,
    inner: AccountBridgeInferStream,
}

#[async_trait]
impl AccountBridgeInferFrameStream for SupervisorInferStream {
    async fn next_frame(
        &mut self,
    ) -> Result<Option<AccountBridgeInferFrame>, AccountBridgeTransportError> {
        let Some(frame) = self
            .inner
            .next_frame()
            .await
            .map_err(map_supervisor_transport_error)?
        else {
            return Ok(None);
        };
        let mapped = match frame {
            PluginFrame::InferEvent { request_id, event } => {
                if request_id == self.expected_request_id {
                    AccountBridgeInferFrame::Event(event)
                } else {
                    AccountBridgeInferFrame::ProtocolViolation
                }
            }
            PluginFrame::InferEnd {
                request_id,
                outcome,
            } => {
                if request_id != self.expected_request_id {
                    AccountBridgeInferFrame::ProtocolViolation
                } else {
                    match outcome {
                        InferOutcome::Completed { usage } => {
                            AccountBridgeInferFrame::Completed(AccountBridgeInferUsage {
                                input_tokens: usage.input_tokens,
                                output_tokens: usage.output_tokens,
                                cache_read_input_tokens: usage.cache_read_input_tokens,
                                cache_creation_input_tokens: usage.cache_creation_input_tokens,
                            })
                        }
                        InferOutcome::Failed { code } => {
                            AccountBridgeInferFrame::Failed(map_transport_error_code(code))
                        }
                    }
                }
            }
            PluginFrame::Error {
                request_id, code, ..
            } => {
                if request_id
                    .as_deref()
                    .is_some_and(|id| id != self.expected_request_id && id != self.load_request_id)
                {
                    AccountBridgeInferFrame::ProtocolViolation
                } else {
                    AccountBridgeInferFrame::Failed(map_transport_error_code(code))
                }
            }
            PluginFrame::CredentialRejected {
                request_id, code, ..
            } => {
                if request_id == self.expected_request_id || request_id == self.load_request_id {
                    AccountBridgeInferFrame::Failed(map_transport_error_code(code))
                } else {
                    AccountBridgeInferFrame::ProtocolViolation
                }
            }
            PluginFrame::HelloOk { .. }
            | PluginFrame::LoginProgress { .. }
            | PluginFrame::LoginResult { .. }
            | PluginFrame::RefreshResult { .. }
            | PluginFrame::RevokeResult { .. }
            | PluginFrame::ModelsResult { .. }
            | PluginFrame::UsageResult { .. } => AccountBridgeInferFrame::ProtocolViolation,
        };
        Ok(Some(mapped))
    }
}

#[async_trait]
impl AccountBridgeRuntimeTransport for AccountBridgeDesktopAdapter {
    async fn refresh(
        &self,
        connection_id: Uuid,
        connector: AccountBridgeConnector,
        credential_generation: u64,
        current_token_set: &SecretBytes,
    ) -> Result<(u64, AccountBridgeRefreshReply), AccountBridgeTransportError> {
        if self.is_closed() {
            return Err(AccountBridgeTransportError::SourceBlocked);
        }
        let token_set = secret_bytes_to_token_set(current_token_set)
            .map_err(|_| AccountBridgeTransportError::InvalidFrame)?;
        let conn_str = connection_id.to_string();
        let req_id = Uuid::now_v7().to_string();
        let load = HostFrame::CredentialLoad {
            request_id: Uuid::now_v7().to_string(),
            connection_id: conn_str.clone(),
            connector: to_protocol_connector(connector),
            credential_generation,
            token_set,
        };
        let (generation, reply) = self
            .supervisor
            .request(
                Some(load),
                HostFrame::Refresh {
                    request_id: req_id.clone(),
                    connection_id: conn_str.clone(),
                    credential_generation,
                },
            )
            .await
            .map_err(map_supervisor_transport_error)?;
        let mapped = match reply {
            PluginFrame::RefreshResult {
                request_id,
                connection_id: reply_conn,
                token_set,
                expires_at,
            } => {
                if request_id == req_id && reply_conn == conn_str {
                    match serde_json::to_vec(&token_set.0) {
                        Ok(raw) => AccountBridgeRefreshReply::Refreshed {
                            token_set: SecretBytes::new(raw),
                            expires_at,
                        },
                        Err(_) => AccountBridgeRefreshReply::ProtocolViolation,
                    }
                } else {
                    AccountBridgeRefreshReply::ProtocolViolation
                }
            }
            PluginFrame::Error { code, .. } | PluginFrame::CredentialRejected { code, .. } => {
                AccountBridgeRefreshReply::Failed(map_transport_error_code(code))
            }
            PluginFrame::HelloOk { .. }
            | PluginFrame::LoginProgress { .. }
            | PluginFrame::LoginResult { .. }
            | PluginFrame::RevokeResult { .. }
            | PluginFrame::ModelsResult { .. }
            | PluginFrame::UsageResult { .. }
            | PluginFrame::InferEvent { .. }
            | PluginFrame::InferEnd { .. } => AccountBridgeRefreshReply::ProtocolViolation,
        };
        Ok((generation, mapped))
    }

    async fn infer_stream(
        &self,
        connection_id: Uuid,
        connector: AccountBridgeConnector,
        credential_generation: u64,
        token_set: &SecretBytes,
        body: Map<String, Value>,
    ) -> Result<(u64, String, Box<dyn AccountBridgeInferFrameStream>), AccountBridgeTransportError>
    {
        if self.is_closed() {
            return Err(AccountBridgeTransportError::SourceBlocked);
        }
        let parsed = secret_bytes_to_token_set(token_set)
            .map_err(|_| AccountBridgeTransportError::InvalidFrame)?;
        let conn_str = connection_id.to_string();
        let infer_request_id = Uuid::now_v7().to_string();
        let load_request_id = Uuid::now_v7().to_string();
        let load = HostFrame::CredentialLoad {
            request_id: load_request_id.clone(),
            connection_id: conn_str.clone(),
            connector: to_protocol_connector(connector),
            credential_generation,
            token_set: parsed,
        };
        let infer = HostFrame::Infer {
            request_id: infer_request_id.clone(),
            connection_id: conn_str,
            credential_generation,
            body,
        };
        let (generation, stream) = self
            .supervisor
            .infer_stream(Some(load), infer)
            .await
            .map_err(map_supervisor_transport_error)?;
        Ok((
            generation,
            infer_request_id.clone(),
            Box::new(SupervisorInferStream {
                expected_request_id: infer_request_id,
                load_request_id,
                inner: stream,
            }),
        ))
    }

    async fn send_cancel(
        &self,
        target_request_id: &str,
    ) -> Result<bool, AccountBridgeTransportError> {
        if self.is_closed() {
            return Ok(false);
        }
        self.supervisor
            .send_cancel(HostFrame::InferCancel {
                request_id: Uuid::now_v7().to_string(),
                target_request_id: target_request_id.to_owned(),
            })
            .await
            .map_err(map_supervisor_transport_error)
    }
}

#[async_trait]
impl AccountBridgePlugin for AccountBridgeDesktopAdapter {
    async fn login_start(
        &self,
        attempt_id: Uuid,
        connector: AccountBridgeConnector,
    ) -> Result<AccountBridgePluginChallenge, AccountBridgePluginError> {
        if self.is_closed() {
            return Err(AccountBridgePluginError::Unavailable);
        }
        let req_id = Uuid::now_v7().to_string();
        let attempt_str = attempt_id.to_string();
        let (_, reply) = self
            .supervisor
            .request(
                None,
                HostFrame::LoginStart {
                    request_id: req_id.clone(),
                    attempt_id: attempt_str.clone(),
                    connector: to_protocol_connector(connector),
                },
            )
            .await
            .map_err(map_supervisor_plugin_error)?;
        match reply {
            PluginFrame::LoginProgress {
                request_id,
                attempt_id: reply_attempt,
                challenge,
            } => {
                if request_id == req_id && reply_attempt == attempt_str {
                    Ok(map_login_challenge(challenge))
                } else {
                    Err(AccountBridgePluginError::VendorFailure)
                }
            }
            PluginFrame::Error { code, .. } | PluginFrame::CredentialRejected { code, .. } => {
                Err(map_plugin_error_code(code, false))
            }
            PluginFrame::HelloOk { .. }
            | PluginFrame::LoginResult { .. }
            | PluginFrame::RefreshResult { .. }
            | PluginFrame::RevokeResult { .. }
            | PluginFrame::ModelsResult { .. }
            | PluginFrame::UsageResult { .. }
            | PluginFrame::InferEvent { .. }
            | PluginFrame::InferEnd { .. } => Err(AccountBridgePluginError::VendorFailure),
        }
    }

    async fn login_poll(
        &self,
        attempt_id: Uuid,
    ) -> Result<AccountBridgePluginPoll, AccountBridgePluginError> {
        if self.is_closed() {
            return Err(AccountBridgePluginError::Unavailable);
        }
        let req_id = Uuid::now_v7().to_string();
        let attempt_str = attempt_id.to_string();
        let (_, reply) = self
            .supervisor
            .request(
                None,
                HostFrame::LoginPoll {
                    request_id: req_id.clone(),
                    attempt_id: attempt_str.clone(),
                },
            )
            .await
            .map_err(map_supervisor_plugin_error)?;
        match reply {
            PluginFrame::LoginProgress {
                request_id,
                attempt_id: reply_attempt,
                challenge,
            } => {
                if request_id == req_id && reply_attempt == attempt_str {
                    Ok(AccountBridgePluginPoll::Pending(map_login_challenge(
                        challenge,
                    )))
                } else {
                    Err(AccountBridgePluginError::VendorFailure)
                }
            }
            PluginFrame::LoginResult {
                request_id,
                attempt_id: reply_attempt,
                account_id,
                token_set,
                expires_at,
            } => {
                if request_id == req_id && reply_attempt == attempt_str {
                    let raw = serde_json::to_vec(&token_set.0)
                        .map_err(|_| AccountBridgePluginError::VendorFailure)?;
                    Ok(AccountBridgePluginPoll::Completed {
                        account_id,
                        token_set: SecretBytes::new(raw),
                        expires_at,
                    })
                } else {
                    Err(AccountBridgePluginError::VendorFailure)
                }
            }
            PluginFrame::Error { code, .. } | PluginFrame::CredentialRejected { code, .. } => {
                Err(map_plugin_error_code(code, true))
            }
            PluginFrame::HelloOk { .. }
            | PluginFrame::RefreshResult { .. }
            | PluginFrame::RevokeResult { .. }
            | PluginFrame::ModelsResult { .. }
            | PluginFrame::UsageResult { .. }
            | PluginFrame::InferEvent { .. }
            | PluginFrame::InferEnd { .. } => Err(AccountBridgePluginError::VendorFailure),
        }
    }

    async fn login_cancel(&self, attempt_id: Uuid) -> Result<(), AccountBridgePluginError> {
        if self.is_closed() {
            return Ok(());
        }
        let _ = self
            .supervisor
            .send_cancel(HostFrame::LoginCancel {
                request_id: Uuid::now_v7().to_string(),
                attempt_id: attempt_id.to_string(),
            })
            .await
            .map_err(map_supervisor_plugin_error)?;
        Ok(())
    }

    async fn refresh(
        &self,
        connection_id: Uuid,
        connector: AccountBridgeConnector,
        credential_generation: u64,
        current_token_set: &SecretBytes,
    ) -> Result<AccountBridgePluginRefreshed, AccountBridgePluginError> {
        if self.is_closed() {
            return Err(AccountBridgePluginError::Unavailable);
        }
        let token_set = secret_bytes_to_token_set(current_token_set)?;
        let conn_str = connection_id.to_string();
        let req_id = Uuid::now_v7().to_string();
        let load = HostFrame::CredentialLoad {
            request_id: Uuid::now_v7().to_string(),
            connection_id: conn_str.clone(),
            connector: to_protocol_connector(connector),
            credential_generation,
            token_set,
        };
        let (_, reply) = self
            .supervisor
            .request(
                Some(load),
                HostFrame::Refresh {
                    request_id: req_id.clone(),
                    connection_id: conn_str.clone(),
                    credential_generation,
                },
            )
            .await
            .map_err(map_supervisor_plugin_error)?;
        match reply {
            PluginFrame::RefreshResult {
                request_id,
                connection_id: reply_conn,
                token_set,
                expires_at,
            } => {
                if request_id == req_id && reply_conn == conn_str {
                    let raw = serde_json::to_vec(&token_set.0)
                        .map_err(|_| AccountBridgePluginError::VendorFailure)?;
                    Ok(AccountBridgePluginRefreshed {
                        token_set: SecretBytes::new(raw),
                        expires_at,
                    })
                } else {
                    Err(AccountBridgePluginError::VendorFailure)
                }
            }
            PluginFrame::Error { code, .. } | PluginFrame::CredentialRejected { code, .. } => {
                Err(map_plugin_error_code(code, false))
            }
            PluginFrame::HelloOk { .. }
            | PluginFrame::LoginProgress { .. }
            | PluginFrame::LoginResult { .. }
            | PluginFrame::RevokeResult { .. }
            | PluginFrame::ModelsResult { .. }
            | PluginFrame::UsageResult { .. }
            | PluginFrame::InferEvent { .. }
            | PluginFrame::InferEnd { .. } => Err(AccountBridgePluginError::VendorFailure),
        }
    }

    async fn fetch_models(
        &self,
        connection_id: Uuid,
        connector: AccountBridgeConnector,
        credential_generation: u64,
        token_set: &SecretBytes,
    ) -> Result<Vec<AccountBridgeFetchedModel>, AccountBridgePluginError> {
        if self.is_closed() {
            return Err(AccountBridgePluginError::Unavailable);
        }
        let parsed = secret_bytes_to_token_set(token_set)?;
        let conn_str = connection_id.to_string();
        let req_id = Uuid::now_v7().to_string();
        let load = HostFrame::CredentialLoad {
            request_id: Uuid::now_v7().to_string(),
            connection_id: conn_str.clone(),
            connector: to_protocol_connector(connector),
            credential_generation,
            token_set: parsed,
        };
        let (_, reply) = self
            .supervisor
            .request(
                Some(load),
                HostFrame::Models {
                    request_id: req_id.clone(),
                    connection_id: conn_str,
                    credential_generation,
                },
            )
            .await
            .map_err(map_supervisor_plugin_error)?;
        match reply {
            PluginFrame::ModelsResult { request_id, models } => {
                if request_id == req_id {
                    Ok(models
                        .into_iter()
                        .map(|m| AccountBridgeFetchedModel {
                            id: m.id,
                            display_name: m.display_name,
                        })
                        .collect())
                } else {
                    Err(AccountBridgePluginError::VendorFailure)
                }
            }
            PluginFrame::Error { code, .. } | PluginFrame::CredentialRejected { code, .. } => {
                Err(map_plugin_error_code(code, false))
            }
            PluginFrame::HelloOk { .. }
            | PluginFrame::LoginProgress { .. }
            | PluginFrame::LoginResult { .. }
            | PluginFrame::RefreshResult { .. }
            | PluginFrame::RevokeResult { .. }
            | PluginFrame::UsageResult { .. }
            | PluginFrame::InferEvent { .. }
            | PluginFrame::InferEnd { .. } => Err(AccountBridgePluginError::VendorFailure),
        }
    }

    async fn fetch_usage(
        &self,
        connection_id: Uuid,
        connector: AccountBridgeConnector,
        credential_generation: u64,
        token_set: &SecretBytes,
    ) -> Result<serde_json::Map<String, serde_json::Value>, AccountBridgePluginError> {
        if self.is_closed() {
            return Err(AccountBridgePluginError::Unavailable);
        }
        let parsed = secret_bytes_to_token_set(token_set)?;
        let conn_str = connection_id.to_string();
        let req_id = Uuid::now_v7().to_string();
        let load = HostFrame::CredentialLoad {
            request_id: Uuid::now_v7().to_string(),
            connection_id: conn_str.clone(),
            connector: to_protocol_connector(connector),
            credential_generation,
            token_set: parsed,
        };
        let (_, reply) = self
            .supervisor
            .request_usage(
                &conn_str,
                load,
                HostFrame::Usage {
                    request_id: req_id.clone(),
                    connection_id: conn_str.clone(),
                    credential_generation,
                },
            )
            .await
            .map_err(|err| match err {
                AccountBridgeError::InvalidRequest("usage_timeout") => {
                    AccountBridgePluginError::Timeout
                }
                AccountBridgeError::InvalidRequest("usage_busy") => {
                    AccountBridgePluginError::Unavailable
                }
                other => map_supervisor_plugin_error(other),
            })?;
        match reply {
            PluginFrame::UsageResult { request_id, usage } => {
                if request_id == req_id {
                    Ok(usage)
                } else {
                    Err(AccountBridgePluginError::VendorFailure)
                }
            }
            PluginFrame::Error { code, .. } | PluginFrame::CredentialRejected { code, .. } => {
                Err(map_plugin_error_code(code, false))
            }
            PluginFrame::HelloOk { .. }
            | PluginFrame::LoginProgress { .. }
            | PluginFrame::LoginResult { .. }
            | PluginFrame::RefreshResult { .. }
            | PluginFrame::RevokeResult { .. }
            | PluginFrame::ModelsResult { .. }
            | PluginFrame::InferEvent { .. }
            | PluginFrame::InferEnd { .. } => Err(AccountBridgePluginError::VendorFailure),
        }
    }

    async fn revoke(
        &self,
        connection_id: Uuid,
        connector: AccountBridgeConnector,
        token_set: &SecretBytes,
    ) -> AccountBridgeRemoteRevocation {
        if self.is_closed() {
            return AccountBridgeRemoteRevocation::Failed;
        }
        let Ok(parsed) = secret_bytes_to_token_set(token_set) else {
            return AccountBridgeRemoteRevocation::Failed;
        };
        let conn_str = connection_id.to_string();
        let req_id = Uuid::now_v7().to_string();
        match self
            .supervisor
            .request(
                None,
                HostFrame::Revoke {
                    request_id: req_id.clone(),
                    connection_id: conn_str.clone(),
                    connector: to_protocol_connector(connector),
                    token_set: parsed,
                },
            )
            .await
        {
            Ok((_, frame)) => match frame {
                PluginFrame::RevokeResult {
                    request_id,
                    connection_id: reply_conn,
                    outcome,
                } => {
                    if request_id == req_id && reply_conn == conn_str {
                        match outcome {
                            RevokeOutcome::Revoked => AccountBridgeRemoteRevocation::Revoked,
                            RevokeOutcome::NotSupported => {
                                AccountBridgeRemoteRevocation::NotSupported
                            }
                            RevokeOutcome::Failed => AccountBridgeRemoteRevocation::Failed,
                        }
                    } else {
                        AccountBridgeRemoteRevocation::Failed
                    }
                }
                PluginFrame::HelloOk { .. }
                | PluginFrame::LoginProgress { .. }
                | PluginFrame::LoginResult { .. }
                | PluginFrame::RefreshResult { .. }
                | PluginFrame::ModelsResult { .. }
                | PluginFrame::UsageResult { .. }
                | PluginFrame::InferEvent { .. }
                | PluginFrame::InferEnd { .. }
                | PluginFrame::CredentialRejected { .. }
                | PluginFrame::Error { .. } => AccountBridgeRemoteRevocation::Failed,
            },
            Err(_) => AccountBridgeRemoteRevocation::Failed,
        }
    }
}

fn to_protocol_connector(connector: AccountBridgeConnector) -> Connector {
    match connector {
        AccountBridgeConnector::Openai => Connector::Openai,
        AccountBridgeConnector::Anthropic => Connector::Anthropic,
        AccountBridgeConnector::Xai => Connector::Xai,
        AccountBridgeConnector::Qwen => Connector::Qwen,
        AccountBridgeConnector::Kimi => Connector::Kimi,
        AccountBridgeConnector::Zai => Connector::Zai,
    }
}

fn map_login_challenge(challenge: LoginChallenge) -> AccountBridgePluginChallenge {
    match challenge {
        LoginChallenge::Browser { authorization_url } => {
            AccountBridgePluginChallenge::Browser { authorization_url }
        }
        LoginChallenge::DeviceCode {
            verification_url,
            user_code,
        } => AccountBridgePluginChallenge::DeviceCode {
            verification_url,
            user_code,
        },
    }
}

fn secret_bytes_to_token_set(secret: &SecretBytes) -> Result<TokenSet, AccountBridgePluginError> {
    let text = std::str::from_utf8(secret.expose())
        .map_err(|_| AccountBridgePluginError::VendorFailure)?;
    let value: Value =
        serde_json::from_str(text).map_err(|_| AccountBridgePluginError::VendorFailure)?;
    match value {
        Value::Object(map) => Ok(TokenSet(map)),
        _ => Err(AccountBridgePluginError::VendorFailure),
    }
}

fn map_supervisor_transport_error(error: AccountBridgeError) -> AccountBridgeTransportError {
    match error {
        AccountBridgeError::SourceBlocked { .. } => AccountBridgeTransportError::SourceBlocked,
        AccountBridgeError::ProcessExited { generation, .. } => {
            AccountBridgeTransportError::ProcessExited { generation }
        }
        AccountBridgeError::InvalidRequest(_) | AccountBridgeError::Frame(_) => {
            AccountBridgeTransportError::InvalidFrame
        }
    }
}

fn map_supervisor_plugin_error(error: AccountBridgeError) -> AccountBridgePluginError {
    match error {
        AccountBridgeError::SourceBlocked { .. } | AccountBridgeError::ProcessExited { .. } => {
            AccountBridgePluginError::Unavailable
        }
        AccountBridgeError::InvalidRequest(_) | AccountBridgeError::Frame(_) => {
            AccountBridgePluginError::VendorFailure
        }
    }
}

fn map_transport_error_code(code: ErrorCode) -> AccountBridgeErrorCode {
    match code {
        ErrorCode::InvalidRequest => AccountBridgeErrorCode::InvalidRequest,
        ErrorCode::ConnectorUnavailable => AccountBridgeErrorCode::ConnectorUnavailable,
        ErrorCode::CredentialMissing => AccountBridgeErrorCode::CredentialMissing,
        ErrorCode::CredentialExpired => AccountBridgeErrorCode::CredentialExpired,
        ErrorCode::CredentialInvalid => AccountBridgeErrorCode::CredentialInvalid,
        ErrorCode::LoginExpired => AccountBridgeErrorCode::LoginExpired,
        ErrorCode::Cancelled => AccountBridgeErrorCode::Cancelled,
        ErrorCode::RateLimited => AccountBridgeErrorCode::RateLimited,
        ErrorCode::UpstreamRejected => AccountBridgeErrorCode::UpstreamRejected,
        ErrorCode::UpstreamUnavailable => AccountBridgeErrorCode::UpstreamUnavailable,
        ErrorCode::Internal => AccountBridgeErrorCode::Internal,
    }
}

fn map_plugin_error_code(code: ErrorCode, is_login_poll: bool) -> AccountBridgePluginError {
    match code {
        ErrorCode::CredentialExpired => AccountBridgePluginError::CredentialExpired,
        ErrorCode::CredentialInvalid | ErrorCode::CredentialMissing => {
            AccountBridgePluginError::AuthInvalid
        }
        ErrorCode::LoginExpired => {
            if is_login_poll {
                AccountBridgePluginError::AuthInvalid
            } else {
                AccountBridgePluginError::Timeout
            }
        }
        ErrorCode::Cancelled => AccountBridgePluginError::Cancelled,
        ErrorCode::RateLimited | ErrorCode::UpstreamUnavailable => {
            AccountBridgePluginError::Unavailable
        }
        ErrorCode::InvalidRequest
        | ErrorCode::ConnectorUnavailable
        | ErrorCode::UpstreamRejected
        | ErrorCode::Internal => AccountBridgePluginError::VendorFailure,
    }
}

#[cfg(test)]
mod tests {
    use super::{ATTESTED_A2_2_PLUGIN_SHA256, matches_attested_plugin_sha256};

    #[test]
    fn r494_attested_a2_2_plugin_sha256_defaults_to_none_and_drops_on_binary_change() {
        assert!(ATTESTED_A2_2_PLUGIN_SHA256.is_none());
        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);
        assert!(!matches_attested_plugin_sha256(None, Some(&sha_a)));
        assert!(matches_attested_plugin_sha256(Some(&sha_a), Some(&sha_a)));
        assert!(!matches_attested_plugin_sha256(Some(&sha_a), Some(&sha_b)));
        assert!(!matches_attested_plugin_sha256(Some(&sha_a), None));
        assert!(!matches_attested_plugin_sha256(
            Some(&"A".repeat(64)),
            Some(&"A".repeat(64))
        ));
        assert!(!matches_attested_plugin_sha256(
            Some("short"),
            Some("short")
        ));
    }
}
