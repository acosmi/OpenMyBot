#[cfg(test)]
#[path = "oauth_mail_tests.rs"]
mod tests;

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::config::AccountId;
use crate::mail::MailError;
use crate::mail::imap_smtp::TlsTrust;
use crate::vault::LocalVault;

const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;
const EXPIRY_SKEW_SECS: u64 = 30;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VaultOAuthBundle {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    pub access_token: String,
    pub refresh_token: String,
    #[serde(default)]
    pub expires_at_epoch_secs: u64,
    #[serde(default)]
    pub granted_scopes: Vec<String>,
}

impl fmt::Debug for VaultOAuthBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultOAuthBundle")
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("access_token", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .field("expires_at_epoch_secs", &self.expires_at_epoch_secs)
            .field("granted_scopes", &self.granted_scopes)
            .finish()
    }
}

#[derive(Deserialize)]
struct TokenRefreshResponse {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    scope: Option<String>,
}

pub(crate) fn build_https_client(tls_trust: &TlsTrust) -> Result<reqwest::Client> {
    let mut roots = rustls::RootCertStore::empty();
    match tls_trust {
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
    let tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .tls_backend_preconfigured(tls)
        .timeout(HTTP_TIMEOUT)
        .build()
        .context("build OAuth/REST HTTPS client")
}

pub(crate) async fn read_bounded_bytes(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, MailError> {
    let mut out = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|err| {
        if err.is_timeout() {
            MailError::Timeout
        } else {
            MailError::Unavailable
        }
    })? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(MailError::Unavailable);
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub(crate) fn scope_matches(granted: &str, required: &str) -> bool {
    if granted.eq_ignore_ascii_case(required) {
        return true;
    }
    if let Some(suffix) = granted.rsplit('/').next()
        && suffix.eq_ignore_ascii_case(required)
    {
        return true;
    }
    false
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) struct OAuthTokenManager {
    account_id: AccountId,
    client_id: String,
    token_url: String,
    requested_scopes: Vec<String>,
    vault: Arc<LocalVault>,
    http: reqwest::Client,
    refresh_lock: tokio::sync::Mutex<()>,
}

impl OAuthTokenManager {
    pub fn new(
        account_id: AccountId,
        client_id: String,
        token_url: String,
        requested_scopes: Vec<String>,
        vault: Arc<LocalVault>,
        http: reqwest::Client,
    ) -> Self {
        Self {
            account_id,
            client_id,
            token_url,
            requested_scopes,
            vault,
            http,
            refresh_lock: tokio::sync::Mutex::new(()),
        }
    }

    pub fn load_bundle(&self) -> Result<VaultOAuthBundle, MailError> {
        let raw = self
            .vault
            .get_secret(self.account_id.as_str())
            .map_err(|_| MailError::AuthFailed)?;
        serde_json::from_str::<VaultOAuthBundle>(&raw).map_err(|_| MailError::AuthFailed)
    }

    pub fn granted_scopes(&self) -> Result<Vec<String>, MailError> {
        Ok(self.load_bundle()?.granted_scopes)
    }

    pub fn require_scope(&self, accepted: &[&str]) -> Result<(), MailError> {
        let bundle = self.load_bundle()?;
        let allowed = bundle
            .granted_scopes
            .iter()
            .any(|g| accepted.iter().any(|req| scope_matches(g, req)));
        if allowed {
            Ok(())
        } else {
            Err(MailError::InsufficientScope)
        }
    }

    pub async fn access_token(&self) -> Result<Zeroizing<String>, MailError> {
        let bundle = self.load_bundle()?;
        let now = now_epoch_secs();
        if !bundle.access_token.is_empty()
            && bundle.expires_at_epoch_secs > now.saturating_add(EXPIRY_SKEW_SECS)
        {
            return Ok(Zeroizing::new(bundle.access_token));
        }
        self.refresh_locked(Some(&bundle.access_token)).await
    }

    pub async fn refresh_after_401(
        &self,
        rejected_token: &str,
    ) -> Result<Zeroizing<String>, MailError> {
        self.refresh_locked(Some(rejected_token)).await
    }

    async fn refresh_locked(
        &self,
        stale_token: Option<&str>,
    ) -> Result<Zeroizing<String>, MailError> {
        let _guard = self.refresh_lock.lock().await;
        let mut bundle = self.load_bundle()?;
        let now = now_epoch_secs();
        if let Some(stale) = stale_token
            && !bundle.access_token.is_empty()
            && bundle.access_token != stale
            && bundle.expires_at_epoch_secs > now.saturating_add(EXPIRY_SKEW_SECS)
        {
            return Ok(Zeroizing::new(bundle.access_token));
        }
        if bundle.refresh_token.is_empty() {
            return Err(MailError::AuthFailed);
        }

        let mut form: Vec<(&str, String)> = vec![
            ("grant_type", "refresh_token".to_owned()),
            ("client_id", self.client_id.clone()),
            ("refresh_token", bundle.refresh_token.clone()),
        ];
        if let Some(secret) = &bundle.client_secret
            && !secret.is_empty()
        {
            form.push(("client_secret", secret.clone()));
        }
        if !self.requested_scopes.is_empty() {
            form.push(("scope", self.requested_scopes.join(" ")));
        }

        let resp = self
            .http
            .post(&self.token_url)
            .form(&form)
            .send()
            .await
            .map_err(|err| {
                if err.is_timeout() {
                    MailError::Timeout
                } else {
                    MailError::Unavailable
                }
            })?;

        let status = resp.status();
        let body = read_bounded_bytes(resp, MAX_TOKEN_RESPONSE_BYTES).await?;
        if !status.is_success() {
            if matches!(
                status,
                StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
            ) {
                return Err(MailError::AuthFailed);
            }
            return Err(MailError::Unavailable);
        }

        let parsed: TokenRefreshResponse =
            serde_json::from_slice(&body).map_err(|_| MailError::AuthFailed)?;
        if parsed.access_token.is_empty() {
            return Err(MailError::AuthFailed);
        }

        bundle.access_token = parsed.access_token;
        if let Some(rotated) = parsed.refresh_token
            && !rotated.is_empty()
        {
            bundle.refresh_token = rotated;
        }
        bundle.expires_at_epoch_secs = now.saturating_add(parsed.expires_in.unwrap_or(3600));
        if let Some(scope_str) = parsed.scope {
            let scopes: Vec<String> = scope_str.split_whitespace().map(str::to_owned).collect();
            if !scopes.is_empty() {
                bundle.granted_scopes = scopes;
            }
        }

        let serialized =
            Zeroizing::new(serde_json::to_string(&bundle).map_err(|_| MailError::Unavailable)?);
        self.vault
            .set_secret(self.account_id.as_str(), serialized)
            .map_err(|_| MailError::Unavailable)?;

        Ok(Zeroizing::new(bundle.access_token))
    }

    /// Executes an authorized REST request, refreshing once on HTTP 401.
    pub async fn execute_authorized<F>(
        &self,
        max_bytes: usize,
        mut build: F,
    ) -> Result<(StatusCode, Vec<u8>), MailError>
    where
        F: FnMut(&reqwest::Client, &str) -> reqwest::RequestBuilder,
    {
        let mut token = self.access_token().await?;
        for attempt in 0..2 {
            let resp = build(&self.http, token.as_str())
                .send()
                .await
                .map_err(|err| {
                    if err.is_timeout() {
                        MailError::Timeout
                    } else {
                        MailError::Unavailable
                    }
                })?;
            let status = resp.status();
            if status == StatusCode::UNAUTHORIZED && attempt == 0 {
                token = self.refresh_after_401(token.as_str()).await?;
                continue;
            }
            if status == StatusCode::UNAUTHORIZED {
                return Err(MailError::AuthFailed);
            }
            if status == StatusCode::FORBIDDEN {
                return Err(MailError::InsufficientScope);
            }
            if status == StatusCode::NOT_FOUND {
                return Err(MailError::NotFound);
            }
            if !status.is_success() {
                return Err(MailError::Unavailable);
            }
            let bytes = read_bounded_bytes(resp, max_bytes).await?;
            return Ok((status, bytes));
        }
        Err(MailError::AuthFailed)
    }

    /// Executes an authorized send POST. Only retries once on pre-delivery HTTP 401;
    /// any transport error, timeout, or 5xx/ambiguous failure returns `Ok(false)` (Unknown).
    pub async fn execute_send<F>(&self, mut build: F) -> bool
    where
        F: FnMut(&reqwest::Client, &str) -> reqwest::RequestBuilder,
    {
        let Ok(mut token) = self.access_token().await else {
            return false;
        };
        for attempt in 0..2 {
            let Ok(resp) = build(&self.http, token.as_str()).send().await else {
                return false;
            };
            let status = resp.status();
            if status == StatusCode::UNAUTHORIZED && attempt == 0 {
                let Ok(refreshed) = self.refresh_after_401(token.as_str()).await else {
                    return false;
                };
                token = refreshed;
                continue;
            }
            return status.is_success();
        }
        false
    }
}
