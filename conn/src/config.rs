use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::io::{self, BufRead as _};
use std::path::Path;
use std::str::FromStr;

use anyhow::{Context as _, Result, anyhow};
use axum::http::HeaderMap;
use axum::http::header::AUTHORIZATION;
use clap::ValueEnum;
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::net::Cidr;

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub(crate) struct AccountId(String);

impl AccountId {
    pub fn parse(raw: &str) -> Result<Self> {
        let valid = !raw.is_empty()
            && raw.len() <= 64
            && raw
                .as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && raw.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
            });
        anyhow::ensure!(valid, "invalid account_id");
        Ok(Self(raw.to_owned()))
    }

    pub fn synthetic_default() -> Self {
        Self("default".to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for AccountId {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl<'de> Deserialize<'de> for AccountId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for AccountId {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("AccountId")
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "minLength": 1,
            "maxLength": 64
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct EmailAddress(String);

impl EmailAddress {
    pub fn parse(raw: &str) -> Result<Self> {
        let valid = raw.len() <= 254
            && raw.bytes().all(|byte| byte.is_ascii_graphic())
            && raw.split_once('@').is_some_and(|(name, host)| {
                !name.is_empty() && !host.is_empty() && !host.contains('@')
            });
        anyhow::ensure!(valid, "invalid email address");
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn domain(&self) -> &str {
        self.0
            .split_once('@')
            .map(|(_, domain)| domain)
            .unwrap_or("localhost.invalid")
    }
}

impl fmt::Display for EmailAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for EmailAddress {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for EmailAddress {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("EmailAddress")
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "maxLength": 254
        })
    }
}

/// Bearer token validated once at the process/CLI boundary.
pub(crate) struct BearerSecret(Zeroizing<String>);

impl BearerSecret {
    pub fn parse(mut raw: Zeroizing<String>) -> Result<Self> {
        let trimmed_len = raw.trim_end_matches(['\n', '\r']).len();
        raw.truncate(trimmed_len);
        anyhow::ensure!(
            (24..=512).contains(&raw.len())
                && raw
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')),
            "bearer token must be 24–512 URL-safe ASCII characters"
        );
        Ok(Self(raw))
    }

    pub fn read_line(input: &mut impl io::BufRead) -> Result<Self> {
        let mut line = Zeroizing::new(String::new());
        io::Read::take(input, 515).read_line(&mut line)?;
        Self::parse(line)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn sha256(&self) -> [u8; 32] {
        Sha256::digest(self.0.as_bytes()).into()
    }
}

impl fmt::Debug for BearerSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BearerSecret(<redacted>)")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Access {
    Read,
    Write,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ApprovalMode {
    HostDelegated,
    #[default]
    GatewayEnforced,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ProviderKind {
    Synthetic,
    AliyunQiye,
    TencentExmail,
    Netease163,
    Netease126,
    NeteaseYeah,
    NeteaseQiye,
    Qq,
    GmailAppPassword,
    GmailApi,
    MicrosoftGraph,
    Custom,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OAuthProviderConfig {
    pub client_id: String,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub token_url: Option<String>,
    #[serde(default)]
    pub api_base_url: Option<String>,
}

fn validate_https_endpoint(raw: &str) -> Result<()> {
    let url = url::Url::parse(raw).context("invalid HTTPS endpoint URL")?;
    anyhow::ensure!(
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "endpoint must be a clean https:// URL without credentials or query"
    );
    Ok(())
}

impl OAuthProviderConfig {
    fn validate(&self, account_id: &AccountId) -> Result<()> {
        anyhow::ensure!(
            !self.client_id.is_empty()
                && self.client_id.len() <= 256
                && self.client_id.bytes().all(|b| b.is_ascii_graphic()),
            "invalid oauth.client_id for account {account_id}"
        );
        if let Some(tenant) = &self.tenant_id {
            anyhow::ensure!(
                !tenant.is_empty()
                    && tenant.len() <= 128
                    && tenant
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.')),
                "invalid oauth.tenant_id for account {account_id}"
            );
        }
        anyhow::ensure!(
            self.scopes.len() <= 32,
            "too many oauth.scopes for account {account_id}"
        );
        for scope in &self.scopes {
            anyhow::ensure!(
                !scope.is_empty()
                    && scope.len() <= 256
                    && scope.bytes().all(|b| b.is_ascii_graphic()),
                "invalid oauth scope for account {account_id}"
            );
        }
        if let Some(url) = &self.token_url {
            validate_https_endpoint(url)?;
        }
        if let Some(url) = &self.api_base_url {
            validate_https_endpoint(url)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TlsMode {
    ImplicitTls,
    StartTls,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EndpointConfig {
    pub host: String,
    pub port: u16,
    pub tls: TlsMode,
}

impl EndpointConfig {
    fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            !self.host.is_empty()
                && self.host.len() <= 253
                && self.host.bytes().all(|b| b.is_ascii_graphic())
                && !self.host.contains('/')
                && self.port != 0,
            "invalid mail endpoint configuration"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountProfile {
    pub account_id: AccountId,
    pub provider: ProviderKind,
    pub email: EmailAddress,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub imap: Option<EndpointConfig>,
    #[serde(default)]
    pub smtp: Option<EndpointConfig>,
    #[serde(default)]
    pub oauth: Option<OAuthProviderConfig>,
    #[serde(default)]
    pub send_imap_id: Option<bool>,
    #[serde(default)]
    pub smtp_auto_saves_to_sent: Option<bool>,
    #[serde(default)]
    pub approval_mode: ApprovalMode,
    #[serde(default)]
    pub drafts_folder: Option<String>,
    #[serde(default)]
    pub sent_folder: Option<String>,
}

impl AccountProfile {
    pub fn synthetic(
        account_id: AccountId,
        email: EmailAddress,
        approval_mode: ApprovalMode,
    ) -> Self {
        Self {
            account_id,
            provider: ProviderKind::Synthetic,
            email,
            display_name: None,
            imap: None,
            smtp: None,
            oauth: None,
            send_imap_id: None,
            smtp_auto_saves_to_sent: Some(true),
            approval_mode,
            drafts_folder: None,
            sent_folder: None,
        }
    }

    fn validate(&self) -> Result<()> {
        if let Some(name) = &self.display_name {
            anyhow::ensure!(
                !name.is_empty()
                    && name.chars().count() <= 120
                    && !name.chars().any(char::is_control),
                "invalid display_name for account {}",
                self.account_id
            );
        }
        if let Some(imap) = &self.imap {
            imap.validate()?;
        }
        if let Some(smtp) = &self.smtp {
            smtp.validate()?;
        }
        if self.provider == ProviderKind::Custom {
            anyhow::ensure!(
                self.imap.is_some() && self.smtp.is_some(),
                "custom provider account {} requires imap and smtp endpoints",
                self.account_id
            );
        }
        let is_oauth_provider = matches!(
            self.provider,
            ProviderKind::GmailApi | ProviderKind::MicrosoftGraph
        );
        if is_oauth_provider {
            let oauth = self.oauth.as_ref().ok_or_else(|| {
                anyhow!(
                    "OAuth provider account {} requires [accounts.oauth] configuration",
                    self.account_id
                )
            })?;
            oauth.validate(&self.account_id)?;
        } else {
            anyhow::ensure!(
                self.oauth.is_none(),
                "non-OAuth provider account {} must not specify oauth configuration",
                self.account_id
            );
        }
        for folder in [&self.drafts_folder, &self.sent_folder]
            .into_iter()
            .flatten()
        {
            anyhow::ensure!(
                !folder.is_empty() && folder.len() <= 256 && !folder.chars().any(char::is_control),
                "invalid folder override for account {}",
                self.account_id
            );
        }
        Ok(())
    }
}

fn default_true() -> bool {
    true
}

fn default_fetch_max_bytes() -> usize {
    512 * 1024
}

fn default_fetch_timeout_secs() -> u64 {
    20
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FetchConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_fetch_max_bytes")]
    pub max_bytes: usize,
    #[serde(default = "default_fetch_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub allow_cidrs: Vec<Cidr>,
}

impl Default for FetchConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_bytes: default_fetch_max_bytes(),
            timeout_secs: default_fetch_timeout_secs(),
            allow_cidrs: Vec::new(),
        }
    }
}

impl FetchConfig {
    fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            (1024..=2 * 1024 * 1024).contains(&self.max_bytes),
            "fetch.max_bytes must be between 1024 and 2097152"
        );
        anyhow::ensure!(
            (1..=60).contains(&self.timeout_secs),
            "fetch.timeout_secs must be between 1 and 60"
        );
        anyhow::ensure!(
            self.allow_cidrs.len() <= 32,
            "fetch.allow_cidrs supports at most 32 entries"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FeishuAccountConfig {
    pub account_id: AccountId,
    pub app_id: String,
    #[serde(default)]
    pub api_base_url: Option<String>,
    #[serde(default)]
    pub allow_cidrs: Vec<Cidr>,
}

impl FeishuAccountConfig {
    fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            !self.app_id.is_empty()
                && self.app_id.len() <= 128
                && self.app_id.bytes().all(|b| b.is_ascii_graphic()),
            "invalid feishu.app_id for account {}",
            self.account_id
        );
        if let Some(url) = &self.api_base_url {
            validate_https_endpoint(url)?;
        }
        anyhow::ensure!(
            self.allow_cidrs.len() <= 32,
            "feishu.allow_cidrs supports at most 32 entries"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NotionAccountConfig {
    pub account_id: AccountId,
    #[serde(default)]
    pub api_base_url: Option<String>,
    #[serde(default)]
    pub allow_cidrs: Vec<Cidr>,
}

impl NotionAccountConfig {
    fn validate(&self) -> Result<()> {
        if let Some(url) = &self.api_base_url {
            validate_https_endpoint(url)?;
        }
        anyhow::ensure!(
            self.allow_cidrs.len() <= 32,
            "notion.allow_cidrs supports at most 32 entries"
        );
        Ok(())
    }
}

/// Validated Aliyun region identifier (e.g. `cn-hangzhou`, `cn-shanghai`).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub(crate) struct RegionId(String);

impl RegionId {
    pub fn parse(raw: &str) -> Result<Self> {
        let bytes = raw.as_bytes();
        let valid = (2..=32).contains(&bytes.len())
            && bytes
                .first()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && bytes
                .last()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
            && !raw.contains("--");
        anyhow::ensure!(valid, "invalid aliyun region_id");
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RegionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RegionId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

impl JsonSchema for RegionId {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("RegionId")
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "minLength": 2,
            "maxLength": 32,
            "description": "Aliyun region identifier such as cn-hangzhou"
        })
    }
}

pub(crate) fn validate_aliyun_namespace(raw: &str) -> Result<()> {
    let valid = (2..=64).contains(&raw.len())
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    anyhow::ensure!(valid, "invalid aliyun namespace");
    Ok(())
}

fn default_aliyun_namespaces() -> Vec<String> {
    vec![
        "acs_ecs_dashboard".to_owned(),
        "acs_rds_dashboard".to_owned(),
    ]
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AliyunAccountConfig {
    pub account_id: AccountId,
    pub allowed_regions: Vec<RegionId>,
    #[serde(default = "default_aliyun_namespaces")]
    pub allowed_namespaces: Vec<String>,
    #[serde(default)]
    pub ecs_endpoint: Option<String>,
    #[serde(default)]
    pub cms_endpoint: Option<String>,
    #[serde(default)]
    pub allow_cidrs: Vec<Cidr>,
}

impl AliyunAccountConfig {
    fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            !self.allowed_regions.is_empty() && self.allowed_regions.len() <= 32,
            "aliyun.allowed_regions must contain 1..=32 regions for account {}",
            self.account_id
        );
        let mut seen_regions = HashSet::with_capacity(self.allowed_regions.len());
        for region in &self.allowed_regions {
            anyhow::ensure!(
                seen_regions.insert(region),
                "duplicate region {} for aliyun account {}",
                region,
                self.account_id
            );
        }
        anyhow::ensure!(
            !self.allowed_namespaces.is_empty() && self.allowed_namespaces.len() <= 32,
            "aliyun.allowed_namespaces must contain 1..=32 namespaces for account {}",
            self.account_id
        );
        let mut seen_ns = HashSet::with_capacity(self.allowed_namespaces.len());
        for ns in &self.allowed_namespaces {
            validate_aliyun_namespace(ns)?;
            anyhow::ensure!(
                seen_ns.insert(ns.as_str()),
                "duplicate namespace {} for aliyun account {}",
                ns,
                self.account_id
            );
        }
        if let Some(url) = &self.ecs_endpoint {
            validate_https_endpoint(url)?;
        }
        if let Some(url) = &self.cms_endpoint {
            validate_https_endpoint(url)?;
        }
        anyhow::ensure!(
            self.allow_cidrs.len() <= 32,
            "aliyun.allow_cidrs supports at most 32 entries"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BearerBindingConfig {
    pub name: String,
    pub access: Access,
    #[serde(default)]
    pub allowed_accounts: Vec<AccountId>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ServerConfig {
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AppConfig {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub accounts: Vec<AccountProfile>,
    #[serde(default)]
    pub bearers: Vec<BearerBindingConfig>,
    #[serde(default)]
    pub fetch: Option<FetchConfig>,
    #[serde(default)]
    pub feishu: Vec<FeishuAccountConfig>,
    #[serde(default)]
    pub notion: Vec<NotionAccountConfig>,
    #[serde(default)]
    pub aliyun: Vec<AliyunAccountConfig>,
}

impl AppConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).context("read gateway config file")?;
        Self::from_toml_str(&raw)
    }

    pub fn from_toml_str(raw: &str) -> Result<Self> {
        let config: Self = toml::from_str(raw).context("parse gateway TOML config")?;
        config.validate()?;
        Ok(config)
    }

    pub fn synthetic_default(approval_mode: ApprovalMode) -> Self {
        Self {
            server: ServerConfig::default(),
            accounts: vec![AccountProfile::synthetic(
                AccountId::synthetic_default(),
                EmailAddress::parse("sender@synthetic.invalid").expect("static fixture email"),
                approval_mode,
            )],
            bearers: Vec::new(),
            fetch: None,
            feishu: Vec::new(),
            notion: Vec::new(),
            aliyun: Vec::new(),
        }
    }

    pub fn fetch_enabled(&self) -> bool {
        self.fetch.as_ref().is_some_and(|cfg| cfg.enabled)
    }

    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            !self.accounts.is_empty()
                || self.fetch_enabled()
                || !self.feishu.is_empty()
                || !self.notion.is_empty()
                || !self.aliyun.is_empty(),
            "config must define at least one account or enabled connector"
        );
        for host in &self.server.allowed_hosts {
            validate_allowed_host(host)?;
        }
        if let Some(fetch) = &self.fetch {
            fetch.validate()?;
        }
        let mut account_ids = HashSet::with_capacity(
            self.accounts.len() + self.feishu.len() + self.notion.len() + self.aliyun.len(),
        );
        for account in &self.accounts {
            account.validate()?;
            anyhow::ensure!(
                account_ids.insert(account.account_id.clone()),
                "duplicate account_id: {}",
                account.account_id
            );
        }
        for feishu in &self.feishu {
            feishu.validate()?;
            anyhow::ensure!(
                account_ids.insert(feishu.account_id.clone()),
                "duplicate account_id: {}",
                feishu.account_id
            );
        }
        for notion in &self.notion {
            notion.validate()?;
            anyhow::ensure!(
                account_ids.insert(notion.account_id.clone()),
                "duplicate account_id: {}",
                notion.account_id
            );
        }
        for aliyun in &self.aliyun {
            aliyun.validate()?;
            anyhow::ensure!(
                account_ids.insert(aliyun.account_id.clone()),
                "duplicate account_id: {}",
                aliyun.account_id
            );
        }
        let mut bearer_names = HashSet::with_capacity(self.bearers.len());
        for bearer in &self.bearers {
            anyhow::ensure!(
                !bearer.name.is_empty()
                    && bearer.name.len() <= 64
                    && bearer
                        .name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
                "invalid bearer binding name"
            );
            anyhow::ensure!(
                bearer_names.insert(bearer.name.as_str()),
                "duplicate bearer binding name: {}",
                bearer.name
            );
            anyhow::ensure!(
                !bearer.allowed_accounts.is_empty() || self.fetch_enabled(),
                "bearer binding {} must allow at least one account",
                bearer.name
            );
            let mut seen = HashSet::with_capacity(bearer.allowed_accounts.len());
            for id in &bearer.allowed_accounts {
                anyhow::ensure!(
                    account_ids.contains(id),
                    "bearer binding {} references unknown account {}",
                    bearer.name,
                    id
                );
                anyhow::ensure!(
                    seen.insert(id),
                    "bearer binding {} lists duplicate account {}",
                    bearer.name,
                    id
                );
            }
        }
        Ok(())
    }

    pub fn account_ids(&self) -> Vec<AccountId> {
        self.accounts
            .iter()
            .map(|a| a.account_id.clone())
            .chain(self.feishu.iter().map(|f| f.account_id.clone()))
            .chain(self.notion.iter().map(|n| n.account_id.clone()))
            .chain(self.aliyun.iter().map(|a| a.account_id.clone()))
            .collect()
    }
}

pub(crate) fn validate_allowed_host(host: &str) -> Result<String> {
    let valid = !host.is_empty()
        && host.len() <= 259
        && host.bytes().all(|b| b.is_ascii_graphic())
        && !host.bytes().any(|b| matches!(b, b'/' | b'?' | b'#' | b'@'));
    anyhow::ensure!(valid, "invalid allowed host: {host}");
    Ok(host.to_owned())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SessionScope {
    pub access: Access,
    pub allowed_accounts: Vec<AccountId>,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum ScopeError {
    #[error("account_not_authorized")]
    Unauthorized,
    #[error("account_required")]
    Ambiguous { allowed: Vec<AccountId> },
}

impl SessionScope {
    pub fn new(access: Access, allowed_accounts: Vec<AccountId>) -> Result<Self> {
        anyhow::ensure!(
            !allowed_accounts.is_empty(),
            "session scope requires at least one account"
        );
        Self::new_allowing_empty(access, allowed_accounts)
    }

    pub fn new_allowing_empty(access: Access, allowed_accounts: Vec<AccountId>) -> Result<Self> {
        let mut seen = HashSet::with_capacity(allowed_accounts.len());
        for account in &allowed_accounts {
            anyhow::ensure!(
                seen.insert(account.clone()),
                "duplicate account in session scope: {account}"
            );
        }
        Ok(Self {
            access,
            allowed_accounts,
        })
    }

    pub fn resolve_in<V>(
        &self,
        requested: Option<&AccountId>,
        available: &BTreeMap<AccountId, V>,
    ) -> Result<AccountId, ScopeError> {
        match requested {
            Some(account) => {
                if self.allowed_accounts.contains(account) && available.contains_key(account) {
                    Ok(account.clone())
                } else {
                    Err(ScopeError::Unauthorized)
                }
            }
            None => {
                let authorized: Vec<AccountId> = self
                    .allowed_accounts
                    .iter()
                    .filter(|id| available.contains_key(*id))
                    .cloned()
                    .collect();
                match authorized.as_slice() {
                    [only] => Ok(only.clone()),
                    [] => Err(ScopeError::Unauthorized),
                    _ => Err(ScopeError::Ambiguous {
                        allowed: authorized,
                    }),
                }
            }
        }
    }
}

pub(crate) struct BearerEntry {
    hash: [u8; 32],
    pub scope: SessionScope,
}

pub(crate) struct BearerRegistry {
    entries: Vec<BearerEntry>,
}

impl BearerRegistry {
    pub fn from_pairs(pairs: Vec<(BearerSecret, SessionScope)>) -> Result<Self> {
        anyhow::ensure!(!pairs.is_empty(), "at least one bearer token is required");
        let mut entries: Vec<BearerEntry> = Vec::with_capacity(pairs.len());
        for (secret, scope) in pairs {
            let hash = secret.sha256();
            if entries
                .iter()
                .any(|existing| bool::from(existing.hash.ct_eq(&hash)))
            {
                return Err(anyhow!("bearer tokens must be distinct"));
            }
            entries.push(BearerEntry { hash, scope });
        }
        Ok(Self { entries })
    }

    pub fn read_write_pair(
        read: BearerSecret,
        write: BearerSecret,
        allowed_accounts: Vec<AccountId>,
    ) -> Result<Self> {
        Self::from_pairs(vec![
            (
                read,
                SessionScope::new(Access::Read, allowed_accounts.clone())?,
            ),
            (write, SessionScope::new(Access::Write, allowed_accounts)?),
        ])
    }

    pub fn entries(&self) -> &[BearerEntry] {
        &self.entries
    }

    /// Constant-time scan across all configured bearer hashes.
    pub fn authenticate(&self, headers: &HeaderMap) -> Option<usize> {
        let mut values = headers.get_all(AUTHORIZATION).iter();
        let (scheme, token) = values.next()?.to_str().ok()?.split_once(' ')?;
        if values.next().is_some() || !scheme.eq_ignore_ascii_case("Bearer") {
            return None;
        }
        let actual: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let mut matched: Option<usize> = None;
        for (index, entry) in self.entries.iter().enumerate() {
            if bool::from(actual.ct_eq(&entry.hash)) {
                matched = Some(index);
            }
        }
        matched
    }
}
