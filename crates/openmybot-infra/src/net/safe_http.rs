//! 唯一 HTTP safe dialer（v3 §6.2 / §7.5 / §10.5）。
//!
//! 这里把 SSRF 防线做成连接结构，而不是 URL 检查纪律：每一跳先解析 DNS，把所有候选地址
//! 过 [`EgressPolicy`]，随后 `TcpStream::connect` **直接接收选中的 `SocketAddr`**。TLS 的 SNI 与
//! HTTP `Host` 仍使用原始主机名，因此既验证正确证书，又不会在检查之后重新查询 DNS。
//!
//! 固定边界：
//!
//! - 最多 [`MAX_REDIRECTS`]（3）次 redirect，每一跳重新解析、校验并绑定；
//! - 默认拒绝 IANA 特殊用途、非全局单播、metadata、loopback、link-local、private/reserved；
//! - 唯一放行例外是管理员给出的**数值 CIDR** [`CidrAllowlist`]，不接受 hostname；
//! - 所有 credential header 只在同 origin redirect 保留，跨 origin 构造性删除；
//! - 带 secret body 的 POST 不跨 origin 做 307/308，301/302 的含混 POST 语义直接拒绝；
//! - 总墙钟与响应体大小在读取时执行，不先把无界 body 收进内存；
//! - HTTP/1 only，出网端无上游/系统代理、无自动 retry、无自动 redirect、无自动解压。
//!
//! TLS 使用 rustls 0.23 + ring provider + lockfile 固定的 Mozilla roots。ring **不是纯 Rust**：
//! 它的 C/汇编 build.rs 与 Windows 预生成对象见 W-7 delta audit；本模块只说明运行时边界，
//! 不用“Rust API”掩盖构建面的 C/FFI 事实。

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use http::header::{
    ACCEPT, AUTHORIZATION, CONNECTION, CONTENT_TYPE, HOST, HeaderName, HeaderValue, LOCATION,
};
use http::{HeaderMap, Method, Request, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Incoming};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use ipnet::IpNet;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpStream, lookup_host};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use url::{Position, Url};

/// 第一真源固定的 redirect 上限。
pub const MAX_REDIRECTS: usize = 3;

/// 单个受控 POST 的 request body 硬上限。
///
/// OIDC token form 远小于此值；先固定上限可防止未来消费者把本 dialer 当无界上传客户端。
pub const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024;
/// Provider JSON prompt/tool schema request 上限；与 OIDC form 的 64KiB 分开。
pub const MAX_JSON_REQUEST_BODY_BYTES: usize = 8 * 1024 * 1024;

const JSON_ACCEPT: &str = "application/json";
const FORM_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";
const JSON_CONTENT_TYPE: &str = "application/json";
const STREAM_ACCEPT: &str = "text/event-stream, application/json";
/// Idle TTL for the Desktop Local single-slot non-streaming HTTP/1.1 Keep-Alive lease
/// (`spec revision R495`). Lazily evicted on the next borrow; no background timer task.
const KEEP_ALIVE_IDLE_TTL: Duration = Duration::from_secs(30);

struct IdleHttp1Connection {
    origin: Origin,
    sender: http1::SendRequest<Full<Bytes>>,
    driver: AbortOnDrop,
    idle_since: tokio::time::Instant,
}

/// Opaque single-slot HTTP/1.1 Keep-Alive lease shared only by Desktop Local
/// `PostgresGatewayAccounts` across short-lived `GatewayTransportFactory` instances
/// (`spec revision R495`).
///
/// Server paths and `PostgresGatewayAccounts::new()` keep this disabled (`None`).
#[derive(Clone, Default)]
pub(crate) struct SafeHttpKeepAliveSlot {
    inner: Arc<std::sync::Mutex<Option<IdleHttp1Connection>>>,
}

impl SafeHttpKeepAliveSlot {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn take_matching(
        &self,
        origin: &Origin,
        now: tokio::time::Instant,
    ) -> Option<IdleHttp1Connection> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let candidate = guard.take()?;
        let fresh = now.saturating_duration_since(candidate.idle_since) < KEEP_ALIVE_IDLE_TTL;
        if fresh
            && candidate.origin == *origin
            && !candidate.sender.is_closed()
            && !candidate.driver.0.is_finished()
        {
            Some(candidate)
        } else {
            drop(candidate);
            None
        }
    }

    fn park(&self, conn: IdleHttp1Connection) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(conn);
    }

    #[cfg(test)]
    pub(crate) fn has_live_connection_for_test(&self) -> bool {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.as_ref().is_some_and(|conn| {
            tokio::time::Instant::now().saturating_duration_since(conn.idle_since)
                < KEEP_ALIVE_IDLE_TTL
                && !conn.sender.is_closed()
                && !conn.driver.0.is_finished()
        })
    }

    #[cfg(test)]
    pub(crate) fn expire_for_test(&self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(conn) = guard.as_mut()
            && let Some(past) = conn
                .idle_since
                .checked_sub(KEEP_ALIVE_IDLE_TTL + Duration::from_secs(1))
        {
            conn.idle_since = past;
        }
    }
}

struct ReusableHttp1Lease {
    origin: Origin,
    sender: http1::SendRequest<Full<Bytes>>,
}

/// safe dialer 的稳定、无载荷失败分类。
///
/// 不携带 URL、host、IP、header 或远端响应字节；协议 adapter 可把全部变体继续压成单一
/// `transport_unavailable`，避免把内网可达性暴露给 pre-auth 请求方。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SafeHttpError {
    #[error("safe_http_invalid_url")]
    InvalidUrl,
    #[error("safe_http_scheme_rejected")]
    SchemeRejected,
    #[error("safe_http_invalid_budget")]
    InvalidBudget,
    #[error("safe_http_invalid_header")]
    InvalidHeader,
    #[error("safe_http_invalid_allowlist")]
    InvalidAllowlist,
    #[error("safe_http_dns_unavailable")]
    DnsUnavailable,
    #[error("safe_http_destination_denied")]
    DestinationDenied,
    #[error("safe_http_connect_failed")]
    ConnectFailed,
    #[error("safe_http_peer_mismatch")]
    PeerMismatch,
    #[error("safe_http_tls_failed")]
    TlsFailed,
    #[error("safe_http_protocol_failed")]
    ProtocolFailed,
    #[error("safe_http_deadline_exceeded")]
    DeadlineExceeded,
    #[error("safe_http_response_too_large")]
    ResponseTooLarge,
    #[error("safe_http_stream_stalled")]
    StreamStalled,
    #[error("safe_http_redirect_invalid")]
    RedirectInvalid,
    #[error("safe_http_redirect_limit")]
    RedirectLimit,
    #[error("safe_http_redirect_method_rejected")]
    RedirectMethodRejected,
    #[error("safe_http_sensitive_redirect_rejected")]
    SensitiveRedirectRejected,
}

/// 允许的 URL scheme 面。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchemePolicy {
    /// OIDC discovery/JWKS/token 等凭据路径只许 HTTPS。
    HttpsOnly,
    /// 允许 HTTP 或 HTTPS；给受控内网 endpoint 与确定性网络测试使用。
    HttpOrHttps,
}

impl SchemePolicy {
    pub(crate) fn accepts(self, scheme: &str) -> bool {
        match self {
            Self::HttpsOnly => scheme == "https",
            Self::HttpOrHttps => matches!(scheme, "http" | "https"),
        }
    }
}

/// 一次请求的两项资源预算。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SafeHttpBudget {
    max_response_bytes: usize,
    timeout: Duration,
}

impl SafeHttpBudget {
    /// 建预算；零字节或零时长没有可兑现语义，直接拒绝。
    pub fn new(max_response_bytes: usize, timeout: Duration) -> Result<Self, SafeHttpError> {
        if max_response_bytes == 0 || timeout.is_zero() {
            return Err(SafeHttpError::InvalidBudget);
        }
        Ok(Self {
            max_response_bytes,
            timeout,
        })
    }

    #[must_use]
    pub const fn max_response_bytes(self) -> usize {
        self.max_response_bytes
    }

    #[must_use]
    pub const fn timeout(self) -> Duration {
        self.timeout
    }
}

/// 只允许数值网络的 CIDR allowlist。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CidrAllowlist {
    networks: Arc<[IpNet]>,
}

impl CidrAllowlist {
    /// 从规范形 CIDR 构造；拒绝裸 IP、hostname 与带 host bits 的非规范网络。
    pub fn parse_exact<'a>(
        entries: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, SafeHttpError> {
        let mut networks = BTreeSet::new();
        for raw in entries {
            if raw.is_empty() || raw.trim() != raw || raw.matches('/').count() != 1 {
                return Err(SafeHttpError::InvalidAllowlist);
            }
            let network = IpNet::from_str(raw).map_err(|_| SafeHttpError::InvalidAllowlist)?;
            if network.addr() != network.network() {
                return Err(SafeHttpError::InvalidAllowlist);
            }
            networks.insert(network);
        }
        Ok(Self {
            networks: networks.into_iter().collect(),
        })
    }

    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let canonical = ip.to_canonical();
        self.networks
            .iter()
            .any(|network| network.contains(&ip) || network.contains(&canonical))
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.networks.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.networks.is_empty()
    }
}

/// 默认拒绝特殊地址，只有精确 CIDR 可显式覆盖。
///
/// Desktop Local 宿主可显式启用窄策略 `allow_desktop_dns_benchmarking_tls_only`（`spec revision R494`），
/// 仅对每跳均为 `url::Host::Domain` 且经端到端 TLS（直连 `https`/`wss` + 内置 Mozilla `webpki_roots`，
/// 或代理 `CONNECT:443` 隧道）且 DNS 解析未混入其它私网/保留段的原生 IPv4 `198.18.0.0/15` 生效；
/// Server 与默认 `EgressPolicy` 保持永久为 `false`。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EgressPolicy {
    allowlist: CidrAllowlist,
    allow_desktop_dns_benchmarking_tls_only: bool,
}

impl EgressPolicy {
    #[must_use]
    pub const fn new(allowlist: CidrAllowlist) -> Self {
        Self {
            allowlist,
            allow_desktop_dns_benchmarking_tls_only: false,
        }
    }

    /// 仅限 Desktop Local 宿主显式启用窄 RFC 2544（`198.18.0.0/15`）域名 TLS 放行（`spec revision R494`）。
    /// 不改变 [`Self::permits`] 对裸 IP 或非 TLS 路径的默认拒绝；Server 路径必须保持 `false`。
    #[must_use]
    pub const fn with_desktop_dns_benchmarking_tls_only(mut self, enabled: bool) -> Self {
        self.allow_desktop_dns_benchmarking_tls_only = enabled;
        self
    }

    /// 返回当前策略是否启用了 Desktop Local 窄 RFC 2544 域名 TLS 放行。
    #[must_use]
    pub const fn allows_desktop_dns_benchmarking_tls_only(&self) -> bool {
        self.allow_desktop_dns_benchmarking_tls_only
    }

    #[must_use]
    pub fn permits(&self, ip: IpAddr) -> bool {
        self.allowlist.contains(ip) || is_default_global(ip.to_canonical())
    }
}

/// DNS 解析失败；无字段，防止把 resolver 原文跨边界传播。
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("safe_http_dns_unavailable")]
pub struct DnsUnavailable;

/// 可替换 resolver。生产实现只负责解析；IP 判定与端口覆盖永远由 [`SafeDialer`] 自己做。
#[async_trait]
pub trait DnsResolver: Send + Sync {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, DnsUnavailable>;
}

/// 系统 resolver；每次 redirect 都由 dialer 重新调用。
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemDnsResolver;

#[async_trait]
impl DnsResolver for SystemDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, DnsUnavailable> {
        lookup_host((host, port))
            .await
            .map(|addresses| addresses.collect())
            .map_err(|_| DnsUnavailable)
    }
}

/// `Authorization` 的不可打印容器。
pub struct AuthorizationValue(HeaderValue);

impl AuthorizationValue {
    /// HeaderValue 自身负责拒绝 CR/LF 与非法字节。
    pub fn parse(raw: &str) -> Result<Self, SafeHttpError> {
        let mut value = HeaderValue::from_str(raw).map_err(|_| SafeHttpError::InvalidHeader)?;
        value.set_sensitive(true);
        Ok(Self(value))
    }
}

/// Provider API key 的不可打印 header value；header 名由封闭方法决定，不接受调用方自由输入。
pub struct ProviderApiKeyValue(HeaderValue);

impl ProviderApiKeyValue {
    /// HeaderValue 拒绝 CR/LF/非法字节；空 key 由 provider config/source 在更早处拒绝。
    pub fn parse(raw: &str) -> Result<Self, SafeHttpError> {
        let mut value = HeaderValue::from_str(raw).map_err(|_| SafeHttpError::InvalidHeader)?;
        value.set_sensitive(true);
        Ok(Self(value))
    }
}

impl fmt::Debug for ProviderApiKeyValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ProviderApiKeyValue([REDACTED])")
    }
}

enum ProviderAuthentication {
    Anthropic(HeaderValue),
    Google(HeaderValue),
}

impl fmt::Debug for AuthorizationValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AuthorizationValue([REDACTED])")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SafeMethod {
    Get,
    PostForm,
    PostJson,
    McpGet,
    McpPost,
    McpDelete,
}

impl SafeMethod {
    const fn as_http(self) -> Method {
        match self {
            Self::Get | Self::McpGet => Method::GET,
            Self::PostForm | Self::PostJson | Self::McpPost => Method::POST,
            Self::McpDelete => Method::DELETE,
        }
    }
}

/// MCP's closed HTTP method subset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum McpHttpMethod {
    Get,
    Post,
    Delete,
}

#[derive(Clone, Copy)]
pub(crate) enum GatewayHttpMethod {
    GetJson,
    PostJson,
    PostForm,
}
#[derive(Clone, Copy)]
pub(crate) enum GatewayAccept {
    Json,
    EventStream,
}

/// 封闭请求计划。没有自由 method/header 名；敏感字段的 Debug 永远只显示长度。
pub struct SafeHttpRequest {
    url: Url,
    scheme_policy: SchemePolicy,
    method: SafeMethod,
    body: Bytes,
    authorization: Option<AuthorizationValue>,
    provider_authentication: Option<ProviderAuthentication>,
    protocol_headers: HeaderMap,
    gateway_accept: Option<GatewayAccept>,
    follow_redirects: bool,
    budget: SafeHttpBudget,
}

impl SafeHttpRequest {
    /// Closed SDK framing: HTTPS, no redirects, zeroizing body owner, two fixed Accept values.
    pub(crate) fn gateway(
        url: Url,
        method: GatewayHttpMethod,
        body: zeroize::Zeroizing<Vec<u8>>,
        authorization: Option<AuthorizationValue>,
        accept: GatewayAccept,
        budget: SafeHttpBudget,
    ) -> Result<Self, SafeHttpError> {
        validate_url(&url, SchemePolicy::HttpsOnly)?;
        let (method, cap) = match method {
            GatewayHttpMethod::GetJson => (SafeMethod::Get, 0),
            GatewayHttpMethod::PostJson => (SafeMethod::PostJson, MAX_JSON_REQUEST_BODY_BYTES),
            GatewayHttpMethod::PostForm => (SafeMethod::PostForm, MAX_REQUEST_BODY_BYTES),
        };
        if body.len() > cap {
            return Err(SafeHttpError::InvalidBudget);
        }
        Ok(Self {
            url,
            scheme_policy: SchemePolicy::HttpsOnly,
            method,
            body: Bytes::from_owner(body),
            authorization,
            provider_authentication: None,
            protocol_headers: HeaderMap::new(),
            gateway_accept: Some(accept),
            follow_redirects: false,
            budget,
        })
    }

    /// JSON GET（discovery/JWKS 与后续 provider metadata）。
    pub fn get(
        url: Url,
        scheme_policy: SchemePolicy,
        budget: SafeHttpBudget,
    ) -> Result<Self, SafeHttpError> {
        validate_url(&url, scheme_policy)?;
        Ok(Self {
            url,
            scheme_policy,
            method: SafeMethod::Get,
            body: Bytes::new(),
            authorization: None,
            provider_authentication: None,
            protocol_headers: HeaderMap::new(),
            gateway_accept: None,
            follow_redirects: true,
            budget,
        })
    }

    /// `application/x-www-form-urlencoded` POST（OIDC token endpoint）。
    pub fn post_form(
        url: Url,
        body: Vec<u8>,
        authorization: Option<AuthorizationValue>,
        budget: SafeHttpBudget,
    ) -> Result<Self, SafeHttpError> {
        Self::post_form_with_scheme(url, SchemePolicy::HttpsOnly, body, authorization, budget)
    }

    /// Scheme-explicit form POST. Production OAuth always passes `HttpsOnly`; the wider policy is
    /// reserved for loopback conformance servers reached through an explicit CIDR allowlist.
    pub(crate) fn post_form_with_scheme(
        url: Url,
        scheme_policy: SchemePolicy,
        body: Vec<u8>,
        authorization: Option<AuthorizationValue>,
        budget: SafeHttpBudget,
    ) -> Result<Self, SafeHttpError> {
        validate_url(&url, scheme_policy)?;
        if body.len() > MAX_REQUEST_BODY_BYTES {
            return Err(SafeHttpError::InvalidBudget);
        }
        Ok(Self {
            url,
            scheme_policy,
            method: SafeMethod::PostForm,
            body: Bytes::from(body),
            authorization,
            provider_authentication: None,
            protocol_headers: HeaderMap::new(),
            gateway_accept: None,
            follow_redirects: true,
            budget,
        })
    }

    /// One admitted OAuth refresh is one token POST. A redirect response is returned to the
    /// adapter without a second request, including same-origin 307/308 or a 303 GET conversion.
    pub(crate) fn oauth_refresh_form(
        url: Url,
        scheme_policy: SchemePolicy,
        body: Vec<u8>,
        authorization: Option<AuthorizationValue>,
        budget: SafeHttpBudget,
    ) -> Result<Self, SafeHttpError> {
        let mut request =
            Self::post_form_with_scheme(url, scheme_policy, body, authorization, budget)?;
        request.follow_redirects = false;
        Ok(request)
    }

    /// HTTPS JSON POST；provider stream 与 remote protocol request 使用。
    pub fn post_json(
        url: Url,
        body: Vec<u8>,
        authorization: Option<AuthorizationValue>,
        budget: SafeHttpBudget,
    ) -> Result<Self, SafeHttpError> {
        Self::post_json_with_scheme(url, SchemePolicy::HttpsOnly, body, authorization, budget)
    }

    /// 生产调用方传 `HttpsOnly`；`HttpOrHttps` 只供经出站策略白名单到达的回环服务器（渠道一致性测试）。
    pub fn post_json_with_scheme(
        url: Url,
        scheme_policy: SchemePolicy,
        body: Vec<u8>,
        authorization: Option<AuthorizationValue>,
        budget: SafeHttpBudget,
    ) -> Result<Self, SafeHttpError> {
        validate_url(&url, scheme_policy)?;
        if body.len() > MAX_JSON_REQUEST_BODY_BYTES {
            return Err(SafeHttpError::InvalidBudget);
        }
        Ok(Self {
            url,
            scheme_policy,
            method: SafeMethod::PostJson,
            body: Bytes::from(body),
            authorization,
            provider_authentication: None,
            protocol_headers: HeaderMap::new(),
            gateway_accept: None,
            follow_redirects: true,
            budget,
        })
    }

    /// MCP Streamable HTTP request. Only protocol-defined headers are accepted.
    pub(crate) fn mcp(
        url: Url,
        scheme_policy: SchemePolicy,
        method: McpHttpMethod,
        body: Vec<u8>,
        authorization: Option<AuthorizationValue>,
        mut protocol_headers: HeaderMap,
        budget: SafeHttpBudget,
    ) -> Result<Self, SafeHttpError> {
        validate_url(&url, scheme_policy)?;
        if protocol_headers.len() > 64
            || protocol_headers.iter().any(|(name, value)| {
                !is_allowed_mcp_header(name)
                    || value.as_bytes().len() > 8 * 1024
                    || value.as_bytes().contains(&0)
            })
        {
            return Err(SafeHttpError::InvalidHeader);
        }
        for value in protocol_headers.values_mut() {
            value.set_sensitive(true);
        }
        let safe_method = match method {
            McpHttpMethod::Get => SafeMethod::McpGet,
            McpHttpMethod::Post => SafeMethod::McpPost,
            McpHttpMethod::Delete => SafeMethod::McpDelete,
        };
        if (safe_method == SafeMethod::McpPost && body.len() > MAX_JSON_REQUEST_BODY_BYTES)
            || (safe_method != SafeMethod::McpPost && !body.is_empty())
        {
            return Err(SafeHttpError::InvalidBudget);
        }
        Ok(Self {
            url,
            scheme_policy,
            method: safe_method,
            body: Bytes::from(body),
            authorization,
            provider_authentication: None,
            protocol_headers,
            gateway_accept: None,
            follow_redirects: true,
            budget,
        })
    }

    /// 给需要 bearer/basic auth 的 GET；header 名固定为 `Authorization`。
    #[must_use]
    pub fn with_authorization(mut self, authorization: AuthorizationValue) -> Self {
        self.authorization = Some(authorization);
        self
    }

    /// Anthropic Messages 固定 `x-api-key` + stable API version；跨 origin redirect 同时删除。
    #[must_use]
    pub(crate) fn with_anthropic_api_key(mut self, api_key: ProviderApiKeyValue) -> Self {
        self.provider_authentication = Some(ProviderAuthentication::Anthropic(api_key.0));
        self
    }

    /// Google Generative AI 固定 `x-goog-api-key`；不把 key 放 query/URL/log。
    #[must_use]
    pub(crate) fn with_google_api_key(mut self, api_key: ProviderApiKeyValue) -> Self {
        self.provider_authentication = Some(ProviderAuthentication::Google(api_key.0));
        self
    }
}

impl fmt::Debug for SafeHttpRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SafeHttpRequest")
            .field("origin", &RedactedOrigin::from_url(&self.url))
            .field("method", &self.method)
            .field("body_bytes", &self.body.len())
            .field("has_authorization", &self.authorization.is_some())
            .field(
                "has_provider_authentication",
                &self.provider_authentication.is_some(),
            )
            .field("protocol_header_count", &self.protocol_headers.len())
            .field("budget", &self.budget)
            .finish()
    }
}

/// 最终（非 redirect）响应。Debug 不打印 headers/body。
pub struct SafeHttpResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl SafeHttpResponse {
    #[must_use]
    pub const fn status(&self) -> StatusCode {
        self.status
    }

    #[must_use]
    pub fn header(&self, name: &HeaderName) -> Option<&HeaderValue> {
        self.headers.get(name)
    }

    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    #[must_use]
    pub fn into_parts(self) -> (StatusCode, HeaderMap, Vec<u8>) {
        (self.status, self.headers, self.body)
    }
}

impl fmt::Debug for SafeHttpResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SafeHttpResponse")
            .field("status", &self.status)
            .field("header_count", &self.headers.len())
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

/// 最终 streaming response；body 只能经 bounded/stall-aware `next_chunk` 读取。
pub struct SafeHttpStreamResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Incoming,
    driver: Option<AbortOnDrop>,
    keep_alive_lease: Option<ReusableHttp1Lease>,
    eof_reached: bool,
    read_bytes: usize,
    max_bytes: usize,
}

impl SafeHttpStreamResponse {
    /// Move the complete map, retaining duplicate security/billing header values.
    pub(crate) fn take_headers(&mut self) -> HeaderMap {
        std::mem::take(&mut self.headers)
    }

    /// Narrow cancellation control for the gateway's unpolled-body deadline watcher.
    /// Aborting this handle drops only this response's HTTP/1 driver; it never reads the body.
    pub(crate) fn abort_handle(&self) -> tokio::task::AbortHandle {
        self.driver
            .as_ref()
            .expect("HTTP/1 driver remains owned until EOF return or drop")
            .0
            .abort_handle()
    }

    /// Return the paired HTTP/1.1 Keep-Alive `(SendRequest, JoinHandle)` lease to `slot` ONLY
    /// after body EOF was cleanly observed and the connection remains open (`spec revision R495`).
    /// Never called from `Drop`.
    pub(crate) fn return_reusable_connection(&mut self, slot: &SafeHttpKeepAliveSlot) {
        if !self.eof_reached {
            return;
        }
        let Some(lease) = self.keep_alive_lease.take() else {
            return;
        };
        let Some(driver) = self.driver.take() else {
            return;
        };
        if lease.sender.is_closed() || driver.0.is_finished() {
            return;
        }
        slot.park(IdleHttp1Connection {
            origin: lease.origin,
            sender: lease.sender,
            driver,
            idle_since: tokio::time::Instant::now(),
        });
    }

    /// HTTP status。
    #[must_use]
    pub const fn status(&self) -> StatusCode {
        self.status
    }

    /// 受控读取 response header。
    #[must_use]
    pub fn header(&self, name: &HeaderName) -> Option<&HeaderValue> {
        self.headers.get(name)
    }

    /// 下一 data frame；每次等待按真实 body read 间隔执行 stall timeout。
    pub async fn next_chunk(
        &mut self,
        stall_timeout: Option<Duration>,
    ) -> Result<Option<Bytes>, SafeHttpError> {
        if stall_timeout.is_some_and(|value| value.is_zero()) {
            return Err(SafeHttpError::InvalidBudget);
        }
        loop {
            let frame = match stall_timeout {
                Some(timeout) => tokio::time::timeout(timeout, self.body.frame())
                    .await
                    .map_err(|_| SafeHttpError::StreamStalled)?,
                None => self.body.frame().await,
            };
            let Some(frame) = frame else {
                self.eof_reached = true;
                return Ok(None);
            };
            let frame = frame.map_err(|_| SafeHttpError::ProtocolFailed)?;
            let Ok(chunk) = frame.into_data() else {
                continue;
            };
            self.read_bytes = self
                .read_bytes
                .checked_add(chunk.len())
                .ok_or(SafeHttpError::ResponseTooLarge)?;
            if self.read_bytes > self.max_bytes {
                return Err(SafeHttpError::ResponseTooLarge);
            }
            return Ok(Some(chunk));
        }
    }
}

impl fmt::Debug for SafeHttpStreamResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SafeHttpStreamResponse")
            .field("status", &self.status)
            .field("header_count", &self.headers.len())
            .field("read_bytes", &self.read_bytes)
            .field("max_bytes", &self.max_bytes)
            .finish()
    }
}

/// SafeDialer 为 `ws`/`wss` URL 建立的已验证双向字节流：`ws` 为直连已验证地址的 TCP，`wss` 为其上的
/// rustls 会话。WebSocket 握手与帧由调用方在本流上完成。`Debug` 只显示是否 TLS。
pub struct SafeStream(StreamTransport);

enum StreamTransport {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for SafeStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut self.get_mut().0 {
            StreamTransport::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            StreamTransport::Tls(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for SafeStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut self.get_mut().0 {
            StreamTransport::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            StreamTransport::Tls(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.get_mut().0 {
            StreamTransport::Plain(stream) => Pin::new(stream).poll_flush(cx),
            StreamTransport::Tls(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.get_mut().0 {
            StreamTransport::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            StreamTransport::Tls(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

impl fmt::Debug for SafeStream {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SafeStream")
            .field("tls", &matches!(self.0, StreamTransport::Tls(_)))
            .finish_non_exhaustive()
    }
}

/// 唯一网络实现。
#[derive(Clone)]
pub struct SafeDialer {
    resolver: Arc<dyn DnsResolver>,
    policy: EgressPolicy,
    tls: Arc<ClientConfig>,
}

impl fmt::Debug for SafeDialer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SafeDialer")
            .field("policy", &self.policy)
            .field("tls", &"rustls-ring/webpki-roots")
            .finish_non_exhaustive()
    }
}

impl SafeDialer {
    /// Clone this transport with a different explicit destination policy while preserving the
    /// resolver, TLS roots, and any host-level Desktop Local narrow RFC 2544 TLS override.
    /// This is used for per-resource policy, never caller-controlled request state; every redirect
    /// still resolves and re-checks through the cloned policy.
    #[must_use]
    pub(crate) fn with_egress_policy(&self, policy: EgressPolicy) -> Self {
        let allow_benchmarking = self.policy.allow_desktop_dns_benchmarking_tls_only
            || policy.allow_desktop_dns_benchmarking_tls_only;
        let policy = policy.with_desktop_dns_benchmarking_tls_only(allow_benchmarking);
        Self {
            resolver: self.resolver.clone(),
            policy,
            tls: self.tls.clone(),
        }
    }

    /// Resolve one URL and apply the exact current destination policy without opening a socket.
    /// Callers use this only as an early registration verdict; execute re-resolves every hop.
    pub async fn validate_destination(
        &self,
        url: &Url,
        scheme_policy: SchemePolicy,
    ) -> Result<(), SafeHttpError> {
        validate_url(url, scheme_policy)?;
        self.resolve_and_filter(url, ResolveMode::Direct)
            .await
            .map(|_| ())
    }

    /// Open a proxy hop only after the same fresh DNS/IP validation used by every protocol
    /// adapter. The returned socket is pinned to a vetted SocketAddr; no proxy resolver exists.
    /// Scope authentication, host/port policy, lifetimes and byte limits belong to scope_gateway.
    pub(super) async fn connect_proxy_hop(
        &self,
        url: &Url,
        is_connect: bool,
    ) -> Result<ProxyHop, SafeHttpError> {
        validate_url(url, SchemePolicy::HttpOrHttps)?;
        let mode = if is_connect {
            ResolveMode::ProxyConnect443Only
        } else {
            ResolveMode::ProxyPlainHttp
        };
        let addresses = self.resolve_and_filter(url, mode).await?;
        connect_validated(&addresses)
            .await
            .map(|(stream, _peer)| ProxyHop(stream))
    }

    /// 生产构造：系统 DNS + lockfile 固定的 Mozilla roots。
    #[must_use]
    pub fn new(policy: EgressPolicy) -> Self {
        Self::with_resolver(policy, Arc::new(SystemDnsResolver))
    }

    /// 注入 resolver；用于确定性重绑定/redirect 测试，也允许未来受控 resolver adapter。
    #[must_use]
    pub fn with_resolver(policy: EgressPolicy, resolver: Arc<dyn DnsResolver>) -> Self {
        Self {
            resolver,
            policy,
            tls: Arc::new(default_tls_config()),
        }
    }

    /// 增加显式 DER root。默认 roots 仍保留；调用方必须把证书配置当独立受审输入。
    pub fn with_extra_roots(
        policy: EgressPolicy,
        resolver: Arc<dyn DnsResolver>,
        roots: impl IntoIterator<Item = CertificateDer<'static>>,
    ) -> Result<Self, SafeHttpError> {
        let mut root_store = default_root_store();
        for root in roots {
            root_store.add(root).map_err(|_| SafeHttpError::TlsFailed)?;
        }
        Ok(Self {
            resolver,
            policy,
            tls: Arc::new(tls_config(root_store)),
        })
    }

    /// 执行整个 request + redirect chain；一个总 timeout 包住 DNS、connect、TLS、headers 与 body。
    pub async fn execute(
        &self,
        request: SafeHttpRequest,
    ) -> Result<SafeHttpResponse, SafeHttpError> {
        match tokio::time::timeout(request.budget.timeout(), self.execute_inner(request)).await {
            Ok(result) => result,
            Err(_) => Err(SafeHttpError::DeadlineExceeded),
        }
    }

    /// 打开 streaming body；budget timeout 只包 DNS/connect/TLS/redirect/headers，之后每个
    /// body read 由 `SafeHttpStreamResponse::next_chunk` 的真实 read 间隔 watchdog 负责。
    pub async fn execute_stream(
        &self,
        request: SafeHttpRequest,
    ) -> Result<SafeHttpStreamResponse, SafeHttpError> {
        match tokio::time::timeout(request.budget.timeout(), self.execute_stream_inner(request))
            .await
        {
            Ok(result) => result,
            Err(_) => Err(SafeHttpError::DeadlineExceeded),
        }
    }

    /// Desktop Local non-streaming gateway path supporting an optional single-slot HTTP/1.1
    /// Keep-Alive lease (`spec revision R495`). Falls back to standard `execute_stream` whenever
    /// no slot is supplied, redirects are enabled, or scheme is not HTTPS.
    pub(crate) async fn execute_stream_with_keep_alive(
        &self,
        request: SafeHttpRequest,
        slot: Option<&SafeHttpKeepAliveSlot>,
    ) -> Result<SafeHttpStreamResponse, SafeHttpError> {
        let Some(slot) = slot else {
            return self.execute_stream(request).await;
        };
        if request.follow_redirects || request.url.scheme() != "https" {
            return self.execute_stream(request).await;
        }
        match tokio::time::timeout(
            request.budget.timeout(),
            self.execute_stream_keep_alive_inner(request, slot),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(SafeHttpError::DeadlineExceeded),
        }
    }

    /// 为 `ws`/`wss` URL 建立已验证的双向字节流：与 `execute` 同一条解析 → 出站策略 → 直连已验证地址 →
    /// TLS（SNI 取原 host、peer 复核、ALPN http/1.1）路径；不重定向、不重试；`timeout` 包住 DNS、连接与
    /// TLS。WebSocket 握手与帧由调用方在返回的流上完成。生产调用方传 `HttpsOnly`（只收 `wss`）；
    /// `HttpOrHttps` 另收 `ws`，只供经出站策略白名单到达的回环服务器。
    pub async fn connect_websocket_stream(
        &self,
        url: &Url,
        scheme_policy: SchemePolicy,
        timeout: Duration,
    ) -> Result<SafeStream, SafeHttpError> {
        let tls = match url.scheme() {
            "ws" => false,
            "wss" => true,
            _ => return Err(SafeHttpError::SchemeRejected),
        };
        if !scheme_policy.accepts(if tls { "https" } else { "http" }) {
            return Err(SafeHttpError::SchemeRejected);
        }
        validate_url_shape(url)?;
        let connect = async {
            let addresses = self.resolve_and_filter(url, ResolveMode::Direct).await?;
            let (stream, peer) = connect_validated(&addresses).await?;
            Ok::<_, SafeHttpError>(SafeStream(if tls {
                StreamTransport::Tls(Box::new(self.connect_tls(url, stream, peer).await?))
            } else {
                StreamTransport::Plain(stream)
            }))
        };
        match tokio::time::timeout(timeout, connect).await {
            Ok(result) => result,
            Err(_) => Err(SafeHttpError::DeadlineExceeded),
        }
    }

    async fn execute_inner(
        &self,
        request: SafeHttpRequest,
    ) -> Result<SafeHttpResponse, SafeHttpError> {
        let (raw, budget) = self.follow_redirects(request).await?;
        let body = read_bounded_body(raw.body, budget.max_response_bytes()).await?;
        Ok(SafeHttpResponse {
            status: raw.status,
            headers: raw.headers,
            body,
        })
    }

    async fn execute_stream_inner(
        &self,
        request: SafeHttpRequest,
    ) -> Result<SafeHttpStreamResponse, SafeHttpError> {
        let (raw, budget) = self.follow_redirects(request).await?;
        if let Some(upper) = raw.body.size_hint().upper()
            && upper > budget.max_response_bytes() as u64
        {
            return Err(SafeHttpError::ResponseTooLarge);
        }
        Ok(SafeHttpStreamResponse {
            status: raw.status,
            headers: raw.headers,
            body: raw.body,
            driver: Some(raw._driver),
            keep_alive_lease: raw.keep_alive_lease,
            eof_reached: false,
            read_bytes: 0,
            max_bytes: budget.max_response_bytes(),
        })
    }

    async fn execute_stream_keep_alive_inner(
        &self,
        request: SafeHttpRequest,
        slot: &SafeHttpKeepAliveSlot,
    ) -> Result<SafeHttpStreamResponse, SafeHttpError> {
        validate_url(&request.url, request.scheme_policy)?;
        let origin = Origin::from_url(&request.url)?;
        let budget = request.budget;

        let raw = if let Some(mut idle) = slot.take_matching(&origin, tokio::time::Instant::now())
            && idle.sender.ready().await.is_ok()
        {
            // Zero-byte liveness check passed; send exactly once with zero transparent retry.
            let http_request = build_http_request_with_connection(&request, true)?;
            send_on_existing_http1(idle.sender, idle.driver, http_request, origin).await?
        } else {
            let resolved = self
                .resolve_and_filter(&request.url, ResolveMode::Direct)
                .await?;
            let (stream, peer) = connect_validated(&resolved).await?;
            let tls = self.connect_tls(&request.url, stream, peer).await?;
            let http_request = build_http_request_with_connection(&request, true)?;
            send_http1_with_lease(tls, http_request, Some(origin)).await?
        };

        if let Some(upper) = raw.body.size_hint().upper()
            && upper > budget.max_response_bytes() as u64
        {
            return Err(SafeHttpError::ResponseTooLarge);
        }
        Ok(SafeHttpStreamResponse {
            status: raw.status,
            headers: raw.headers,
            body: raw.body,
            driver: Some(raw._driver),
            keep_alive_lease: raw.keep_alive_lease,
            eof_reached: false,
            read_bytes: 0,
            max_bytes: budget.max_response_bytes(),
        })
    }

    async fn follow_redirects(
        &self,
        mut request: SafeHttpRequest,
    ) -> Result<(RawResponse, SafeHttpBudget), SafeHttpError> {
        let mut redirects = 0usize;

        loop {
            validate_url(&request.url, request.scheme_policy)?;
            let resolved = self
                .resolve_and_filter(&request.url, ResolveMode::Direct)
                .await?;
            let raw = self.send_one(&request, &resolved).await?;

            if !request.follow_redirects || !is_redirect(raw.status) {
                return Ok((raw, request.budget));
            }

            if redirects >= MAX_REDIRECTS {
                return Err(SafeHttpError::RedirectLimit);
            }
            redirects += 1;

            let location = raw
                .headers
                .get(LOCATION)
                .and_then(|value| value.to_str().ok())
                .ok_or(SafeHttpError::RedirectInvalid)?;
            let next = request
                .url
                .join(location)
                .map_err(|_| SafeHttpError::RedirectInvalid)?;
            validate_url(&next, request.scheme_policy)?;

            let same_origin = Origin::from_url(&request.url)? == Origin::from_url(&next)?;
            if !same_origin {
                request.authorization = None;
                request.provider_authentication = None;
                request.protocol_headers.clear();
            }

            match (request.method, raw.status) {
                (SafeMethod::Get | SafeMethod::McpGet, _) => {}
                (SafeMethod::PostForm | SafeMethod::PostJson, StatusCode::SEE_OTHER) => {
                    request.method = SafeMethod::Get;
                    request.body = Bytes::new();
                }
                (
                    SafeMethod::PostForm | SafeMethod::PostJson,
                    StatusCode::TEMPORARY_REDIRECT | StatusCode::PERMANENT_REDIRECT,
                ) => {
                    if !same_origin {
                        return Err(SafeHttpError::SensitiveRedirectRejected);
                    }
                }
                (
                    SafeMethod::PostForm | SafeMethod::PostJson,
                    StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND,
                ) => {
                    return Err(SafeHttpError::RedirectMethodRejected);
                }
                (SafeMethod::PostForm | SafeMethod::PostJson, _) => {
                    return Err(SafeHttpError::RedirectInvalid);
                }
                (SafeMethod::McpPost, StatusCode::SEE_OTHER) => {
                    request.method = SafeMethod::McpGet;
                    request.body = Bytes::new();
                }
                (
                    SafeMethod::McpPost,
                    StatusCode::TEMPORARY_REDIRECT | StatusCode::PERMANENT_REDIRECT,
                ) => {
                    if !same_origin {
                        return Err(SafeHttpError::SensitiveRedirectRejected);
                    }
                }
                (SafeMethod::McpPost, StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND) => {
                    return Err(SafeHttpError::RedirectMethodRejected);
                }
                (SafeMethod::McpPost, _) => return Err(SafeHttpError::RedirectInvalid),
                (
                    SafeMethod::McpDelete,
                    StatusCode::TEMPORARY_REDIRECT | StatusCode::PERMANENT_REDIRECT,
                ) if same_origin => {}
                (SafeMethod::McpDelete, _) => {
                    return Err(SafeHttpError::RedirectMethodRejected);
                }
            }

            request.url = next;
        }
    }

    async fn resolve_and_filter(
        &self,
        url: &Url,
        mode: ResolveMode,
    ) -> Result<Vec<SocketAddr>, SafeHttpError> {
        let port = url
            .port_or_known_default()
            .ok_or(SafeHttpError::InvalidUrl)?;

        // URL host_str keeps the brackets around IPv6. Match the typed host instead of treating
        // `[::1]` as a DNS name; numeric IPs never enter an alternate resolver path.
        let (is_domain, raw) = match url.host().ok_or(SafeHttpError::InvalidUrl)? {
            url::Host::Ipv4(ip) => (false, vec![SocketAddr::new(IpAddr::V4(ip), port)]),
            url::Host::Ipv6(ip) => (false, vec![SocketAddr::new(IpAddr::V6(ip), port)]),
            url::Host::Domain(host) => (
                true,
                self.resolver
                    .resolve(host, port)
                    .await
                    .map_err(|_| SafeHttpError::DnsUnavailable)?,
            ),
        };

        let tls_eligible = match mode {
            ResolveMode::Direct => matches!(url.scheme(), "https" | "wss"),
            ResolveMode::ProxyConnect443Only => url.scheme() == "https" && port == 443,
            ResolveMode::ProxyPlainHttp => false,
        };
        let allow_benchmarking =
            self.policy.allow_desktop_dns_benchmarking_tls_only && is_domain && tls_eligible;

        if allow_benchmarking
            && raw
                .iter()
                .any(|address| is_native_ipv4_benchmarking(address.ip()))
            && raw.iter().any(|address| {
                !self.policy.permits(address.ip()) && !is_native_ipv4_benchmarking(address.ip())
            })
        {
            return Err(SafeHttpError::DestinationDenied);
        }

        let mut unique = BTreeSet::new();
        for address in raw {
            let normalized = SocketAddr::new(address.ip(), port);
            let permitted = self.policy.permits(normalized.ip())
                || (allow_benchmarking && is_native_ipv4_benchmarking(normalized.ip()));
            if permitted {
                unique.insert(normalized);
            }
        }
        if unique.is_empty() {
            return Err(SafeHttpError::DestinationDenied);
        }
        Ok(unique.into_iter().collect())
    }

    async fn send_one(
        &self,
        request: &SafeHttpRequest,
        addresses: &[SocketAddr],
    ) -> Result<RawResponse, SafeHttpError> {
        let (stream, peer) = connect_validated(addresses).await?;
        let http_request = build_http_request(request)?;

        match request.url.scheme() {
            "http" => send_http1(stream, http_request).await,
            "https" => {
                send_http1(
                    self.connect_tls(&request.url, stream, peer).await?,
                    http_request,
                )
                .await
            }
            _ => Err(SafeHttpError::SchemeRejected),
        }
    }

    async fn connect_tls(
        &self,
        url: &Url,
        stream: TcpStream,
        peer: SocketAddr,
    ) -> Result<TlsStream<TcpStream>, SafeHttpError> {
        let server_name = match url.host().ok_or(SafeHttpError::InvalidUrl)? {
            url::Host::Ipv4(ip) => ServerName::IpAddress(IpAddr::V4(ip).into()),
            url::Host::Ipv6(ip) => ServerName::IpAddress(IpAddr::V6(ip).into()),
            url::Host::Domain(host) => {
                ServerName::try_from(host.to_owned()).map_err(|_| SafeHttpError::InvalidUrl)?
            }
        };
        let tls = TlsConnector::from(Arc::clone(&self.tls))
            .connect(server_name, stream)
            .await
            .map_err(|_| SafeHttpError::TlsFailed)?;
        // 正向对照连接绑定：TLS 包装后底层 peer 仍必须等于刚才实际连接的地址。
        if tls.get_ref().0.peer_addr().ok() != Some(peer) {
            return Err(SafeHttpError::PeerMismatch);
        }
        Ok(tls)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResolveMode {
    Direct,
    ProxyConnect443Only,
    ProxyPlainHttp,
}

/// Native IPv4 RFC 2544 benchmarking range (`198.18.0.0/15`). Deliberately excludes IPv4-mapped
/// IPv6 (`::ffff:198.18.x.x`) by matching only `IpAddr::V4`.
fn is_native_ipv4_benchmarking(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => u32::from(v4) & prefix_mask_v4(15) == 0xc612_0000,
        IpAddr::V6(_) => false,
    }
}

/// A freshly vetted, already connected hop. Only the sibling scope gateway consumes this type;
/// it cannot substitute a downstream socket or resolve the target for a second time.
pub(super) struct ProxyHop(TcpStream);

impl ProxyHop {
    pub(super) fn into_tunnel(self) -> TcpStream {
        self.0
    }

    pub(super) async fn http<B>(
        self,
    ) -> Result<
        (
            http1::SendRequest<B>,
            impl Future<Output = Result<(), hyper::Error>> + Send,
        ),
        SafeHttpError,
    >
    where
        B: Body<Data = Bytes> + Send + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let mut builder = http1::Builder::new();
        builder.max_headers(64).max_buf_size(32 * 1024);
        let (sender, connection) = builder
            .handshake(TokioIo::new(self.0))
            .await
            .map_err(|_| SafeHttpError::ProtocolFailed)?;
        Ok((sender, connection.with_upgrades()))
    }
}

struct RawResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Incoming,
    _driver: AbortOnDrop,
    keep_alive_lease: Option<ReusableHttp1Lease>,
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn connect_validated(
    addresses: &[SocketAddr],
) -> Result<(TcpStream, SocketAddr), SafeHttpError> {
    for address in addresses {
        if let Ok(stream) = TcpStream::connect(address).await {
            stream
                .set_nodelay(true)
                .map_err(|_| SafeHttpError::ConnectFailed)?;
            let peer = stream
                .peer_addr()
                .map_err(|_| SafeHttpError::ConnectFailed)?;
            if peer != *address {
                return Err(SafeHttpError::PeerMismatch);
            }
            return Ok((stream, peer));
        }
    }
    Err(SafeHttpError::ConnectFailed)
}

async fn send_http1<I>(io: I, request: Request<Full<Bytes>>) -> Result<RawResponse, SafeHttpError>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    send_http1_with_lease(io, request, None).await
}

async fn send_http1_with_lease<I>(
    io: I,
    request: Request<Full<Bytes>>,
    reusable_origin: Option<Origin>,
) -> Result<RawResponse, SafeHttpError>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, connection) = http1::handshake(TokioIo::new(io))
        .await
        .map_err(|_| SafeHttpError::ProtocolFailed)?;
    let driver = AbortOnDrop(tokio::spawn(async move {
        let _ = connection.await;
    }));
    match reusable_origin {
        Some(origin) => send_on_existing_http1(sender, driver, request, origin).await,
        None => {
            let mut sender = sender;
            let response = sender
                .send_request(request)
                .await
                .map_err(|_| SafeHttpError::ProtocolFailed)?;
            let (parts, body) = response.into_parts();
            Ok(RawResponse {
                status: parts.status,
                headers: parts.headers,
                body,
                _driver: driver,
                keep_alive_lease: None,
            })
        }
    }
}

async fn send_on_existing_http1(
    mut sender: http1::SendRequest<Full<Bytes>>,
    driver: AbortOnDrop,
    request: Request<Full<Bytes>>,
    origin: Origin,
) -> Result<RawResponse, SafeHttpError> {
    let response = sender
        .send_request(request)
        .await
        .map_err(|_| SafeHttpError::ProtocolFailed)?;
    let (parts, body) = response.into_parts();
    let keep_alive_lease =
        if parts.version == Version::HTTP_11 && !response_has_connection_close(&parts.headers) {
            Some(ReusableHttp1Lease { origin, sender })
        } else {
            None
        };
    Ok(RawResponse {
        status: parts.status,
        headers: parts.headers,
        body,
        _driver: driver,
        keep_alive_lease,
    })
}

fn response_has_connection_close(headers: &HeaderMap) -> bool {
    headers.get_all(CONNECTION).iter().any(|value| {
        value.to_str().ok().is_none_or(|raw| {
            raw.split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("close"))
        })
    })
}

fn build_http_request(request: &SafeHttpRequest) -> Result<Request<Full<Bytes>>, SafeHttpError> {
    build_http_request_with_connection(request, false)
}

fn build_http_request_with_connection(
    request: &SafeHttpRequest,
    keep_alive: bool,
) -> Result<Request<Full<Bytes>>, SafeHttpError> {
    let path = match request.url.query() {
        Some(query) => format!("{}?{query}", request.url.path()),
        None => request.url.path().to_owned(),
    };
    let authority = &request.url[Position::BeforeHost..Position::AfterPort];
    let accept = if let Some(accept) = request.gateway_accept {
        match accept {
            GatewayAccept::Json => JSON_ACCEPT,
            GatewayAccept::EventStream => "text/event-stream",
        }
    } else if matches!(
        request.method,
        SafeMethod::PostJson | SafeMethod::McpGet | SafeMethod::McpPost | SafeMethod::McpDelete
    ) {
        STREAM_ACCEPT
    } else {
        JSON_ACCEPT
    };

    let mut builder = Request::builder()
        .method(request.method.as_http())
        .uri(path)
        .header(HOST, authority)
        .header(CONNECTION, if keep_alive { "keep-alive" } else { "close" })
        .header(ACCEPT, accept);
    if request.method == SafeMethod::PostForm {
        builder = builder.header(CONTENT_TYPE, FORM_CONTENT_TYPE);
    } else if matches!(request.method, SafeMethod::PostJson | SafeMethod::McpPost) {
        builder = builder.header(CONTENT_TYPE, JSON_CONTENT_TYPE);
    }
    if let Some(authorization) = &request.authorization {
        builder = builder.header(AUTHORIZATION, authorization.0.clone());
    }
    match &request.provider_authentication {
        Some(ProviderAuthentication::Anthropic(api_key)) => {
            builder = builder
                .header("x-api-key", api_key.clone())
                .header("anthropic-version", "2023-06-01");
        }
        Some(ProviderAuthentication::Google(api_key)) => {
            builder = builder.header("x-goog-api-key", api_key.clone());
        }
        None => {}
    }
    for (name, value) in &request.protocol_headers {
        builder = builder.header(name, value.clone());
    }
    builder
        .body(Full::new(request.body.clone()))
        .map_err(|_| SafeHttpError::ProtocolFailed)
}

fn is_allowed_mcp_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "mcp-session-id" | "mcp-protocol-version" | "last-event-id" | "mcp-method" | "mcp-name"
    ) || name.as_str().starts_with("mcp-param-")
}

async fn read_bounded_body(mut body: Incoming, max_bytes: usize) -> Result<Vec<u8>, SafeHttpError> {
    if let Some(upper) = body.size_hint().upper()
        && upper > max_bytes as u64
    {
        return Err(SafeHttpError::ResponseTooLarge);
    }

    let mut output =
        BytesMut::with_capacity(body.size_hint().lower().min(max_bytes as u64) as usize);
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| SafeHttpError::ProtocolFailed)?;
        let Ok(chunk) = frame.into_data() else {
            continue;
        };
        if chunk.len() > max_bytes.saturating_sub(output.len()) {
            return Err(SafeHttpError::ResponseTooLarge);
        }
        output.extend_from_slice(&chunk);
    }
    Ok(output.to_vec())
}

fn default_root_store() -> RootCertStore {
    RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
}

fn default_tls_config() -> ClientConfig {
    tls_config(default_root_store())
}

fn tls_config(roots: RootCertStore) -> ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring provider 必须支持 rustls 安全默认协议版本")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.enable_early_data = false;
    config
}

fn validate_url(url: &Url, policy: SchemePolicy) -> Result<(), SafeHttpError> {
    if !policy.accepts(url.scheme()) {
        return Err(SafeHttpError::SchemeRejected);
    }
    validate_url_shape(url)
}

fn validate_url_shape(url: &Url) -> Result<(), SafeHttpError> {
    if url.cannot_be_a_base()
        || url.host_str().is_none()
        || url.port_or_known_default().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(SafeHttpError::InvalidUrl);
    }
    Ok(())
}

fn is_redirect(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Origin {
    scheme: String,
    host: String,
    port: u16,
}

impl Origin {
    fn from_url(url: &Url) -> Result<Self, SafeHttpError> {
        Ok(Self {
            scheme: url.scheme().to_owned(),
            host: url
                .host_str()
                .ok_or(SafeHttpError::InvalidUrl)?
                .to_ascii_lowercase(),
            port: url
                .port_or_known_default()
                .ok_or(SafeHttpError::InvalidUrl)?,
        })
    }
}

struct RedactedOrigin(Option<Origin>);

impl RedactedOrigin {
    fn from_url(url: &Url) -> Self {
        Self(Origin::from_url(url).ok())
    }
}

impl fmt::Debug for RedactedOrigin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Some(origin) => formatter
                .debug_struct("Origin")
                .field("scheme", &origin.scheme)
                .field("host", &origin.host)
                .field("port", &origin.port)
                .finish(),
            None => formatter.write_str("Origin([INVALID])"),
        }
    }
}

/// 当前 IANA registry 口径下默认可直接出网的地址。
///
/// Rust 1.98 的 `IpAddr::is_global` 仍是 unstable（本轮编译探针 E0658），不能把 nightly API
/// 当闸门。这里显式编码 IANA 非 global 特殊段，并给 192.0.0.0/24、2001::/23 内的 global
/// 例外更具体优先级。未来 IANA 表变化必须同批改测试与 W-7 delta audit。
fn is_default_global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_default_global_v4(ip),
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return is_default_global_v4(mapped);
            }
            is_default_global_v6(ip)
        }
    }
}

fn is_default_global_v4(ip: Ipv4Addr) -> bool {
    // IANA 对 192.0.0.0/24 的两个更具体 global 例外。
    if ip == Ipv4Addr::new(192, 0, 0, 9) || ip == Ipv4Addr::new(192, 0, 0, 10) {
        return true;
    }

    const DENIED: &[(u32, u8)] = &[
        (0x0000_0000, 8),  // 0.0.0.0/8 this network
        (0x0a00_0000, 8),  // RFC1918
        (0x6440_0000, 10), // shared 100.64/10
        (0x7f00_0000, 8),  // loopback
        (0xa9fe_0000, 16), // link-local + cloud metadata
        (0xac10_0000, 12), // RFC1918
        (0xc000_0000, 24), // IETF protocol assignments
        (0xc000_0200, 24), // TEST-NET-1
        (0xc058_6300, 24), // deprecated 6to4 relay anycast
        (0xc0a8_0000, 16), // RFC1918
        (0xc612_0000, 15), // benchmarking
        (0xc633_6400, 24), // TEST-NET-2
        (0xcb00_7100, 24), // TEST-NET-3
        (0xe000_0000, 4),  // multicast
        (0xf000_0000, 4),  // reserved + limited broadcast
    ];
    !DENIED.iter().any(|(network, prefix)| {
        let mask = prefix_mask_v4(*prefix);
        u32::from(ip) & mask == *network & mask
    })
}

fn is_default_global_v6(ip: Ipv6Addr) -> bool {
    let bits = u128::from(ip);

    // IANA global special-purpose exception outside 2000::/3.
    if in_v6(
        bits,
        u128::from(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0)),
        96,
    ) {
        return true;
    }

    // 2001::/23 默认 non-global，但 IANA 登记了这些更具体 global 例外。
    const GLOBAL_2001_EXCEPTIONS: &[(u128, u8)] = &[
        (0x2001_0001_0000_0000_0000_0000_0000_0001, 128),
        (0x2001_0001_0000_0000_0000_0000_0000_0002, 128),
        (0x2001_0001_0000_0000_0000_0000_0000_0003, 128),
        (0x2001_0003_0000_0000_0000_0000_0000_0000, 32),
        (0x2001_0004_0112_0000_0000_0000_0000_0000, 48),
        (0x2001_0020_0000_0000_0000_0000_0000_0000, 28),
        (0x2001_0030_0000_0000_0000_0000_0000_0000, 28),
    ];
    if GLOBAL_2001_EXCEPTIONS
        .iter()
        .any(|(network, prefix)| in_v6(bits, *network, *prefix))
    {
        return true;
    }

    if !in_v6(bits, 0x2000_0000_0000_0000_0000_0000_0000_0000, 3) {
        return false;
    }

    const DENIED: &[(u128, u8)] = &[
        (0x2001_0000_0000_0000_0000_0000_0000_0000, 23), // IETF assignments
        (0x2001_0db8_0000_0000_0000_0000_0000_0000, 32), // documentation
        (0x2002_0000_0000_0000_0000_0000_0000_0000, 16), // 6to4 / N/A global
        (0x3fff_0000_0000_0000_0000_0000_0000_0000, 20), // documentation
    ];
    !DENIED
        .iter()
        .any(|(network, prefix)| in_v6(bits, *network, *prefix))
}

const fn prefix_mask_v4(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

const fn in_v6(address: u128, network: u128, prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    };
    address & mask == network & mask
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use rustls::ServerConfig;
    use rustls::pki_types::PrivateKeyDer;
    use std::collections::{BTreeMap, VecDeque};
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    // 非生产、无权利价值的确定性 TLS 测试夹具。Ed25519 leaf key 只用于本模块本机
    // listener；leaf SAN=idp.test，有效期 2026-08-23..2126-07-30。DER SHA-256：
    // CA   =970905ad73afdd141288d1514fe7a3fad797175d76b9b441b4d7bc676e7c2831
    // leaf =556c31a229840bdbf65f9dc61d57b5fef0d78d6d964c1d44045ca0c4ab85e404
    // key  =030f6b90183f789c7b9c51fc57622f3e8d35e06e0a608f91c467c9e91877cea8
    const TEST_CA_DER_BASE64: &str = "MIIBYTCCAROgAwIBAgIUV2Gyaxvee9eFEK3h9B3MJM3RdHMwBQYDK2VwMB0xGzAZBgNVBAMMEk9wZW5Cb3QgVzcgVGVzdCBDQTAgFw0yNjA4MjMxNzIxNTNaGA8yMTI2MDczMDE3MjE1M1owHTEbMBkGA1UEAwwST3BlbkJvdCBXNyBUZXN0IENBMCowBQYDK2VwAyEApgBzSV/LoqKcnUaH8XyHAyeVHmSdWzs/pG1QLsZtLXujYzBhMB0GA1UdDgQWBBRGuULlFEmfV4B1pDoFKLlyG87ckjAfBgNVHSMEGDAWgBRGuULlFEmfV4B1pDoFKLlyG87ckjAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAFBgMrZXADQQAhZqm1u2PwIPUkIhbQpjQhEbNUYoF2Abyx+fdXyy5b0QRLqnEK/8DY350B6fiQHd7a6BEa+qN+qhUQNauulgwB";
    const TEST_LEAF_DER_BASE64: &str = "MIIBgDCCATKgAwIBAgIUWFITT9Bap6fPTrUyiQds6m7YbW4wBQYDK2VwMB0xGzAZBgNVBAMMEk9wZW5Cb3QgVzcgVGVzdCBDQTAgFw0yNjA4MjMxNzIxNTNaGA8yMTI2MDczMDE3MjE1M1owEzERMA8GA1UEAwwIaWRwLnRlc3QwKjAFBgMrZXADIQDUfQYU3Rio5WectHhNXvjIzi67mD9xT6HD7WzyBqMdIKOBizCBiDAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATATBgNVHREEDDAKgghpZHAudGVzdDAdBgNVHQ4EFgQU7WAFDj1TPql991Rys+6HvGt+f2kwHwYDVR0jBBgwFoAURrlC5RRJn1eAdaQ6BSi5chvO3JIwBQYDK2VwA0EAhqOV0ZqpgZsjy3YMiwb4D94mGVQmVikza22FtbWfcC2F4b1GV0YKYCOwdIN9ruFVxguKPy//7tlCnuSzoUzkBQ==";
    const TEST_KEY_DER_BASE64: &str =
        "MC4CAQAwBQYDK2VwBCIEIIhvzdQUg5xdTDZfBbx3RK3yTMHjMv2r8AJ5/hgshUDa";

    fn budget(max: usize) -> SafeHttpBudget {
        SafeHttpBudget::new(max, Duration::from_secs(2)).unwrap()
    }

    fn loopback_policy() -> EgressPolicy {
        EgressPolicy::new(CidrAllowlist::parse_exact(["127.0.0.1/32", "::1/128"]).unwrap())
    }

    #[test]
    fn iana_global_examples_are_allowed() {
        for raw in [
            "1.1.1.1",
            "8.8.8.8",
            "192.0.0.9",
            "192.0.0.10",
            "192.31.196.1",
            "192.52.193.1",
            "192.175.48.1",
            "64:ff9b::1",
            "2001:1::1",
            "2001:1::2",
            "2001:1::3",
            "2001:3::1",
            "2001:4:112::1",
            "2001:20::1",
            "2001:30::1",
            "2001:4860:4860::8888",
            "2620:4f:8000::1",
        ] {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(is_default_global(ip), "{raw} 应按 IANA 为 global");
        }
    }

    #[test]
    fn every_relevant_iana_non_global_family_is_denied() {
        for raw in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "192.0.0.8",
            "192.0.0.170",
            "192.0.2.1",
            "192.88.99.2",
            "192.168.0.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "64:ff9b:1::1",
            "100::1",
            "100:0:0:1::1",
            "2001::1",
            "2001:2::1",
            "2001:db8::1",
            "2002::1",
            "3fff::1",
            "5f00::1",
            "fc00::1",
            "fe80::1",
            "ff02::1",
        ] {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(!is_default_global(ip), "{raw} 必须默认拒绝");
        }
    }

    #[test]
    fn exact_cidr_is_the_only_override_and_mapped_ipv4_cannot_bypass_it() {
        let allowlist =
            CidrAllowlist::parse_exact(["10.0.0.0/24", "::ffff:127.0.0.1/128"]).unwrap();
        let policy = EgressPolicy::new(allowlist);
        assert!(policy.permits("10.0.0.7".parse().unwrap()));
        assert!(!policy.permits("10.0.1.7".parse().unwrap()));
        assert!(policy.permits("::ffff:127.0.0.1".parse().unwrap()));

        for invalid in ["localhost", "127.0.0.1", " 127.0.0.1/32", "10.0.0.7/24"] {
            assert_eq!(
                CidrAllowlist::parse_exact([invalid]),
                Err(SafeHttpError::InvalidAllowlist)
            );
        }
    }

    #[test]
    fn request_shape_rejects_credentials_fragments_and_wrong_scheme() {
        let b = budget(1024);
        for raw in [
            "https://user@example.com/",
            "https://example.com/#fragment",
            "file:///etc/passwd",
            "mailto:admin@example.com",
        ] {
            let url = Url::parse(raw).unwrap();
            assert!(SafeHttpRequest::get(url, SchemePolicy::HttpsOnly, b).is_err());
        }
        let http = Url::parse("http://example.com/").unwrap();
        assert_eq!(
            SafeHttpRequest::get(http, SchemePolicy::HttpsOnly, b).unwrap_err(),
            SafeHttpError::SchemeRejected
        );
    }

    #[tokio::test]
    async fn loopback_is_denied_without_exact_allowlist_and_works_with_it() {
        let (url, server) = one_response_server("200 OK", &[], b"ok", Duration::ZERO).await;
        let request =
            SafeHttpRequest::get(url.clone(), SchemePolicy::HttpOrHttps, budget(32)).unwrap();
        let denied = SafeDialer::new(EgressPolicy::default())
            .execute(request)
            .await;
        assert_eq!(denied.unwrap_err(), SafeHttpError::DestinationDenied);

        let request = SafeHttpRequest::get(url, SchemePolicy::HttpOrHttps, budget(32)).unwrap();
        let response = SafeDialer::new(loopback_policy())
            .execute(request)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.body(), b"ok");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn body_limit_is_enforced_while_reading() {
        let (url, server) = one_response_server("200 OK", &[], &[b'x'; 65], Duration::ZERO).await;
        let request = SafeHttpRequest::get(url, SchemePolicy::HttpOrHttps, budget(64)).unwrap();
        let result = SafeDialer::new(loopback_policy()).execute(request).await;
        assert_eq!(result.unwrap_err(), SafeHttpError::ResponseTooLarge);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn total_deadline_includes_waiting_for_response_headers() {
        let (url, server) =
            one_response_server("200 OK", &[], b"late", Duration::from_millis(150)).await;
        let request = SafeHttpRequest::get(
            url,
            SchemePolicy::HttpOrHttps,
            SafeHttpBudget::new(32, Duration::from_millis(30)).unwrap(),
        )
        .unwrap();
        let result = SafeDialer::new(loopback_policy()).execute(request).await;
        assert_eq!(result.unwrap_err(), SafeHttpError::DeadlineExceeded);
        server.await.unwrap();
    }

    #[derive(Default)]
    struct ScriptedResolver {
        answers: Mutex<BTreeMap<String, VecDeque<Vec<SocketAddr>>>>,
        calls: Mutex<Vec<String>>,
    }

    impl ScriptedResolver {
        fn push(&self, host: &str, answer: Vec<SocketAddr>) {
            self.answers
                .lock()
                .unwrap()
                .entry(host.to_owned())
                .or_default()
                .push_back(answer);
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl DnsResolver for ScriptedResolver {
        async fn resolve(&self, host: &str, _port: u16) -> Result<Vec<SocketAddr>, DnsUnavailable> {
            self.calls.lock().unwrap().push(host.to_owned());
            self.answers
                .lock()
                .unwrap()
                .get_mut(host)
                .and_then(VecDeque::pop_front)
                .ok_or(DnsUnavailable)
        }
    }

    #[tokio::test]
    async fn tls_uses_the_original_hostname_for_verification_while_connecting_the_vetted_ip() {
        let (address, certificate, server) = tls_response_server().await;
        let resolver = Arc::new(ScriptedResolver::default());
        resolver.push("idp.test", vec![address]);
        let url = Url::parse(&format!("https://idp.test:{}/metadata", address.port())).unwrap();
        let request = SafeHttpRequest::get(url, SchemePolicy::HttpsOnly, budget(32)).unwrap();
        let dialer =
            SafeDialer::with_extra_roots(loopback_policy(), resolver.clone(), [certificate])
                .unwrap();
        let response = dialer.execute(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.body(), b"tls-ok");
        assert_eq!(resolver.calls(), vec!["idp.test"]);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_trusted_certificate_for_another_hostname_is_still_rejected() {
        let (address, certificate, server) = tls_response_server().await;
        let resolver = Arc::new(ScriptedResolver::default());
        resolver.push("other.test", vec![address]);
        let url = Url::parse(&format!("https://other.test:{}/metadata", address.port())).unwrap();
        let request = SafeHttpRequest::get(url, SchemePolicy::HttpsOnly, budget(32)).unwrap();
        let dialer =
            SafeDialer::with_extra_roots(loopback_policy(), resolver.clone(), [certificate])
                .unwrap();
        let result = dialer.execute(request).await;
        assert_eq!(result.unwrap_err(), SafeHttpError::TlsFailed);
        assert_eq!(resolver.calls(), vec!["other.test"]);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn every_redirect_reresolves_and_rebinding_to_private_is_denied() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_request(&mut stream).await;
            stream
                .write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
        });

        let resolver = Arc::new(ScriptedResolver::default());
        resolver.push("rebind.test", vec![address]);
        resolver.push(
            "rebind.test",
            vec![SocketAddr::new("10.0.0.9".parse().unwrap(), address.port())],
        );
        let url = Url::parse(&format!("http://rebind.test:{}/start", address.port())).unwrap();
        let request = SafeHttpRequest::get(url, SchemePolicy::HttpOrHttps, budget(32)).unwrap();
        let result = SafeDialer::with_resolver(loopback_policy(), resolver.clone())
            .execute(request)
            .await;
        assert_eq!(result.unwrap_err(), SafeHttpError::DestinationDenied);
        assert_eq!(resolver.calls(), vec!["rebind.test", "rebind.test"]);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn every_sensitive_header_is_stripped_on_cross_origin_redirect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            let first_request = read_request(&mut first).await;
            assert!(
                first_request
                    .to_ascii_lowercase()
                    .contains("authorization: bearer secret")
            );
            assert!(first_request.contains("x-api-key: anthropic-secret"));
            assert!(first_request.contains("anthropic-version: 2023-06-01"));
            let location = format!("http://beta.test:{}/final", address.port());
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            first.write_all(response.as_bytes()).await.unwrap();

            let (mut second, _) = listener.accept().await.unwrap();
            let second_request = read_request(&mut second).await;
            assert!(
                !second_request
                    .to_ascii_lowercase()
                    .contains("authorization:")
            );
            assert!(!second_request.contains("x-api-key:"));
            assert!(!second_request.contains("anthropic-version:"));
            second
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
        });

        let resolver = Arc::new(ScriptedResolver::default());
        resolver.push("alpha.test", vec![address]);
        resolver.push("beta.test", vec![address]);
        let url = Url::parse(&format!("http://alpha.test:{}/start", address.port())).unwrap();
        let request = SafeHttpRequest::get(url, SchemePolicy::HttpOrHttps, budget(32))
            .unwrap()
            .with_authorization(AuthorizationValue::parse("Bearer secret").unwrap())
            .with_anthropic_api_key(ProviderApiKeyValue::parse("anthropic-secret").unwrap());
        let response = SafeDialer::with_resolver(loopback_policy(), resolver.clone())
            .execute(request)
            .await
            .unwrap();
        assert_eq!(response.body(), b"ok");
        assert_eq!(resolver.calls(), vec!["alpha.test", "beta.test"]);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_fourth_redirect_is_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for index in 0..=MAX_REDIRECTS {
                let (mut stream, _) = listener.accept().await.unwrap();
                read_request(&mut stream).await;
                let response = format!(
                    "HTTP/1.1 302 Found\r\nLocation: /{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    index + 1
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let url = Url::parse(&format!("http://127.0.0.1:{}/0", address.port())).unwrap();
        let request = SafeHttpRequest::get(url, SchemePolicy::HttpOrHttps, budget(32)).unwrap();
        let result = SafeDialer::new(loopback_policy()).execute(request).await;
        assert_eq!(result.unwrap_err(), SafeHttpError::RedirectLimit);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn streaming_json_post_preserves_headers_and_reads_real_body_chunks() {
        let (url, server) = chunked_stream_server(vec![
            (Duration::ZERO, b"data: one\n\n".as_slice()),
            (Duration::from_millis(20), b"data: two\n\n".as_slice()),
        ])
        .await;
        let request = SafeHttpRequest::post_json_with_scheme(
            url,
            SchemePolicy::HttpOrHttps,
            br#"{"stream":true}"#.to_vec(),
            Some(AuthorizationValue::parse("Bearer provider-secret").unwrap()),
            budget(1024),
        )
        .unwrap();
        let mut response = SafeDialer::new(loopback_policy())
            .execute_stream(request)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut output = Vec::new();
        while let Some(chunk) = response
            .next_chunk(Some(Duration::from_millis(100)))
            .await
            .unwrap()
        {
            output.extend(chunk);
        }
        assert_eq!(output, b"data: one\n\ndata: two\n\n");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn streaming_body_stall_and_total_size_are_distinct_fail_closed_errors() {
        let (stall_url, stall_server) = chunked_stream_server(vec![(
            Duration::from_millis(100),
            b"data: late\n\n".as_slice(),
        )])
        .await;
        let request = SafeHttpRequest::post_json_with_scheme(
            stall_url,
            SchemePolicy::HttpOrHttps,
            b"{}".to_vec(),
            None,
            budget(1024),
        )
        .unwrap();
        let mut response = SafeDialer::new(loopback_policy())
            .execute_stream(request)
            .await
            .unwrap();
        assert_eq!(
            response.next_chunk(Some(Duration::from_millis(20))).await,
            Err(SafeHttpError::StreamStalled)
        );
        drop(response);
        stall_server.await.unwrap();

        let (large_url, large_server) =
            chunked_stream_server(vec![(Duration::ZERO, b"12345".as_slice())]).await;
        let request = SafeHttpRequest::post_json_with_scheme(
            large_url,
            SchemePolicy::HttpOrHttps,
            b"{}".to_vec(),
            None,
            budget(4),
        )
        .unwrap();
        let mut response = SafeDialer::new(loopback_policy())
            .execute_stream(request)
            .await
            .unwrap();
        assert_eq!(
            response.next_chunk(Some(Duration::from_secs(1))).await,
            Err(SafeHttpError::ResponseTooLarge)
        );
        large_server.await.unwrap();
    }

    async fn chunked_stream_server(
        chunks: Vec<(Duration, &'static [u8])>,
    ) -> (Url, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_request(&mut stream).await.to_ascii_lowercase();
            assert!(request.starts_with("post "));
            assert!(request.contains("content-type: application/json"));
            assert!(request.contains("accept: text/event-stream, application/json"));
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            for (delay, chunk) in chunks {
                tokio::time::sleep(delay).await;
                let header = format!("{:x}\r\n", chunk.len());
                if let Err(error) = stream.write_all(header.as_bytes()).await {
                    assert_peer_closed_after_client_outcome(error);
                    return;
                }
                if let Err(error) = stream.write_all(chunk).await {
                    assert_peer_closed_after_client_outcome(error);
                    return;
                }
                if let Err(error) = stream.write_all(b"\r\n").await {
                    assert_peer_closed_after_client_outcome(error);
                    return;
                }
                if let Err(error) = stream.flush().await {
                    assert_peer_closed_after_client_outcome(error);
                    return;
                }
            }
            let _ = stream.write_all(b"0\r\n\r\n").await;
        });
        (
            Url::parse(&format!("http://127.0.0.1:{}/v1/responses", address.port())).unwrap(),
            server,
        )
    }

    async fn one_response_server(
        status: &'static str,
        headers: &'static [(&'static str, &'static str)],
        body: &'static [u8],
        delay: Duration,
    ) -> (Url, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_request(&mut stream).await;
            tokio::time::sleep(delay).await;
            let mut response = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n", body.len());
            for (name, value) in headers {
                response.push_str(name);
                response.push_str(": ");
                response.push_str(value);
                response.push_str("\r\n");
            }
            response.push_str("Connection: close\r\n\r\n");
            if let Err(error) = stream.write_all(response.as_bytes()).await {
                assert_peer_closed_after_client_outcome(error);
                return;
            }
            if let Err(error) = stream.write_all(body).await {
                assert_peer_closed_after_client_outcome(error);
            }
        });
        (
            Url::parse(&format!("http://127.0.0.1:{}/", address.port())).unwrap(),
            server,
        )
    }

    fn assert_peer_closed_after_client_outcome(error: std::io::Error) {
        assert!(
            matches!(
                error.kind(),
                std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
            ),
            "测试服务端只允许客户端先完成/超时后的对端关闭，实际：{error}"
        );
    }

    fn test_tls_acceptor() -> (TlsAcceptor, CertificateDer<'static>) {
        let root = CertificateDer::from(BASE64_STANDARD.decode(TEST_CA_DER_BASE64).unwrap());
        let certificate =
            CertificateDer::from(BASE64_STANDARD.decode(TEST_LEAF_DER_BASE64).unwrap());
        let key =
            PrivateKeyDer::try_from(BASE64_STANDARD.decode(TEST_KEY_DER_BASE64).unwrap()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut server_config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], key)
            .unwrap();
        server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        (TlsAcceptor::from(Arc::new(server_config)), root)
    }

    async fn tls_response_server() -> (SocketAddr, CertificateDer<'static>, JoinHandle<()>) {
        let (acceptor, root) = test_tls_acceptor();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let Ok(mut tls) = acceptor.accept(stream).await else {
                return;
            };
            read_tls_request(&mut tls).await;
            tls.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\ntls-ok",
            )
            .await
            .unwrap();
        });
        (address, root, server)
    }

    async fn read_request(stream: &mut TcpStream) -> String {
        let mut bytes = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let count = stream.read(&mut chunk).await.unwrap();
            if count == 0 {
                break;
            }
            bytes.extend_from_slice(&chunk[..count]);
            if bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        String::from_utf8(bytes).unwrap()
    }

    async fn read_tls_request<S>(stream: &mut S) -> String
    where
        S: AsyncRead + Unpin,
    {
        let mut bytes = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let count = stream.read(&mut chunk).await.unwrap();
            if count == 0 {
                break;
            }
            bytes.extend_from_slice(&chunk[..count]);
            if bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn post_json_with_scheme_accepts_http_url_under_http_or_https() {
        let request = SafeHttpRequest::post_json_with_scheme(
            Url::parse("http://127.0.0.1:1/x").unwrap(),
            SchemePolicy::HttpOrHttps,
            b"{}".to_vec(),
            None,
            budget(1024),
        )
        .unwrap();
        assert_eq!(request.method, SafeMethod::PostJson);
        assert!(request.follow_redirects);
        assert_eq!(request.scheme_policy, SchemePolicy::HttpOrHttps);
    }

    #[test]
    fn post_json_with_scheme_rejects_http_url_under_https_only() {
        let result = SafeHttpRequest::post_json_with_scheme(
            Url::parse("http://127.0.0.1:1/x").unwrap(),
            SchemePolicy::HttpsOnly,
            b"{}".to_vec(),
            None,
            budget(1024),
        );
        assert_eq!(result.unwrap_err(), SafeHttpError::SchemeRejected);
    }

    #[test]
    fn post_json_remains_https_only() {
        let http = SafeHttpRequest::post_json(
            Url::parse("http://127.0.0.1:1/x").unwrap(),
            b"{}".to_vec(),
            None,
            budget(1024),
        );
        assert_eq!(http.unwrap_err(), SafeHttpError::SchemeRejected);
        let https = SafeHttpRequest::post_json(
            Url::parse("https://127.0.0.1:1/x").unwrap(),
            b"{}".to_vec(),
            None,
            budget(1024),
        )
        .unwrap();
        assert_eq!(https.scheme_policy, SchemePolicy::HttpsOnly);
    }

    #[tokio::test]
    async fn http_json_post_with_scheme_reaches_loopback_server() {
        const BODY: &[u8] = br#"{"chat_id":42,"text":"hello"}"#;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            let mut chunk = [0u8; 1024];
            let header_end = loop {
                let count = stream.read(&mut chunk).await.unwrap();
                assert_ne!(count, 0);
                bytes.extend_from_slice(&chunk[..count]);
                if let Some(index) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                    break index + 4;
                }
            };
            while bytes.len() < header_end + BODY.len() {
                let count = stream.read(&mut chunk).await.unwrap();
                assert_ne!(count, 0);
                bytes.extend_from_slice(&chunk[..count]);
            }
            let head = String::from_utf8(bytes[..header_end].to_vec())
                .unwrap()
                .to_ascii_lowercase();
            assert!(head.starts_with("post /bot/sendmessage "));
            assert!(head.contains("content-type: application/json"));
            assert_eq!(&bytes[header_end..], BODY);
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
                )
                .await
                .unwrap();
        });
        let request = SafeHttpRequest::post_json_with_scheme(
            Url::parse(&format!(
                "http://127.0.0.1:{}/bot/sendMessage",
                address.port()
            ))
            .unwrap(),
            SchemePolicy::HttpOrHttps,
            BODY.to_vec(),
            None,
            budget(1024),
        )
        .unwrap();
        let response = SafeDialer::new(loopback_policy())
            .execute(request)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.body(), br#"{"ok":true}"#);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn websocket_stream_round_trips_ws_bytes_to_a_loopback_echo() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut echo = [0u8; 16];
            stream.read_exact(&mut echo).await.unwrap();
            stream.write_all(&echo).await.unwrap();
            stream.flush().await.unwrap();
        });
        let url = Url::parse(&format!(
            "ws://127.0.0.1:{}/ws?device_id=secret-device&service_id=7",
            address.port()
        ))
        .unwrap();
        let mut stream = SafeDialer::new(loopback_policy())
            .connect_websocket_stream(&url, SchemePolicy::HttpOrHttps, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(format!("{stream:?}"), "SafeStream { tls: false, .. }");
        stream.write_all(b"vetted-ws-bytes!").await.unwrap();
        stream.flush().await.unwrap();
        let mut echoed = [0u8; 16];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"vetted-ws-bytes!");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn websocket_stream_accepts_only_wss_under_https_only() {
        let resolver = Arc::new(ScriptedResolver::default());
        let dialer = SafeDialer::with_resolver(loopback_policy(), resolver.clone());
        let ws = Url::parse("ws://loop.test:1/ws").unwrap();
        let result = dialer
            .connect_websocket_stream(&ws, SchemePolicy::HttpsOnly, Duration::from_secs(2))
            .await;
        assert_eq!(result.unwrap_err(), SafeHttpError::SchemeRejected);
        assert!(resolver.calls().is_empty());

        let wss = Url::parse("wss://loop.test:1/ws").unwrap();
        let result = dialer
            .connect_websocket_stream(&wss, SchemePolicy::HttpsOnly, Duration::from_secs(2))
            .await;
        assert_eq!(result.unwrap_err(), SafeHttpError::DnsUnavailable);
        assert_eq!(resolver.calls(), vec!["loop.test"]);
    }

    #[tokio::test]
    async fn websocket_stream_rejects_other_schemes_and_malformed_urls() {
        let resolver = Arc::new(ScriptedResolver::default());
        let dialer = SafeDialer::with_resolver(loopback_policy(), resolver.clone());
        for (raw, expected) in [
            ("http://loop.test/", SafeHttpError::SchemeRejected),
            ("https://loop.test/", SafeHttpError::SchemeRejected),
            ("ftp://loop.test/", SafeHttpError::SchemeRejected),
            ("file:///etc/passwd", SafeHttpError::SchemeRejected),
            ("wss://user@loop.test/", SafeHttpError::InvalidUrl),
            ("wss://user:pw@loop.test/", SafeHttpError::InvalidUrl),
            ("ws://loop.test/#fragment", SafeHttpError::InvalidUrl),
        ] {
            let url = Url::parse(raw).unwrap();
            let result = dialer
                .connect_websocket_stream(&url, SchemePolicy::HttpOrHttps, Duration::from_secs(2))
                .await;
            assert_eq!(result.unwrap_err(), expected, "{raw}");
        }
        assert!(resolver.calls().is_empty());
    }

    #[tokio::test]
    async fn websocket_stream_denies_unlisted_destinations_without_connecting() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let loopback = Url::parse(&format!("ws://127.0.0.1:{port}/")).unwrap();
        let result = SafeDialer::new(EgressPolicy::default())
            .connect_websocket_stream(&loopback, SchemePolicy::HttpOrHttps, Duration::from_secs(2))
            .await;
        assert_eq!(result.unwrap_err(), SafeHttpError::DestinationDenied);

        let resolver = Arc::new(ScriptedResolver::default());
        resolver.push(
            "private.test",
            vec![
                SocketAddr::new("10.0.0.9".parse().unwrap(), port),
                SocketAddr::new("169.254.169.254".parse().unwrap(), port),
            ],
        );
        let private = Url::parse(&format!("ws://private.test:{port}/")).unwrap();
        let result = SafeDialer::with_resolver(loopback_policy(), resolver.clone())
            .connect_websocket_stream(&private, SchemePolicy::HttpOrHttps, Duration::from_secs(2))
            .await;
        assert_eq!(result.unwrap_err(), SafeHttpError::DestinationDenied);
        assert_eq!(resolver.calls(), vec!["private.test"]);
        // 若有连接，内核已在方法返回前完成三次握手，accept 会立即就绪；超时即证明未连接。
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn websocket_stream_timeout_covers_an_unanswered_tls_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut chunk = [0u8; 1024];
            while let Ok(count) = stream.read(&mut chunk).await {
                if count == 0 {
                    break;
                }
            }
        });
        let resolver = Arc::new(ScriptedResolver::default());
        resolver.push("idp.test", vec![address]);
        let url = Url::parse(&format!("wss://idp.test:{}/ws", address.port())).unwrap();
        let result = SafeDialer::with_resolver(loopback_policy(), resolver)
            .connect_websocket_stream(&url, SchemePolicy::HttpsOnly, Duration::from_millis(50))
            .await;
        assert_eq!(result.unwrap_err(), SafeHttpError::DeadlineExceeded);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn wss_stream_verifies_the_original_hostname_with_http11_alpn_over_the_vetted_ip() {
        let (acceptor, root) = test_tls_acceptor();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(stream).await.unwrap();
            assert_eq!(tls.get_ref().1.server_name(), Some("idp.test"));
            assert_eq!(
                tls.get_ref().1.alpn_protocol(),
                Some(b"http/1.1".as_slice())
            );
            let mut echo = [0u8; 16];
            tls.read_exact(&mut echo).await.unwrap();
            tls.write_all(&echo).await.unwrap();
            tls.flush().await.unwrap();
        });
        let resolver = Arc::new(ScriptedResolver::default());
        resolver.push("idp.test", vec![address]);
        let url = Url::parse(&format!(
            "wss://idp.test:{}/ws?device_id=secret-device&service_id=7",
            address.port()
        ))
        .unwrap();
        let dialer =
            SafeDialer::with_extra_roots(loopback_policy(), resolver.clone(), [root]).unwrap();
        let mut stream = dialer
            .connect_websocket_stream(&url, SchemePolicy::HttpsOnly, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(format!("{stream:?}"), "SafeStream { tls: true, .. }");
        stream.write_all(b"vetted-ws-bytes!").await.unwrap();
        stream.flush().await.unwrap();
        let mut echoed = [0u8; 16];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"vetted-ws-bytes!");
        assert_eq!(resolver.calls(), vec!["idp.test"]);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn wss_stream_rejects_a_certificate_for_another_hostname() {
        let (address, root, server) = tls_response_server().await;
        let resolver = Arc::new(ScriptedResolver::default());
        resolver.push("other.test", vec![address]);
        let url = Url::parse(&format!("wss://other.test:{}/ws", address.port())).unwrap();
        let dialer =
            SafeDialer::with_extra_roots(loopback_policy(), resolver.clone(), [root]).unwrap();
        let result = dialer
            .connect_websocket_stream(&url, SchemePolicy::HttpsOnly, Duration::from_secs(2))
            .await;
        assert_eq!(result.unwrap_err(), SafeHttpError::TlsFailed);
        assert_eq!(resolver.calls(), vec!["other.test"]);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn r494_default_and_server_policy_unconditionally_deny_benchmarking_range() {
        let policy = EgressPolicy::default();
        assert!(!policy.allows_desktop_dns_benchmarking_tls_only());
        assert!(!policy.permits("198.18.0.1".parse().unwrap()));
        assert!(!policy.permits("198.19.255.254".parse().unwrap()));

        let resolver = Arc::new(ScriptedResolver::default());
        resolver.push("api.example.com", vec!["198.18.0.1:443".parse().unwrap()]);
        let dialer = SafeDialer::with_resolver(policy, resolver.clone());
        let url = Url::parse("https://api.example.com/v1").unwrap();
        assert_eq!(
            dialer
                .validate_destination(&url, SchemePolicy::HttpsOnly)
                .await
                .unwrap_err(),
            SafeHttpError::DestinationDenied
        );
        assert_eq!(resolver.calls(), vec!["api.example.com"]);
    }

    #[tokio::test]
    async fn r494_desktop_benchmarking_override_enforces_domain_tls_and_mixed_dns_invariants() {
        let desktop_policy = EgressPolicy::default().with_desktop_dns_benchmarking_tls_only(true);
        // Bare permits() remains false even with desktop override enabled.
        assert!(!desktop_policy.permits("198.18.0.1".parse().unwrap()));

        // 1. Bare IPv4 literal and IPv4-mapped IPv6 literal are rejected before DNS.
        let resolver = Arc::new(ScriptedResolver::default());
        let dialer = SafeDialer::with_resolver(desktop_policy.clone(), resolver.clone());
        for raw in [
            "https://198.18.0.1/v1",
            "https://198.19.255.254/v1",
            "https://[::ffff:198.18.0.1]/v1",
        ] {
            let url = Url::parse(raw).unwrap();
            assert_eq!(
                dialer
                    .validate_destination(&url, SchemePolicy::HttpsOnly)
                    .await
                    .unwrap_err(),
                SafeHttpError::DestinationDenied,
                "literal must be denied: {raw}"
            );
        }
        assert!(resolver.calls().is_empty());

        // 2. DNS returning IPv4-mapped IPv6 ::ffff:198.18.0.1 is rejected.
        resolver.push(
            "mapped.example.com",
            vec!["[::ffff:198.18.0.1]:443".parse().unwrap()],
        );
        assert_eq!(
            dialer
                .validate_destination(
                    &Url::parse("https://mapped.example.com/").unwrap(),
                    SchemePolicy::HttpsOnly,
                )
                .await
                .unwrap_err(),
            SafeHttpError::DestinationDenied
        );

        // 3. Plaintext HTTP and plaintext WS are rejected even for Host::Domain -> 198.18.0.1.
        resolver.push("plain.example.com", vec!["198.18.0.1:80".parse().unwrap()]);
        assert_eq!(
            dialer
                .validate_destination(
                    &Url::parse("http://plain.example.com/").unwrap(),
                    SchemePolicy::HttpOrHttps,
                )
                .await
                .unwrap_err(),
            SafeHttpError::DestinationDenied
        );
        resolver.push("plain.example.com", vec!["198.18.0.1:80".parse().unwrap()]);
        assert_eq!(
            dialer
                .connect_websocket_stream(
                    &Url::parse("ws://plain.example.com/ws").unwrap(),
                    SchemePolicy::HttpOrHttps,
                    Duration::from_secs(2),
                )
                .await
                .unwrap_err(),
            SafeHttpError::DestinationDenied
        );

        // 4. Mixed DNS (198.18.0.0/15 + any private/loopback/metadata/CGNAT/ULA/mapped IP) rejects
        // the entire batch fail-closed.
        for poisoned in [
            "127.0.0.1:443",
            "10.0.0.1:443",
            "169.254.169.254:443",
            "100.64.0.1:443",
            "[fc00::1]:443",
            "[fe80::1]:443",
            "[::ffff:198.18.0.2]:443",
        ] {
            resolver.push(
                "mixed.example.com",
                vec!["198.18.0.1:443".parse().unwrap(), poisoned.parse().unwrap()],
            );
            assert_eq!(
                dialer
                    .validate_destination(
                        &Url::parse("https://mixed.example.com/").unwrap(),
                        SchemePolicy::HttpsOnly,
                    )
                    .await
                    .unwrap_err(),
                SafeHttpError::DestinationDenied,
                "mixed batch with {poisoned} must fail closed"
            );
        }

        // 5. All non-benchmarking private/loopback/metadata/CGNAT ranges remain 100% denied.
        for denied in [
            "127.0.0.1:443",
            "10.0.0.1:443",
            "172.16.0.1:443",
            "192.168.1.1:443",
            "169.254.169.254:443",
            "100.64.0.1:443",
            "[::1]:443",
            "[fc00::1]:443",
        ] {
            resolver.push("private.example.com", vec![denied.parse().unwrap()]);
            assert_eq!(
                dialer
                    .validate_destination(
                        &Url::parse("https://private.example.com/").unwrap(),
                        SchemePolicy::HttpsOnly,
                    )
                    .await
                    .unwrap_err(),
                SafeHttpError::DestinationDenied,
                "{denied} must remain denied"
            );
        }

        // 6. Legitimate Host::Domain + HTTPS/WSS resolving to 198.18.0.0/15 is admitted, and
        // with_egress_policy preserves the host-level desktop override across per-resource clones.
        resolver.push("api.acosmi.com", vec!["198.18.0.42:443".parse().unwrap()]);
        dialer
            .validate_destination(
                &Url::parse("https://api.acosmi.com/api/v4").unwrap(),
                SchemePolicy::HttpsOnly,
            )
            .await
            .expect("https domain -> 198.18.0.42 must be admitted on Desktop Local");

        resolver.push("ws.acosmi.com", vec!["198.19.0.7:443".parse().unwrap()]);
        let resolved_wss = dialer
            .resolve_and_filter(
                &Url::parse("wss://ws.acosmi.com/stream").unwrap(),
                ResolveMode::Direct,
            )
            .await
            .expect("wss domain -> 198.19.0.7 must be admitted on Desktop Local");
        assert_eq!(resolved_wss, vec!["198.19.0.7:443".parse().unwrap()]);

        let cloned = dialer.with_egress_policy(EgressPolicy::default());
        assert!(cloned.policy.allows_desktop_dns_benchmarking_tls_only());
        resolver.push("mcp.example.com", vec!["198.18.1.2:443".parse().unwrap()]);
        cloned
            .validate_destination(
                &Url::parse("https://mcp.example.com/mcp").unwrap(),
                SchemePolicy::HttpsOnly,
            )
            .await
            .expect("cloned per-resource dialer must preserve desktop override");

        // 7. Proxy hop resolution permits 198.18.0.0/15 ONLY for CONNECT on port 443.
        resolver.push("api.openai.com", vec!["198.18.0.9:443".parse().unwrap()]);
        let proxy_ok = dialer
            .resolve_and_filter(
                &Url::parse("https://api.openai.com:443/").unwrap(),
                ResolveMode::ProxyConnect443Only,
            )
            .await
            .expect("CONNECT:443 domain -> 198.18.0.9 must be admitted");
        assert_eq!(proxy_ok, vec!["198.18.0.9:443".parse().unwrap()]);

        for (raw, mode) in [
            (
                "https://api.openai.com:8443/",
                ResolveMode::ProxyConnect443Only,
            ),
            ("http://api.openai.com:443/", ResolveMode::ProxyPlainHttp),
            ("http://api.openai.com:80/", ResolveMode::ProxyPlainHttp),
        ] {
            resolver.push("api.openai.com", vec!["198.18.0.9:443".parse().unwrap()]);
            assert_eq!(
                dialer
                    .resolve_and_filter(&Url::parse(raw).unwrap(), mode)
                    .await
                    .unwrap_err(),
                SafeHttpError::DestinationDenied,
                "proxy hop must deny {raw} ({mode:?})"
            );
        }
    }

    #[tokio::test]
    async fn r494_desktop_benchmarking_override_keeps_strict_webpki_tls_and_rejects_untrusted_cert()
    {
        // Even with allow_desktop_dns_benchmarking_tls_only enabled, SafeDialer::with_resolver
        // trusts ONLY compile-time Mozilla webpki_roots (zero system/self-signed CA trust) and
        // verifies original-domain SNI.
        let (address, _root, server) = tls_response_server().await;
        let resolver = Arc::new(ScriptedResolver::default());
        resolver.push("idp.test", vec![address]);
        let policy = loopback_policy().with_desktop_dns_benchmarking_tls_only(true);
        let dialer = SafeDialer::with_resolver(policy, resolver.clone());
        let request = SafeHttpRequest::get(
            Url::parse(&format!("https://idp.test:{}/check", address.port())).unwrap(),
            SchemePolicy::HttpsOnly,
            budget(1024),
        )
        .unwrap();
        assert_eq!(
            dialer.execute(request).await.unwrap_err(),
            SafeHttpError::TlsFailed
        );
        assert_eq!(resolver.calls(), vec!["idp.test"]);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn r494_account_bridge_egress_refuses_plaintext_http_mixed_dns_and_non_443_fakeip() {
        use crate::account_bridge_egress::AccountBridgeEgress;

        async fn proxy_exchange(
            binding: &crate::net::scope_gateway::GatewayBinding,
            request: &str,
        ) -> String {
            let mut stream = TcpStream::connect(binding.address()).await.unwrap();
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut buf = vec![0_u8; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned()
        }

        let resolver = Arc::new(ScriptedResolver::default());
        resolver.push(
            "api.openai.com",
            vec![
                "198.18.0.1:443".parse().unwrap(),
                "127.0.0.1:443".parse().unwrap(),
            ],
        );
        let dialer = SafeDialer::with_resolver(
            EgressPolicy::default().with_desktop_dns_benchmarking_tls_only(true),
            resolver.clone(),
        );
        let egress =
            AccountBridgeEgress::start_with_dialer(dialer, &[("api.openai.com".to_owned(), 443)])
                .await
                .unwrap();
        let binding = egress.binding();
        let auth = format!(
            "Basic {}",
            BASE64_STANDARD.encode(format!(
                "{}:{}",
                binding.username(),
                binding.expose_password()
            ))
        );

        // Plaintext HTTP GET on port 443 is refused with 403 BEFORE DNS resolution.
        let plain_req = format!(
            "GET http://api.openai.com:443/v1 HTTP/1.1\r\nHost: api.openai.com:443\r\nProxy-Authorization: {auth}\r\n\r\n"
        );
        let plain_resp = proxy_exchange(&binding, &plain_req).await;
        assert!(
            plain_resp.starts_with("HTTP/1.1 403 "),
            "plaintext HTTP must be 403: {plain_resp}"
        );
        assert!(resolver.calls().is_empty());

        // CONNECT:443 reaches DNS, then mixed [198.18.0.1, 127.0.0.1] fails closed with 403.
        let connect_req = format!(
            "CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\nProxy-Authorization: {auth}\r\n\r\n"
        );
        let connect_resp = proxy_exchange(&binding, &connect_req).await;
        assert!(
            connect_resp.starts_with("HTTP/1.1 403 "),
            "mixed fake-ip + loopback DNS must be 403: {connect_resp}"
        );
        assert_eq!(resolver.calls(), vec!["api.openai.com"]);
        let (records, dropped) = egress.shutdown().await.unwrap();
        assert_eq!(dropped, 0);
        assert_eq!(records.len(), 2);
        assert!(records.iter().all(|r| !r.admitted));

        // Non-443 CONNECT resolving to 198.18.0.10 fails closed with 403 even on Desktop policy.
        let resolver_8443 = Arc::new(ScriptedResolver::default());
        resolver_8443.push("api.openai.com", vec!["198.18.0.10:8443".parse().unwrap()]);
        let dialer_8443 = SafeDialer::with_resolver(
            EgressPolicy::default().with_desktop_dns_benchmarking_tls_only(true),
            resolver_8443.clone(),
        );
        let egress_8443 = AccountBridgeEgress::start_with_dialer(
            dialer_8443,
            &[("api.openai.com".to_owned(), 8443)],
        )
        .await
        .unwrap();
        let binding_8443 = egress_8443.binding();
        let auth_8443 = format!(
            "Basic {}",
            BASE64_STANDARD.encode(format!(
                "{}:{}",
                binding_8443.username(),
                binding_8443.expose_password()
            ))
        );
        let req_8443 = format!(
            "CONNECT api.openai.com:8443 HTTP/1.1\r\nHost: api.openai.com:8443\r\nProxy-Authorization: {auth_8443}\r\n\r\n"
        );
        let resp_8443 = proxy_exchange(&binding_8443, &req_8443).await;
        assert!(
            resp_8443.starts_with("HTTP/1.1 403 "),
            "non-443 fake-ip CONNECT must be 403: {resp_8443}"
        );
        assert_eq!(resolver_8443.calls(), vec!["api.openai.com"]);
        let _ = egress_8443.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn r495_keep_alive_slot_reuses_hot_connection_evicts_expired_handles_peer_fin_and_never_retries_post()
     {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (acceptor, root) = test_tls_acceptor();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accept_count = Arc::new(AtomicUsize::new(0));
        let post_fail_count = Arc::new(AtomicUsize::new(0));
        let accept_clone = Arc::clone(&accept_count);
        let post_fail_clone = Arc::clone(&post_fail_count);

        let server = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                accept_clone.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                let post_fail = Arc::clone(&post_fail_clone);
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    loop {
                        let mut buf = vec![0u8; 4096];
                        let mut filled = 0usize;
                        let mut closed = false;
                        while filled < buf.len() {
                            match tls.read(&mut buf[filled..]).await {
                                Ok(0) => {
                                    closed = true;
                                    break;
                                }
                                Ok(n) => {
                                    filled += n;
                                    if buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
                                        break;
                                    }
                                }
                                Err(_) => {
                                    closed = true;
                                    break;
                                }
                            }
                        }
                        if closed || filled == 0 {
                            break;
                        }
                        let req_text = String::from_utf8_lossy(&buf[..filled]);
                        let first_line = req_text.lines().next().unwrap_or("");
                        if first_line.starts_with("GET /ok ") || first_line.starts_with("POST /ok ")
                        {
                            let body = b"{\"ok\":true}";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                body.len()
                            );
                            if tls.write_all(resp.as_bytes()).await.is_err()
                                || tls.write_all(body).await.is_err()
                                || tls.flush().await.is_err()
                            {
                                break;
                            }
                        } else if first_line.starts_with("GET /close-header ") {
                            let body = b"{\"close\":true}";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = tls.write_all(resp.as_bytes()).await;
                            let _ = tls.write_all(body).await;
                            let _ = tls.shutdown().await;
                            break;
                        } else if first_line.starts_with("GET /ok-then-fin ") {
                            let body = b"{\"fin\":true}";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                                body.len()
                            );
                            let _ = tls.write_all(resp.as_bytes()).await;
                            let _ = tls.write_all(body).await;
                            let _ = tls.flush().await;
                            // Wait briefly for client to park the connection, then close cleanly.
                            tokio::time::sleep(Duration::from_millis(25)).await;
                            let _ = tls.shutdown().await;
                            break;
                        } else if first_line.starts_with("POST /reset-after-recv ") {
                            post_fail.fetch_add(1, Ordering::SeqCst);
                            let _ = tls.shutdown().await;
                            break;
                        } else {
                            break;
                        }
                    }
                });
            }
        });

        let resolver = Arc::new(ScriptedResolver::default());
        for _ in 0..16 {
            resolver.push("idp.test", vec![address]);
        }
        let dialer = SafeDialer::with_extra_roots(loopback_policy(), resolver, [root]).unwrap();
        let slot = SafeHttpKeepAliveSlot::new();
        let budget = SafeHttpBudget::new(64 * 1024, Duration::from_secs(5)).unwrap();

        let make_get = |path: &str| {
            SafeHttpRequest::gateway(
                Url::parse(&format!("https://idp.test:{}{path}", address.port())).unwrap(),
                GatewayHttpMethod::GetJson,
                zeroize::Zeroizing::new(Vec::new()),
                None,
                GatewayAccept::Json,
                budget,
            )
            .unwrap()
        };
        let make_post = |path: &str| {
            SafeHttpRequest::gateway(
                Url::parse(&format!("https://idp.test:{}{path}", address.port())).unwrap(),
                GatewayHttpMethod::PostJson,
                zeroize::Zeroizing::new(b"{}".to_vec()),
                None,
                GatewayAccept::Json,
                budget,
            )
            .unwrap()
        };

        // 1. Cold GET opens connection #1 and returns it to slot after EOF.
        let mut r1 = dialer
            .execute_stream_with_keep_alive(make_get("/ok"), Some(&slot))
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        let mut body1 = Vec::new();
        while let Some(chunk) = r1.next_chunk(Some(Duration::from_secs(2))).await.unwrap() {
            body1.extend_from_slice(&chunk);
        }
        assert_eq!(body1, b"{\"ok\":true}");
        r1.return_reusable_connection(&slot);
        assert_eq!(accept_count.load(Ordering::SeqCst), 1);
        assert!(slot.has_live_connection_for_test());

        // 2. Hot POST reuses connection #1 (zero new TCP/TLS accepts!).
        let mut r2 = dialer
            .execute_stream_with_keep_alive(make_post("/ok"), Some(&slot))
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        while r2
            .next_chunk(Some(Duration::from_secs(2)))
            .await
            .unwrap()
            .is_some()
        {}
        r2.return_reusable_connection(&slot);
        assert_eq!(accept_count.load(Ordering::SeqCst), 1);
        assert!(slot.has_live_connection_for_test());

        // 3. Lazy >30s expiry evicts connection #1 and opens connection #2.
        slot.expire_for_test();
        assert!(!slot.has_live_connection_for_test());
        let mut r3 = dialer
            .execute_stream_with_keep_alive(make_get("/ok"), Some(&slot))
            .await
            .unwrap();
        while r3
            .next_chunk(Some(Duration::from_secs(2)))
            .await
            .unwrap()
            .is_some()
        {}
        r3.return_reusable_connection(&slot);
        assert_eq!(accept_count.load(Ordering::SeqCst), 2);

        // 4. Early return attempt before EOF is rejected and Drop never returns to slot.
        let mut r4 = dialer
            .execute_stream_with_keep_alive(make_get("/ok"), Some(&slot))
            .await
            .unwrap();
        r4.return_reusable_connection(&slot); // ignored because eof_reached == false
        drop(r4);
        assert!(!slot.has_live_connection_for_test());
        assert_eq!(accept_count.load(Ordering::SeqCst), 2);

        // 5. Server `Connection: close` is never parked in slot.
        let mut r5 = dialer
            .execute_stream_with_keep_alive(make_get("/close-header"), Some(&slot))
            .await
            .unwrap();
        while r5
            .next_chunk(Some(Duration::from_secs(2)))
            .await
            .unwrap()
            .is_some()
        {}
        r5.return_reusable_connection(&slot);
        assert_eq!(accept_count.load(Ordering::SeqCst), 3);
        assert!(!slot.has_live_connection_for_test());

        // 6. Idle connection closed by peer FIN is detected by zero-byte ready().await and redialed cleanly.
        let mut r6 = dialer
            .execute_stream_with_keep_alive(make_get("/ok-then-fin"), Some(&slot))
            .await
            .unwrap();
        while r6
            .next_chunk(Some(Duration::from_secs(2)))
            .await
            .unwrap()
            .is_some()
        {}
        r6.return_reusable_connection(&slot);
        assert_eq!(accept_count.load(Ordering::SeqCst), 4);
        // Wait for server to send FIN and hyper driver to mark connection closed.
        tokio::time::sleep(Duration::from_millis(80)).await;
        let mut r7 = dialer
            .execute_stream_with_keep_alive(make_get("/ok"), Some(&slot))
            .await
            .unwrap();
        while r7
            .next_chunk(Some(Duration::from_secs(2)))
            .await
            .unwrap()
            .is_some()
        {}
        r7.return_reusable_connection(&slot);
        assert_eq!(accept_count.load(Ordering::SeqCst), 5);
        assert!(slot.has_live_connection_for_test());

        // 7. Non-idempotent POST that fails AFTER send_request on a reused connection NEVER retries.
        let err = dialer
            .execute_stream_with_keep_alive(make_post("/reset-after-recv"), Some(&slot))
            .await
            .unwrap_err();
        assert_eq!(err, SafeHttpError::ProtocolFailed);
        assert_eq!(post_fail_count.load(Ordering::SeqCst), 1);
        assert_eq!(accept_count.load(Ordering::SeqCst), 5);
        assert!(!slot.has_live_connection_for_test());

        server.abort();
    }

    #[tokio::test]
    async fn r495_desktop_302_first_hop_and_https_second_hop_omit_referer() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (acceptor, root) = test_tls_acceptor();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();

        let saw_referer = Arc::new(AtomicBool::new(false));
        let saw_path = Arc::new(std::sync::Mutex::new(String::new()));
        let saw_referer_srv = Arc::clone(&saw_referer);
        let saw_path_srv = Arc::clone(&saw_path);
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = tls.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            if let Some(first) = req.lines().next() {
                *saw_path_srv.lock().unwrap() = first.to_owned();
            }
            if req
                .lines()
                .any(|line| line.to_ascii_lowercase().starts_with("referer:"))
            {
                saw_referer_srv.store(true, Ordering::SeqCst);
            }
            let body = b"ok";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            tls.write_all(resp.as_bytes()).await.unwrap();
            tls.write_all(body).await.unwrap();
            let _ = tls.shutdown().await;
        });

        let origin = format!("https://idp.test:{}", upstream_addr.port());

        // Step 1: Real loopback TCP first-hop response simulating Desktop callback server.
        let callback_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let callback_addr = callback_listener.local_addr().unwrap();
        let expected_location = format!("{origin}/oauth/code/success");
        let first_hop_wire = format!(
            "HTTP/1.1 302 Found\r\n\
             Location: {expected_location}\r\n\
             Content-Length: 0\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\
             Connection: close\r\n\
             Cache-Control: no-store\r\n\
             Referrer-Policy: no-referrer\r\n\
             \r\n"
        );
        let callback_server = tokio::spawn(async move {
            let (mut sock, _) = callback_listener.accept().await.unwrap();
            let mut req_buf = vec![0u8; 2048];
            let _ = sock.read(&mut req_buf).await.unwrap();
            sock.write_all(first_hop_wire.as_bytes()).await.unwrap();
            let _ = sock.shutdown().await;
        });

        let mut client = TcpStream::connect(callback_addr).await.unwrap();
        let raw_get = format!(
            "GET /callback?code=TESTCODE&state=TESTSTATE HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            callback_addr.port()
        );
        client.write_all(raw_get.as_bytes()).await.unwrap();
        let mut raw_resp = Vec::new();
        client.read_to_end(&mut raw_resp).await.unwrap();
        callback_server.await.unwrap();
        let first_hop_text = std::str::from_utf8(&raw_resp).unwrap();
        assert!(first_hop_text.starts_with("HTTP/1.1 302 Found\r\n"));
        assert!(first_hop_text.contains("Content-Length: 0\r\n"));
        assert!(first_hop_text.contains("Content-Type: text/plain; charset=utf-8\r\n"));
        assert!(first_hop_text.contains("Connection: close\r\n"));
        assert!(first_hop_text.contains("Cache-Control: no-store\r\n"));
        assert!(first_hop_text.contains("Referrer-Policy: no-referrer\r\n"));
        let location = first_hop_text
            .lines()
            .find_map(|line| line.strip_prefix("Location: "))
            .expect("Location header");
        assert_eq!(location, expected_location);

        // Step 2: Follow second hop over owned TLS without Referer (honoring Referrer-Policy: no-referrer).
        let resolver = Arc::new(ScriptedResolver::default());
        resolver.push("idp.test", vec![upstream_addr]);
        let dialer = SafeDialer::with_extra_roots(loopback_policy(), resolver, [root]).unwrap();
        let req = SafeHttpRequest::get(
            Url::parse(location).unwrap(),
            SchemePolicy::HttpsOnly,
            SafeHttpBudget::new(16 * 1024, Duration::from_secs(5)).unwrap(),
        )
        .unwrap();
        let second_hop = dialer.execute(req).await.expect("second hop succeeds");
        assert_eq!(second_hop.status(), StatusCode::OK);
        assert_eq!(second_hop.body(), b"ok");
        server.await.unwrap();
        assert!(
            saw_path
                .lock()
                .unwrap()
                .starts_with("GET /oauth/code/success HTTP/1.1")
        );
        assert!(!saw_referer.load(Ordering::SeqCst));
    }
}
