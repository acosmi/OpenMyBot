use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use async_trait::async_trait;
use axum::http::header::{
    AUTHORIZATION, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, HOST, LOCATION,
    PROXY_AUTHORIZATION, USER_AGENT,
};
use axum::http::{HeaderName, HeaderValue, Method, Request, StatusCode};
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use url::{Host, Url};

use crate::mail::imap_smtp::TlsTrust;

pub(crate) const MAX_REDIRECTS: usize = 3;

#[derive(Clone, Debug, thiserror::Error)]
pub(crate) enum OutboundError {
    #[error("invalid_url")]
    InvalidUrl,
    #[error("scheme_not_allowed")]
    SchemeNotAllowed,
    #[error("blocked_ip")]
    BlockedIp,
    #[error("dns_resolution_failed")]
    DnsFailed,
    #[error("too_many_redirects")]
    TooManyRedirects,
    #[error("cross_origin_redirect_blocked")]
    CrossOriginRedirectBlocked,
    #[error("response_too_large")]
    ResponseTooLarge,
    #[error("outbound_timeout")]
    Timeout,
    #[error("outbound_unavailable")]
    Unavailable,
}

/// Canonical CIDR entry validated once at the configuration boundary.
/// Rejects `/0`, host bits set, and non-canonical IP representations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Cidr {
    V4 { network: u32, prefix: u8 },
    V6 { network: u128, prefix: u8 },
}

impl Cidr {
    pub fn parse(raw: &str) -> Result<Self> {
        let (ip_str, prefix_str) = raw
            .split_once('/')
            .ok_or_else(|| anyhow!("CIDR must use <ip>/<prefix> syntax"))?;
        anyhow::ensure!(
            !prefix_str.is_empty()
                && prefix_str.bytes().all(|b| b.is_ascii_digit())
                && (prefix_str.len() == 1 || !prefix_str.starts_with('0')),
            "invalid CIDR prefix"
        );
        let addr: IpAddr = ip_str
            .parse()
            .map_err(|_| anyhow!("invalid CIDR IP address"))?;
        anyhow::ensure!(
            addr.to_string() == ip_str,
            "CIDR IP must be in canonical form"
        );
        let prefix: u8 = prefix_str
            .parse()
            .map_err(|_| anyhow!("invalid CIDR prefix length"))?;
        match addr {
            IpAddr::V4(v4) => {
                anyhow::ensure!(
                    (1..=32).contains(&prefix),
                    "IPv4 CIDR prefix must be 1..=32"
                );
                let bits = u32::from(v4);
                let mask = u32::MAX << (32 - prefix);
                anyhow::ensure!(bits & mask == bits, "IPv4 CIDR must not have host bits set");
                Ok(Self::V4 {
                    network: bits,
                    prefix,
                })
            }
            IpAddr::V6(v6) => {
                anyhow::ensure!(
                    v6.to_ipv4_mapped().is_none(),
                    "use canonical IPv4 CIDR instead of IPv4-mapped IPv6"
                );
                anyhow::ensure!(
                    (1..=128).contains(&prefix),
                    "IPv6 CIDR prefix must be 1..=128"
                );
                let bits = u128::from(v6);
                let mask = u128::MAX << (128 - prefix);
                anyhow::ensure!(bits & mask == bits, "IPv6 CIDR must not have host bits set");
                Ok(Self::V6 {
                    network: bits,
                    prefix,
                })
            }
        }
    }

    pub fn contains(self, ip: IpAddr) -> bool {
        match (self, normalize_ip(ip)) {
            (Self::V4 { network, prefix }, IpAddr::V4(v4)) => {
                let mask = u32::MAX << (32 - prefix);
                (u32::from(v4) & mask) == network
            }
            (Self::V6 { network, prefix }, IpAddr::V6(v6)) => {
                let mask = u128::MAX << (128 - prefix);
                (u128::from(v6) & mask) == network
            }
            _ => false,
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::V4 { network, prefix } => write!(f, "{}/{prefix}", Ipv4Addr::from(network)),
            Self::V6 { network, prefix } => write!(f, "{}/{prefix}", Ipv6Addr::from(network)),
        }
    }
}

impl<'de> Deserialize<'de> for Cidr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

impl Serialize for Cidr {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct OutboundPolicy {
    pub allow_cidrs: Vec<Cidr>,
}

impl OutboundPolicy {
    pub fn check_ip(&self, ip: IpAddr) -> Result<IpAddr, OutboundError> {
        let normalized = normalize_ip(ip);
        if self
            .allow_cidrs
            .iter()
            .any(|cidr| cidr.contains(normalized))
        {
            return Ok(ip);
        }
        if is_blocked_ip(normalized) {
            return Err(OutboundError::BlockedIp);
        }
        Ok(ip)
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => is_blocked_v6(v6),
    }
}

fn is_blocked_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    a == 0 // 0.0.0.0/8 unspecified / "this network"
        || a == 10 // 10.0.0.0/8 RFC 1918
        || (a == 100 && (64..=127).contains(&b)) // 100.64.0.0/10 CGNAT
        || a == 127 // 127.0.0.0/8 loopback
        || (a == 169 && b == 254) // 169.254.0.0/16 link-local & cloud metadata
        || (a == 172 && (16..=31).contains(&b)) // 172.16.0.0/12 RFC 1918
        || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24 IETF protocol assignments
        || (a == 192 && b == 0 && c == 2) // 192.0.2.0/24 TEST-NET-1
        || (a == 192 && b == 168) // 192.168.0.0/16 RFC 1918
        || (a == 198 && (18..=19).contains(&b)) // 198.18.0.0/15 benchmarking
        || (a == 198 && b == 51 && c == 100) // 198.51.100.0/24 TEST-NET-2
        || (a == 203 && b == 0 && c == 113) // 203.0.113.0/24 TEST-NET-3
        || a >= 224 // 224.0.0.0/4 multicast, 240.0.0.0/4 reserved, 255.255.255.255 broadcast
}

fn is_blocked_v6(v6: Ipv6Addr) -> bool {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_blocked_v4(v4);
    }
    let seg = v6.segments();
    v6.is_unspecified()
        || v6.is_loopback()
        || (seg[0..6] == [0; 6]) // ::/96 deprecated IPv4-compatible
        || (seg[0..4] == [0; 4] && seg[4] == 0xffff && seg[5] == 0) // ::ffff:0:0:0/96 IPv4-translated
        || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] <= 1) // 64:ff9b::/96 & 64:ff9b:1::/48 NAT64
        || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0) // 100::/64 discard
        || (seg[0] == 0x2001 && seg[1] == 0x0000) // 2001::/32 Teredo
        || (seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0x0000) // 2001:2::/48 benchmarking
        || (seg[0] == 0x2001 && seg[1] == 0x0db8) // 2001:db8::/32 documentation
        || seg[0] == 0x2002 // 2002::/16 6to4
        || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
        || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 link local
        || (seg[0] & 0xffc0) == 0xfec0 // fec0::/10 deprecated site local
        || (seg[0] & 0xff00) == 0xff00 // ff00::/8 multicast
}

#[async_trait]
pub(crate) trait DnsResolver: Send + Sync {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, OutboundError>;
}

pub(crate) struct SystemDnsResolver;

#[async_trait]
impl DnsResolver for SystemDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, OutboundError> {
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
            .await
            .map_err(|_| OutboundError::DnsFailed)?
            .collect();
        if addrs.is_empty() {
            return Err(OutboundError::DnsFailed);
        }
        Ok(addrs)
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(crate) struct SafeResponse {
    pub status: StatusCode,
    pub final_url: String,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

#[derive(Clone)]
pub(crate) struct SafeOutbound {
    policy: OutboundPolicy,
    tls: TlsConnector,
    resolver: Arc<dyn DnsResolver>,
}

impl SafeOutbound {
    pub fn new(policy: OutboundPolicy, tls_trust: TlsTrust) -> Result<Self> {
        Self::with_resolver(policy, tls_trust, Arc::new(SystemDnsResolver))
    }

    pub fn with_resolver(
        policy: OutboundPolicy,
        tls_trust: TlsTrust,
        resolver: Arc<dyn DnsResolver>,
    ) -> Result<Self> {
        let mut roots = RootCertStore::empty();
        match tls_trust {
            TlsTrust::WebPki => {
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            }
            #[cfg(test)]
            TlsTrust::CustomRoots(certs) => {
                for cert in certs {
                    roots.add(cert)?;
                }
            }
        }
        let mut tls_config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            policy,
            tls: TlsConnector::from(Arc::new(tls_config)),
            resolver,
        })
    }

    pub async fn get(
        &self,
        url: &str,
        headers: Vec<(HeaderName, HeaderValue)>,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<SafeResponse, OutboundError> {
        self.request(Method::GET, url, headers, Bytes::new(), max_bytes, timeout)
            .await
    }

    pub async fn post_json(
        &self,
        url: &str,
        mut headers: Vec<(HeaderName, HeaderValue)>,
        body: Vec<u8>,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<SafeResponse, OutboundError> {
        if !headers.iter().any(|(name, _)| *name == CONTENT_TYPE) {
            headers.push((CONTENT_TYPE, HeaderValue::from_static("application/json")));
        }
        self.request(
            Method::POST,
            url,
            headers,
            Bytes::from(body),
            max_bytes,
            timeout,
        )
        .await
    }

    pub async fn request(
        &self,
        initial_method: Method,
        initial_url: &str,
        initial_headers: Vec<(HeaderName, HeaderValue)>,
        initial_body: Bytes,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<SafeResponse, OutboundError> {
        let deadline = Instant::now() + timeout;
        tokio::time::timeout_at(
            deadline,
            self.request_inner(
                initial_method,
                initial_url,
                initial_headers,
                initial_body,
                max_bytes,
                deadline,
            ),
        )
        .await
        .map_err(|_| OutboundError::Timeout)?
    }

    async fn request_inner(
        &self,
        mut method: Method,
        initial_url: &str,
        mut headers: Vec<(HeaderName, HeaderValue)>,
        mut body: Bytes,
        max_bytes: usize,
        deadline: Instant,
    ) -> Result<SafeResponse, OutboundError> {
        let mut current_url = parse_https_url(initial_url)?;
        for hops in 0..=MAX_REDIRECTS {
            let vetted_addrs = self.resolve_and_vet(&current_url).await?;
            let (mut sender, _conn_guard) =
                self.connect_pinned(&current_url, &vetted_addrs).await?;

            let req = build_http1_request(&method, &current_url, &headers, body.clone())?;
            let response = sender
                .send_request(req)
                .await
                .map_err(|_| OutboundError::Unavailable)?;

            let status = response.status();
            if is_redirect_status(status) {
                let location = response
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                drop(response);
                drop(_conn_guard);

                if hops == MAX_REDIRECTS {
                    return Err(OutboundError::TooManyRedirects);
                }
                let loc = location.ok_or(OutboundError::InvalidUrl)?;
                let joined = current_url
                    .join(&loc)
                    .map_err(|_| OutboundError::InvalidUrl)?;
                let next_url = parse_https_url(joined.as_str())?;
                let same_origin = is_same_origin(&current_url, &next_url);

                if !same_origin {
                    let has_auth = headers.iter().any(|(name, _)| {
                        *name == AUTHORIZATION || *name == COOKIE || *name == PROXY_AUTHORIZATION
                    });
                    if method == Method::POST && (!body.is_empty() || has_auth) {
                        return Err(OutboundError::CrossOriginRedirectBlocked);
                    }
                    headers.retain(|(name, _)| {
                        *name != AUTHORIZATION && *name != COOKIE && *name != PROXY_AUTHORIZATION
                    });
                }

                if status == StatusCode::SEE_OTHER
                    || ((status == StatusCode::MOVED_PERMANENTLY || status == StatusCode::FOUND)
                        && method == Method::POST)
                {
                    method = Method::GET;
                    body = Bytes::new();
                    headers.retain(|(name, _)| *name != CONTENT_TYPE && *name != CONTENT_LENGTH);
                }
                current_url = next_url;
                continue;
            }

            if let Some(len) = response
                .headers()
                .get(CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<usize>().ok())
                && len > max_bytes
            {
                return Err(OutboundError::ResponseTooLarge);
            }

            let content_type = response
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);

            let mut incoming = response.into_body();
            let mut collected = Vec::new();
            while let Some(frame_res) = tokio::time::timeout_at(deadline, incoming.frame())
                .await
                .map_err(|_| OutboundError::Timeout)?
            {
                let frame = frame_res.map_err(|_| OutboundError::Unavailable)?;
                if let Some(chunk) = frame.data_ref() {
                    if collected.len().saturating_add(chunk.len()) > max_bytes {
                        return Err(OutboundError::ResponseTooLarge);
                    }
                    collected.extend_from_slice(chunk);
                }
            }

            return Ok(SafeResponse {
                status,
                final_url: current_url.as_str().to_owned(),
                content_type,
                body: collected,
            });
        }
        Err(OutboundError::TooManyRedirects)
    }

    async fn resolve_and_vet(&self, url: &Url) -> Result<Vec<SocketAddr>, OutboundError> {
        let port = url.port_or_known_default().unwrap_or(443);
        let candidates = match url.host() {
            Some(Host::Ipv4(v4)) => vec![SocketAddr::new(IpAddr::V4(v4), port)],
            Some(Host::Ipv6(v6)) => vec![SocketAddr::new(IpAddr::V6(v6), port)],
            Some(Host::Domain(domain)) => self.resolver.resolve(domain, port).await?,
            None => return Err(OutboundError::InvalidUrl),
        };
        if candidates.is_empty() {
            return Err(OutboundError::DnsFailed);
        }
        for addr in &candidates {
            self.policy.check_ip(addr.ip())?;
        }
        Ok(candidates)
    }

    async fn connect_pinned(
        &self,
        url: &Url,
        addrs: &[SocketAddr],
    ) -> Result<(http1::SendRequest<Full<Bytes>>, AbortOnDrop), OutboundError> {
        let server_name = server_name_for_url(url)?;
        let mut last_err = OutboundError::Unavailable;
        for &addr in addrs {
            match TcpStream::connect(addr).await {
                Ok(tcp) => {
                    let tls_stream = self
                        .tls
                        .connect(server_name.clone(), tcp)
                        .await
                        .map_err(|_| OutboundError::Unavailable)?;
                    let (sender, conn) = http1::handshake(TokioIo::new(tls_stream))
                        .await
                        .map_err(|_| OutboundError::Unavailable)?;
                    let task = tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    return Ok((sender, AbortOnDrop(task)));
                }
                Err(_) => {
                    last_err = OutboundError::Unavailable;
                }
            }
        }
        Err(last_err)
    }
}

fn parse_https_url(raw: &str) -> Result<Url, OutboundError> {
    if raw.is_empty() || raw.len() > 2048 || raw.chars().any(char::is_control) {
        return Err(OutboundError::InvalidUrl);
    }
    let url = Url::parse(raw).map_err(|_| OutboundError::InvalidUrl)?;
    if url.scheme() != "https" {
        return Err(OutboundError::SchemeNotAllowed);
    }
    if url.host().is_none() || !url.username().is_empty() || url.password().is_some() {
        return Err(OutboundError::InvalidUrl);
    }
    Ok(url)
}

fn is_redirect_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

fn is_same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host() == b.host()
        && a.port_or_known_default() == b.port_or_known_default()
}

fn server_name_for_url(url: &Url) -> Result<ServerName<'static>, OutboundError> {
    match url.host() {
        Some(Host::Domain(domain)) => {
            ServerName::try_from(domain.to_owned()).map_err(|_| OutboundError::InvalidUrl)
        }
        Some(Host::Ipv4(v4)) => Ok(ServerName::IpAddress(IpAddr::V4(v4).into())),
        Some(Host::Ipv6(v6)) => Ok(ServerName::IpAddress(IpAddr::V6(v6).into())),
        None => Err(OutboundError::InvalidUrl),
    }
}

pub(crate) fn host_authority(url: &Url) -> Result<String, OutboundError> {
    let port = url.port_or_known_default().unwrap_or(443);
    match url.host() {
        Some(Host::Domain(domain)) => {
            if port == 443 {
                Ok(domain.to_owned())
            } else {
                Ok(format!("{domain}:{port}"))
            }
        }
        Some(Host::Ipv4(v4)) => {
            if port == 443 {
                Ok(v4.to_string())
            } else {
                Ok(format!("{v4}:{port}"))
            }
        }
        Some(Host::Ipv6(v6)) => {
            if port == 443 {
                Ok(format!("[{v6}]"))
            } else {
                Ok(format!("[{v6}]:{port}"))
            }
        }
        None => Err(OutboundError::InvalidUrl),
    }
}

fn host_header_for_url(url: &Url) -> Result<HeaderValue, OutboundError> {
    let raw = host_authority(url)?;
    HeaderValue::from_str(&raw).map_err(|_| OutboundError::InvalidUrl)
}

fn build_http1_request(
    method: &Method,
    url: &Url,
    headers: &[(HeaderName, HeaderValue)],
    body: Bytes,
) -> Result<Request<Full<Bytes>>, OutboundError> {
    let path_and_query = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_owned(),
    };
    let mut builder = Request::builder()
        .method(method.clone())
        .uri(path_and_query)
        .header(HOST, host_header_for_url(url)?)
        .header(USER_AGENT, "connectors-gateway/0.1")
        .header(axum::http::header::ACCEPT_ENCODING, "identity")
        .header(CONNECTION, "close");

    for (name, value) in headers {
        if *name == HOST || *name == CONNECTION || *name == CONTENT_LENGTH {
            continue;
        }
        builder = builder.header(name.clone(), value.clone());
    }
    if !body.is_empty() || *method == Method::POST {
        builder = builder.header(CONTENT_LENGTH, body.len());
    }
    builder
        .body(Full::new(body))
        .map_err(|_| OutboundError::InvalidUrl)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_parsing_enforces_canonical_exact_entries() {
        assert!(Cidr::parse("127.0.0.1/32").is_ok());
        assert!(Cidr::parse("10.20.0.0/16").is_ok());
        assert!(Cidr::parse("::1/128").is_ok());
        assert!(Cidr::parse("2001:db8::/32").is_ok());

        for bad in [
            "0.0.0.0/0",
            "::/0",
            "10.20.0.1/16",
            "127.0.0.1/032",
            "127.0.0.1",
            "::ffff:127.0.0.1/128",
            "0127.0.0.1/32",
            "2001:0db8::/32",
        ] {
            assert!(Cidr::parse(bad).is_err(), "CIDR should be rejected: {bad}");
        }
    }

    #[test]
    fn outbound_policy_blocks_all_private_metadata_and_mapped_ips() {
        let strict = OutboundPolicy::default();
        for blocked in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "192.0.2.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "64:ff9b::169.254.169.254",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(
                matches!(strict.check_ip(ip), Err(OutboundError::BlockedIp)),
                "IP should be blocked: {blocked}"
            );
        }

        // Public IPs pass.
        for allowed in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:2800:220:1:248:1893:25c8:1946",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(
                strict.check_ip(ip).is_ok(),
                "public IP should pass: {allowed}"
            );
        }

        // Explicit allow_cidrs permits only matching entries.
        let allow_loopback = OutboundPolicy {
            allow_cidrs: vec![Cidr::parse("127.0.0.1/32").unwrap()],
        };
        assert!(
            allow_loopback
                .check_ip("127.0.0.1".parse().unwrap())
                .is_ok()
        );
        assert!(
            allow_loopback
                .check_ip("::ffff:127.0.0.1".parse().unwrap())
                .is_ok()
        );
        assert!(
            allow_loopback
                .check_ip("127.0.0.2".parse().unwrap())
                .is_err()
        );
        assert!(
            allow_loopback
                .check_ip("169.254.169.254".parse().unwrap())
                .is_err()
        );
    }
}
