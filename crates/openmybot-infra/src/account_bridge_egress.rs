//! Dedicated per-instance loopback egress proxy for the built-in account bridge plugin
//! (spec revision R486).
//!
//! Each spawned account bridge subprocess receives its own [`ScopedEgressGateway`] instance with a
//! fresh 256-bit proxy password, closed exact vendor `(host, port)` rules, default
//! [`GatewayBudget`] bounds, and per-connection destination/byte accounting that never records
//! request paths, headers, or payload contents.

use std::fmt;

use zeroize::Zeroizing;

use crate::net::safe_http::{EgressPolicy, SafeDialer};
use crate::net::scope_gateway::{
    GatewayBinding, GatewayBudget, GatewayConnectionRecord, GatewayError, GatewayPolicy,
    GatewayStats, ScopedEgressGateway,
};

/// Only vendor HTTPS port permitted by production account bridge egress policies
/// (spec revision R486).
pub const ACCOUNT_BRIDGE_EGRESS_PORT: u16 = 443;

/// Per-instance loopback egress proxy bound to one account bridge plugin child generation
/// (spec revision R486).
pub struct AccountBridgeEgress {
    gateway: ScopedEgressGateway,
}

impl fmt::Debug for AccountBridgeEgress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountBridgeEgress")
            .field("address", &self.gateway.binding().address())
            .finish()
    }
}

impl AccountBridgeEgress {
    /// Start a production per-instance egress proxy over the public-IP-only [`SafeDialer`] and
    /// default [`GatewayBudget`], requiring every destination to be an exact lowercase domain on
    /// TCP port `443` (spec revision R486).
    pub async fn start(vendor_hosts: &[(String, u16)]) -> Result<Self, GatewayError> {
        if vendor_hosts.is_empty()
            || vendor_hosts
                .iter()
                .any(|(_, port)| *port != ACCOUNT_BRIDGE_EGRESS_PORT)
        {
            return Err(GatewayError::Invalid);
        }
        Self::start_with_dialer(SafeDialer::new(EgressPolicy::default()), vendor_hosts).await
    }

    /// Start a per-instance egress proxy with an injected [`SafeDialer`] and closed exact
    /// `(domain, port)` destination pairs (no wildcards, no IP literals, no duplicate pairs),
    /// enforcing `CONNECT`-only tunneling (`spec revision R486`/`R494`).
    pub async fn start_with_dialer(
        dialer: SafeDialer,
        vendor_hosts: &[(String, u16)],
    ) -> Result<Self, GatewayError> {
        let policy = GatewayPolicy::exact_domain_destinations(
            vendor_hosts
                .iter()
                .map(|(host, port)| (host.as_str(), *port)),
        )?
        .with_connect_only();
        let gateway = ScopedEgressGateway::start(dialer, policy, GatewayBudget::default()).await?;
        Ok(Self { gateway })
    }

    /// Trusted proxy listener address, username, and secret credential for `hello.egressProxy`.
    pub fn binding(&self) -> GatewayBinding {
        self.gateway.binding()
    }

    /// Loopback proxy listener origin (`http://127.0.0.1:<port>`) without embedded credentials.
    pub fn listener_url(&self) -> String {
        format!("http://{}", self.gateway.binding().address())
    }

    /// Authenticated proxy URL (`http://<username>:<password>@127.0.0.1:<port>`) held in zeroizing
    /// memory.
    pub fn proxy_url(&self) -> Zeroizing<String> {
        let binding = self.gateway.binding();
        Zeroizing::new(format!(
            "http://{}:{}@{}",
            binding.username(),
            binding.expose_password(),
            binding.address()
        ))
    }

    /// Aggregate bounded counters for this proxy instance.
    pub fn stats(&self) -> GatewayStats {
        self.gateway.stats()
    }

    /// Snapshot completed per-connection destination records and overflow drops so far.
    pub fn connection_records(&self) -> (Vec<GatewayConnectionRecord>, u64) {
        self.gateway.connection_records()
    }

    /// Retire the proxy listener, await active connection teardown, and return all drained
    /// per-connection destination records and overflow drop counts.
    pub async fn shutdown(self) -> Result<(Vec<GatewayConnectionRecord>, u64), GatewayError> {
        self.gateway.shutdown_with_records().await
    }
}
