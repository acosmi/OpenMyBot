//! PostgreSQL/Vault authority for one actor-owned SDK Gateway connection.
//!
//! This module is an Infra-only assembly boundary. Its values are not renderer DTOs and neither
//! enrollment nor an SDK token grants Wrok authorization by itself.

mod enrollment;
pub(crate) use enrollment::EnrollmentAdoption;
mod fence;
pub(crate) mod shared;
mod store;
pub(crate) use store::{CommittedAdoption, reconfirm_ready_binding};
mod strict;

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use acosmi::{HttpTransport, StrictTokenAuthority};
use openmybot_contracts::auth::{AuthContext, Role};
use openmybot_contracts::ids::{DeploymentId, TenantId};
use openmybot_domain::vault::SecretBytes;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use url::Url;
use uuid::Uuid;

use crate::gateway_account::{GatewayAccountClient, GatewayAccountError};
use crate::gateway_transport::{
    GatewayHttpOutcomes, GatewayModelWire, GatewayOAuthEndpoints, GatewayOAuthProfile,
    GatewayTransportFactory, GatewayTransportLimits, VerifiedGatewayEndpoints,
};
use crate::net::safe_http::{SafeDialer, SafeHttpKeepAliveSlot};
use crate::vault::CredentialRecordVault;

use fence::EnrollmentFence;
pub(crate) use fence::{
    EnrollmentFenceControl, EnrollmentFenceEnd, EnrollmentPermitControl, EnrollmentRequestKind,
    enrollment_headers_channel,
};
use store::DetachedSession;
use strict::AuthorityInner;

const OPERATION_MAX: Duration = Duration::from_secs(60);

/// Named production SDK gateway origin registered from the pinned SDK crate (`spec revision R489`).
pub const DEFAULT_SDK_GATEWAY_ORIGIN: &str = acosmi::DEFAULT_GATEWAY_BASE_URL;

/// Normalize an HTTPS SDK gateway origin (empty path or `/api/v4`) to its canonical ASCII origin.
pub fn normalize_gateway_origin(raw: &str) -> Result<String, GatewayAuthorityError> {
    normalize_origin(raw)
}

/// Closed, payload-free failures for the SDK Gateway authority boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum GatewayAuthorityError {
    #[error("gateway_authority_invalid_input")]
    InvalidInput,
    #[error("gateway_authority_not_visible")]
    NotVisible,
    #[error("gateway_authority_conflict")]
    Conflict,
    #[error("gateway_authority_unavailable")]
    Unavailable,
    #[error("gateway_authority_cancelled")]
    Cancelled,
    #[error("gateway_authority_timeout")]
    Timeout,
    #[error("gateway_authority_commit_unknown")]
    CommitUnknown,
    #[error("gateway_authority_reconciliation_required")]
    ReconciliationRequired,
    #[error("gateway_authority_corrupt")]
    Corrupt,
    #[error("gateway_authority_account_protocol")]
    AccountProtocol,
}

impl From<shared::StrictStoreError> for GatewayAuthorityError {
    fn from(error: shared::StrictStoreError) -> Self {
        match error {
            shared::StrictStoreError::NotVisible => Self::NotVisible,
            shared::StrictStoreError::Conflict => Self::Conflict,
            shared::StrictStoreError::Unavailable => Self::Unavailable,
            shared::StrictStoreError::Cancelled => Self::Cancelled,
            shared::StrictStoreError::Timeout => Self::Timeout,
            shared::StrictStoreError::ReconciliationRequired => Self::ReconciliationRequired,
            shared::StrictStoreError::Corrupt => Self::Corrupt,
        }
    }
}

#[derive(Clone)]
pub(super) struct Scope {
    auth: AuthContext,
    deployment: DeploymentId,
    tenant: TenantId,
    connection_id: Uuid,
    expected_revision: i64,
    auth_generation: i64,
    issuer: String,
    client_id: String,
    account_id: String,
    organization_id: Option<String>,
    cancel: CancellationToken,
    deadline: Instant,
}

/// Host-minted enrollment identity. It is neither Clone nor serializable.
pub struct GatewayEnrollment {
    auth: AuthContext,
    id: Uuid,
    name: String,
    issuer: String,
    client_id: String,
}

impl GatewayEnrollment {
    #[must_use]
    pub const fn id(&self) -> Uuid {
        self.id
    }
}

impl fmt::Debug for GatewayEnrollment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("GatewayEnrollment([redacted])")
    }
}

/// Confirmed connection creation receipt without credential material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GatewayConnectionReceipt {
    id: Uuid,
    revision: i64,
    credential_generation: i64,
}

impl GatewayConnectionReceipt {
    #[must_use]
    pub const fn id(&self) -> Uuid {
        self.id
    }
    #[must_use]
    pub const fn revision(&self) -> i64 {
        self.revision
    }
    #[must_use]
    pub const fn credential_generation(&self) -> i64 {
        self.credential_generation
    }
}

/// One operation-private SDK authority and its sole reviewed transport.
pub struct GatewayOperation {
    authority: Arc<dyn StrictTokenAuthority>,
    transport: Arc<dyn HttpTransport>,
}

impl GatewayOperation {
    #[must_use]
    pub fn authority(&self) -> Arc<dyn StrictTokenAuthority> {
        Arc::clone(&self.authority)
    }
    #[must_use]
    pub fn transport(&self) -> Arc<dyn HttpTransport> {
        Arc::clone(&self.transport)
    }
}

impl fmt::Debug for GatewayOperation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("GatewayOperation([redacted])")
    }
}

/// Trusted host composition for SDK Gateway account persistence.
pub struct PostgresGatewayAccounts {
    pool: crate::db::pool::DatabasePool,
    vault: CredentialRecordVault,
    deployment: DeploymentId,
    tenant: TenantId,
    audit_key: SecretBytes,
    dialer: SafeDialer,
    origin: String,
    recovery_gate: crate::recovery_control::RecoveryReadGate,
    keep_alive_slot: Option<SafeHttpKeepAliveSlot>,
}

impl PostgresGatewayAccounts {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        pool: crate::db::pool::DatabasePool,
        vault: CredentialRecordVault,
        deployment: DeploymentId,
        tenant: TenantId,
        audit_key: SecretBytes,
        dialer: SafeDialer,
        origin: &str,
        recovery_gate: crate::recovery_control::RecoveryReadGate,
    ) -> Result<Self, GatewayAuthorityError> {
        let origin = normalize_origin(origin)?;
        if deployment.as_str().is_empty()
            || tenant.as_str().is_empty()
            || audit_key.expose().len() < 32
        {
            return Err(GatewayAuthorityError::InvalidInput);
        }
        Ok(Self {
            pool,
            vault,
            deployment,
            tenant,
            audit_key,
            dialer,
            origin,
            recovery_gate,
            keep_alive_slot: None,
        })
    }

    /// Enable the Desktop Local single-slot non-streaming HTTP/1.1 Keep-Alive lease shared across
    /// short-lived `GatewayTransportFactory` instances (`spec revision R495`).
    ///
    /// Deliberately opt-in and enabled ONLY during Desktop Local application assembly; `new()`
    /// leaves it `None` so Server paths and standard unit tests never reuse connections.
    #[must_use]
    pub fn with_desktop_keep_alive_slot(mut self) -> Self {
        self.keep_alive_slot = Some(SafeHttpKeepAliveSlot::new());
        self
    }

    /// The same gate for the enrollment header fences built outside this owner.
    pub(crate) fn recovery_gate(&self) -> crate::recovery_control::RecoveryReadGate {
        self.recovery_gate.clone()
    }

    /// Canonical HTTPS gateway origin configured for this authority.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Construct a fenced transport factory bound to the same reviewed dialer and desktop OAuth endpoints.
    pub(crate) fn transport_factory(
        &self,
    ) -> Result<GatewayTransportFactory, GatewayAuthorityError> {
        let oauth = GatewayOAuthEndpoints::new(
            GatewayOAuthProfile::Desktop,
            &format!("{}/oauth/desktop/register", self.origin),
            &format!("{}/oauth/desktop/token", self.origin),
            Some(&format!("{}/oauth/desktop/revoke", self.origin)),
        )
        .map_err(|_| GatewayAuthorityError::InvalidInput)?;
        let endpoints = VerifiedGatewayEndpoints::new(&self.origin, None, Some(oauth))
            .map_err(|_| GatewayAuthorityError::InvalidInput)?
            .with_account_profile()
            .map_err(|_| GatewayAuthorityError::InvalidInput)?;
        Ok(GatewayTransportFactory::new(
            self.dialer.clone(),
            endpoints,
            GatewayTransportLimits::new(Duration::from_secs(30), 64 * 1024 * 1024)
                .map_err(|_| GatewayAuthorityError::InvalidInput)?,
        )
        .with_keep_alive_slot(self.keep_alive_slot.clone()))
    }

    /// Construct a bounded account metadata client over the sole reviewed transport without exposing SDK types.
    pub(crate) fn discovery_client(
        &self,
        authority: Arc<dyn crate::gateway_transport::GatewayHttpAuthority>,
        outcomes: Arc<dyn GatewayHttpOutcomes>,
        deadline: Instant,
    ) -> Result<GatewayAccountClient, GatewayAuthorityError> {
        let transport = self.transport(authority, outcomes, deadline)?;
        GatewayAccountClient::new(&self.origin, transport).map_err(map_account)
    }

    /// List up to 100 non-deleted SDK gateway connections owned by `auth` (`spec revision R490`).
    pub async fn list_connections(
        &self,
        auth: &AuthContext,
    ) -> Result<
        openmybot_contracts::sdk_gateway_login::SdkGatewayConnectionList,
        GatewayAuthorityError,
    > {
        self.check_auth(auth)?;
        store::list_connections_for_actor(
            &self.pool,
            &self.deployment,
            &self.tenant,
            &self.origin,
            &self.recovery_gate,
            auth,
        )
        .await
    }

    /// Locally disconnect one SDK gateway connection in a single transaction without Vault access (`spec revision R490`).
    pub async fn disconnect_connection(
        &self,
        auth: &AuthContext,
        connection_id: Uuid,
        expected_revision: i64,
    ) -> Result<openmybot_contracts::sdk_gateway_login::SdkGatewayDisconnected, GatewayAuthorityError>
    {
        self.check_auth(auth)?;
        store::disconnect_connection_for_actor(
            &self.pool,
            &self.deployment,
            &self.tenant,
            self.audit_key.expose(),
            &self.recovery_gate,
            auth,
            connection_id,
            expected_revision,
        )
        .await
    }

    pub fn prepare_enrollment(
        &self,
        auth: AuthContext,
        name: &str,
        registered_client_id: &str,
    ) -> Result<GatewayEnrollment, GatewayAuthorityError> {
        self.check_auth(&auth)?;
        if !bounded(name, 100) || !bounded(registered_client_id, 256) {
            return Err(GatewayAuthorityError::InvalidInput);
        }
        Ok(GatewayEnrollment {
            auth,
            id: Uuid::now_v7(),
            name: name.to_owned(),
            issuer: self.origin.clone(),
            client_id: registered_client_id.to_owned(),
        })
    }

    pub async fn enroll(
        &self,
        enrollment: &GatewayEnrollment,
        tokens: &acosmi::TokenSet,
        cancel: CancellationToken,
        outcomes: Arc<dyn GatewayHttpOutcomes>,
    ) -> Result<GatewayConnectionReceipt, GatewayAuthorityError> {
        self.check_auth(&enrollment.auth)?;
        if enrollment.issuer != self.origin
            || tokens.client_id != enrollment.client_id
            || tokens.server_url != self.origin
        {
            return Err(GatewayAuthorityError::InvalidInput);
        }
        store::validate_token_shape(tokens, &enrollment.issuer, &enrollment.client_id)?;
        let deadline = Instant::now() + OPERATION_MAX;
        let fence = Arc::new(EnrollmentFence::new(
            self.pool.clone(),
            enrollment.auth.clone(),
            self.deployment.clone(),
            self.tenant.clone(),
            deadline,
            self.recovery_gate.clone(),
        ));
        let transport = self.transport(fence, outcomes, deadline)?;
        let account = GatewayAccountClient::new(&self.origin, transport).map_err(map_account)?;
        let metadata = account
            .fetch_metadata(cancel.clone())
            .await
            .map_err(map_account)?;
        let identity = account
            .fetch_profile(
                &metadata,
                &SecretBytes::new(tokens.access_token.as_bytes().to_vec()),
                cancel.clone(),
            )
            .await
            .map_err(map_account)?;
        let auth_generation = i64::try_from(enrollment.auth.auth_generation().get())
            .map_err(|_| GatewayAuthorityError::NotVisible)?;
        let scope = Scope {
            auth: enrollment.auth.clone(),
            deployment: self.deployment.clone(),
            tenant: self.tenant.clone(),
            connection_id: enrollment.id,
            expected_revision: 1,
            auth_generation,
            issuer: identity.issuer().to_owned(),
            client_id: enrollment.client_id.clone(),
            account_id: identity.account_id().to_owned(),
            organization_id: identity.organization_id().map(str::to_owned),
            cancel: cancel.clone(),
            deadline,
        };
        store::validate_token(tokens, &scope, 1)?;
        let session = DetachedSession::acquire(&self.pool, &cancel, deadline).await?;
        let effective_name =
            store::resolve_effective_connection_name(&enrollment.name, identity.display_summary());
        store::insert_enrollment(
            &session,
            &self.vault,
            self.audit_key.expose(),
            &scope,
            effective_name,
            tokens,
        )
        .await?;
        session.schedule_close();
        let verify = DetachedSession::acquire(&self.pool, &cancel, deadline).await?;
        verify.begin(&cancel, deadline).await?;
        let readback = async {
            let connection = store::load_connection(&verify, &scope, false).await?;
            let secret = connection
                .current_secret_id
                .ok_or(GatewayAuthorityError::Corrupt)?;
            let encrypted = store::load_secret(&verify, &scope, secret, 1).await?;
            Ok::<_, GatewayAuthorityError>((connection, secret, encrypted))
        }
        .await;
        let rollback = verify.rollback(&cancel, deadline).await;
        verify.schedule_close();
        let (connection, secret, encrypted) = match (readback, rollback) {
            (Ok(value), Ok(())) => value,
            _ => return Err(GatewayAuthorityError::CommitUnknown),
        };
        let confirmed = store::open_tokens(&self.vault, secret, &encrypted, &scope, 1)?;
        if connection.state != "ready"
            || connection.credential_generation != 1
            || !store::token_bytes_equal(&confirmed, tokens)
        {
            return Err(GatewayAuthorityError::CommitUnknown);
        }
        Ok(GatewayConnectionReceipt {
            id: enrollment.id,
            revision: 1,
            credential_generation: 1,
        })
    }

    pub async fn operation(
        &self,
        auth: AuthContext,
        id: Uuid,
        expected_revision: i64,
        cancel: CancellationToken,
        deadline: Instant,
        outcomes: Arc<dyn GatewayHttpOutcomes>,
    ) -> Result<GatewayOperation, GatewayAuthorityError> {
        self.check_auth(&auth)?;
        let now = Instant::now();
        if expected_revision <= 0 || deadline <= now {
            return Err(GatewayAuthorityError::InvalidInput);
        }
        let deadline = deadline.min(now + OPERATION_MAX);
        self.open_operation(
            auth,
            id,
            expected_revision,
            None,
            cancel,
            deadline,
            Duration::from_secs(10),
            outcomes,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn model_operation(
        &self,
        auth: AuthContext,
        id: Uuid,
        expected_revision: i64,
        model: &str,
        wire: GatewayModelWire,
        cancel: CancellationToken,
        deadline: Instant,
        stall: Duration,
        outcomes: Arc<dyn GatewayHttpOutcomes>,
    ) -> Result<GatewayOperation, GatewayAuthorityError> {
        self.check_auth(&auth)?;
        let now = Instant::now();
        if expected_revision <= 0
            || deadline <= now
            || stall.is_zero()
            || now.checked_add(stall).is_none()
            || !bounded(model, 463)
        {
            return Err(GatewayAuthorityError::InvalidInput);
        }
        self.open_operation(
            auth,
            id,
            expected_revision,
            Some((model, wire)),
            cancel,
            deadline,
            stall,
            outcomes,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn open_operation(
        &self,
        auth: AuthContext,
        id: Uuid,
        expected_revision: i64,
        model: Option<(&str, GatewayModelWire)>,
        cancel: CancellationToken,
        deadline: Instant,
        stall: Duration,
        outcomes: Arc<dyn GatewayHttpOutcomes>,
    ) -> Result<GatewayOperation, GatewayAuthorityError> {
        let auth_generation = i64::try_from(auth.auth_generation().get())
            .map_err(|_| GatewayAuthorityError::NotVisible)?;
        let seed_scope = Scope {
            auth: auth.clone(),
            deployment: self.deployment.clone(),
            tenant: self.tenant.clone(),
            connection_id: id,
            expected_revision,
            auth_generation,
            issuer: self.origin.clone(),
            client_id: String::new(),
            account_id: String::new(),
            organization_id: None,
            cancel: cancel.clone(),
            deadline,
        };
        let session = DetachedSession::acquire(&self.pool, &cancel, deadline).await?;
        session.begin(&cancel, deadline).await?;
        session.verify_actor(&auth, &cancel, deadline, true).await?;
        let row=session.query_opt("SELECT issuer,client_id,account_id,organization_id,revision,auth_generation FROM public.sdk_gateway_connections WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 AND enabled AND deleted_at IS NULL FOR SHARE",
            &[&id,&self.deployment.as_str(),&self.tenant.as_str(),&auth.actor().as_str()],&cancel,deadline).await?.ok_or(GatewayAuthorityError::NotVisible)?;
        let scope = Scope {
            issuer: row
                .try_get("issuer")
                .map_err(|_| GatewayAuthorityError::Corrupt)?,
            client_id: row
                .try_get("client_id")
                .map_err(|_| GatewayAuthorityError::Corrupt)?,
            account_id: row
                .try_get("account_id")
                .map_err(|_| GatewayAuthorityError::Corrupt)?,
            organization_id: row
                .try_get("organization_id")
                .map_err(|_| GatewayAuthorityError::Corrupt)?,
            ..seed_scope
        };
        let rev: i64 = row
            .try_get("revision")
            .map_err(|_| GatewayAuthorityError::Corrupt)?;
        let ag: i64 = row
            .try_get("auth_generation")
            .map_err(|_| GatewayAuthorityError::Corrupt)?;
        session.rollback(&cancel, deadline).await?;
        session.schedule_close();
        if rev != expected_revision || ag != auth_generation {
            return Err(GatewayAuthorityError::Conflict);
        }
        if scope.issuer != self.origin
            || !bounded(&scope.client_id, 256)
            || !bounded(&scope.account_id, 256)
            || scope
                .organization_id
                .as_deref()
                .is_some_and(|value| !bounded(value, 256))
        {
            return Err(GatewayAuthorityError::Corrupt);
        }
        let inner = AuthorityInner::new(
            self.pool.clone(),
            self.vault.clone(),
            SecretBytes::new(self.audit_key.expose().to_vec()),
            scope,
            model.is_some(),
            self.recovery_gate.clone(),
        );
        let http_authority: Arc<dyn crate::gateway_transport::GatewayHttpAuthority> = inner.clone();
        let transport =
            self.transport_with_model(http_authority, outcomes, deadline, stall, model)?;
        inner.set_transport(transport.clone())?;
        let authority: Arc<dyn StrictTokenAuthority> = inner;
        Ok(GatewayOperation {
            authority,
            transport,
        })
    }

    fn check_auth(&self, auth: &AuthContext) -> Result<(), GatewayAuthorityError> {
        if auth.deployment() != &self.deployment
            || auth.tenant() != &self.tenant
            || !(auth.has_role(Role::User) || auth.has_role(Role::Admin))
        {
            return Err(GatewayAuthorityError::NotVisible);
        }
        Ok(())
    }

    fn transport(
        &self,
        authority: Arc<dyn crate::gateway_transport::GatewayHttpAuthority>,
        outcomes: Arc<dyn GatewayHttpOutcomes>,
        deadline: Instant,
    ) -> Result<Arc<dyn HttpTransport>, GatewayAuthorityError> {
        self.transport_with_model(authority, outcomes, deadline, Duration::from_secs(10), None)
    }

    fn transport_with_model(
        &self,
        authority: Arc<dyn crate::gateway_transport::GatewayHttpAuthority>,
        outcomes: Arc<dyn GatewayHttpOutcomes>,
        deadline: Instant,
        stall: Duration,
        model: Option<(&str, GatewayModelWire)>,
    ) -> Result<Arc<dyn HttpTransport>, GatewayAuthorityError> {
        let oauth = GatewayOAuthEndpoints::new(
            GatewayOAuthProfile::Desktop,
            &format!("{}/oauth/desktop/register", self.origin),
            &format!("{}/oauth/desktop/token", self.origin),
            Some(&format!("{}/oauth/desktop/revoke", self.origin)),
        )
        .map_err(|_| GatewayAuthorityError::InvalidInput)?;
        let endpoints = VerifiedGatewayEndpoints::new(&self.origin, model, Some(oauth))
            .map_err(|_| GatewayAuthorityError::InvalidInput)?
            .with_account_profile()
            .map_err(|_| GatewayAuthorityError::InvalidInput)?;
        GatewayTransportFactory::new(
            self.dialer.clone(),
            endpoints,
            GatewayTransportLimits::new(Duration::from_secs(30), 64 * 1024 * 1024)
                .map_err(|_| GatewayAuthorityError::InvalidInput)?,
        )
        .with_keep_alive_slot(self.keep_alive_slot.clone())
        .for_operation(authority, outcomes, deadline, stall)
        .map_err(|_| GatewayAuthorityError::InvalidInput)
    }
}

fn normalize_origin(raw: &str) -> Result<String, GatewayAuthorityError> {
    if raw.is_empty() || raw.trim() != raw || raw.len() > 2048 {
        return Err(GatewayAuthorityError::InvalidInput);
    }
    let url = Url::parse(raw).map_err(|_| GatewayAuthorityError::InvalidInput)?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(GatewayAuthorityError::InvalidInput);
    }
    let path = url.path().trim_end_matches('/');
    if !matches!(path, "" | "/api/v4") {
        return Err(GatewayAuthorityError::InvalidInput);
    }
    Ok(url.origin().ascii_serialization())
}

fn bounded(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

fn map_account(error: GatewayAccountError) -> GatewayAuthorityError {
    match error {
        GatewayAccountError::Cancelled => GatewayAuthorityError::Cancelled,
        GatewayAccountError::Timeout => GatewayAuthorityError::Timeout,
        _ => GatewayAuthorityError::AccountProtocol,
    }
}
