use std::sync::Arc;

use async_trait::async_trait;
use openmybot_contracts::auth::AuthContext;
use openmybot_contracts::ids::{DeploymentId, TenantId};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::gateway_transport::{
    GatewayFenceError, GatewayHttpAuthority, GatewayHttpPermit, GatewayRequestDescriptor,
    GatewayRequestKind,
};

use super::GatewayAuthorityError;
use super::store::{self, DetachedSession};
use super::strict::AuthorityInner;
use crate::recovery_control::{RecoveryReadGate, RecoveryWorkerLease};

pub(super) struct EnrollmentFence {
    pool: crate::db::pool::DatabasePool,
    auth: AuthContext,
    deployment: DeploymentId,
    tenant: TenantId,
    deadline: Instant,
    recovery_gate: RecoveryReadGate,
}

impl EnrollmentFence {
    pub(super) fn new(
        pool: crate::db::pool::DatabasePool,
        auth: AuthContext,
        deployment: DeploymentId,
        tenant: TenantId,
        deadline: Instant,
        recovery_gate: RecoveryReadGate,
    ) -> Self {
        Self {
            pool,
            auth,
            deployment,
            tenant,
            deadline,
            recovery_gate,
        }
    }
}

/// Borrow the worker admission under the original deadline; the permit holds
/// it until its release or drop, which ends the transport's execute.
async fn admitted(
    gate: &RecoveryReadGate,
    deadline: Instant,
) -> Result<RecoveryWorkerLease<'static>, GatewayFenceError> {
    gate.borrow_worker_before(deadline.into_std())
        .await
        .map_err(|_| GatewayFenceError::Unavailable)
}

struct Permit {
    session: Arc<DetachedSession>,
    cancel: CancellationToken,
    deadline: Instant,
    close: bool,
    released: bool,
    _admission: RecoveryWorkerLease<'static>,
}

#[async_trait]
impl GatewayHttpPermit for Permit {
    fn effective_deadline(&self) -> Option<Instant> {
        Some(self.deadline)
    }

    async fn release_after_headers(mut self: Box<Self>) -> Result<(), GatewayFenceError> {
        let result = self.session.rollback(&self.cancel, self.deadline).await;
        if self.close || result.is_err() {
            self.session.schedule_close();
        }
        self.released = true;
        result.map_err(|_| GatewayFenceError::CleanupUnknown)
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        if !self.released {
            self.session.schedule_close();
        }
    }
}

fn map(error: impl Into<GatewayAuthorityError>) -> GatewayFenceError {
    match error.into() {
        GatewayAuthorityError::NotVisible
        | GatewayAuthorityError::Conflict
        | GatewayAuthorityError::InvalidInput => GatewayFenceError::Refused,
        GatewayAuthorityError::ReconciliationRequired
        | GatewayAuthorityError::CommitUnknown
        | GatewayAuthorityError::Corrupt => GatewayFenceError::CleanupUnknown,
        _ => GatewayFenceError::Unavailable,
    }
}

#[async_trait]
impl GatewayHttpAuthority for EnrollmentFence {
    async fn before_request(
        &self,
        request: GatewayRequestDescriptor,
        cancel: CancellationToken,
    ) -> Result<Box<dyn GatewayHttpPermit>, GatewayFenceError> {
        if !matches!(
            request.kind(),
            GatewayRequestKind::OAuthDiscovery | GatewayRequestKind::AccountProfile
        ) || request.streaming()
            || self.auth.deployment() != &self.deployment
            || self.auth.tenant() != &self.tenant
        {
            return Err(GatewayFenceError::Refused);
        }
        let admission = admitted(&self.recovery_gate, self.deadline).await?;
        let session = DetachedSession::acquire(&self.pool, &cancel, self.deadline)
            .await
            .map_err(map)?;
        session.begin(&cancel, self.deadline).await.map_err(map)?;
        session
            .verify_actor(&self.auth, &cancel, self.deadline, true)
            .await
            .map_err(map)?;
        admission
            .verify_current_before(self.deadline.into_std())
            .map_err(|_| GatewayFenceError::Unavailable)?;
        Ok(Box::new(Permit {
            session,
            cancel,
            deadline: self.deadline,
            close: true,
            released: false,
            _admission: admission,
        }))
    }
}

#[async_trait]
impl GatewayHttpAuthority for AuthorityInner {
    async fn before_request(
        &self,
        request: GatewayRequestDescriptor,
        cancel: CancellationToken,
    ) -> Result<Box<dyn GatewayHttpPermit>, GatewayFenceError> {
        if matches!(
            request.kind(),
            GatewayRequestKind::OAuthRegistration | GatewayRequestKind::OAuthRevocation
        ) {
            return Err(GatewayFenceError::Refused);
        }
        if request.kind() == GatewayRequestKind::Model && !self.allow_model {
            return Err(GatewayFenceError::Refused);
        }
        if request.streaming() && (request.kind() != GatewayRequestKind::Model || !self.allow_model)
        {
            return Err(GatewayFenceError::Refused);
        }

        let active = self.active_session();
        let op_deadline = active
            .as_ref()
            .map_or(self.scope.deadline, |state| state.deadline);
        let mut op_scope = self.scope.clone();
        op_scope.deadline = op_deadline;
        let admission = admitted(&self.recovery_gate, op_deadline).await?;

        let (session, operation_id, close) = match active {
            Some(active) => {
                if request.streaming()
                    || !matches!(
                        request.kind(),
                        GatewayRequestKind::OAuthDiscovery
                            | GatewayRequestKind::OAuthToken
                            | GatewayRequestKind::AccountProfile
                    )
                {
                    return Err(GatewayFenceError::Refused);
                }
                (active.session, active.operation_id, false)
            }
            None if matches!(
                request.kind(),
                GatewayRequestKind::Catalogue
                    | GatewayRequestKind::QuotaSummary
                    | GatewayRequestKind::WindowContinuePreference
                    | GatewayRequestKind::Model
            ) =>
            {
                (
                    DetachedSession::acquire(&self.pool, &cancel, op_deadline)
                        .await
                        .map_err(map)?,
                    None,
                    true,
                )
            }
            None => return Err(GatewayFenceError::Refused),
        };

        if request.kind() == GatewayRequestKind::OAuthToken {
            let operation_id = operation_id.ok_or(GatewayFenceError::Refused)?;
            store::admit_token_send(&session, &op_scope, operation_id, self.audit_key.expose())
                .await
                .map_err(map)?;
            self.mark_token_admitted(operation_id).map_err(map)?;
        } else if request.kind() == GatewayRequestKind::AccountProfile && operation_id.is_none() {
            return Err(GatewayFenceError::Refused);
        }

        session.begin(&cancel, op_deadline).await.map_err(map)?;
        let connection = store::load_connection(&session, &op_scope, false)
            .await
            .map_err(map)?;
        match request.kind() {
            GatewayRequestKind::Catalogue
            | GatewayRequestKind::QuotaSummary
            | GatewayRequestKind::WindowContinuePreference
            | GatewayRequestKind::Model
                if connection.state != "ready" =>
            {
                return Err(GatewayFenceError::Refused);
            }
            GatewayRequestKind::Catalogue
            | GatewayRequestKind::QuotaSummary
            | GatewayRequestKind::WindowContinuePreference
            | GatewayRequestKind::Model => {
                if connection.pending_operation_id.is_some() {
                    return Err(GatewayFenceError::CleanupUnknown);
                }
                let secret = connection
                    .current_secret_id
                    .ok_or(GatewayFenceError::CleanupUnknown)?;
                {
                    let client = session
                        .lock_client(&cancel, op_deadline)
                        .await
                        .map_err(map)?;
                    let client = client.as_ref().ok_or(GatewayFenceError::Unavailable)?;
                    let source_ref = op_scope.connection_id.to_string();
                    tokio::select! {
                        biased;
                        () = cancel.cancelled() => {
                            return Err(GatewayFenceError::Unavailable);
                        }
                        result = crate::restore_reconfirmation::require_confirmed_before(
                            &**client,
                            crate::restore_reconfirmation::RequirementSource {
                                cohort: admission.restore_cohort(),
                                kind: crate::restore_reconfirmation::RequirementKind::SdkSecret,
                                source_ref: &source_ref,
                            },
                            op_deadline.into_std(),
                        ) => result.map_err(|error| match error {
                            crate::restore_reconfirmation::RestoreReconfirmationError::NotConfirmed => {
                                GatewayFenceError::Refused
                            }
                            _ => GatewayFenceError::Unavailable,
                        })?,
                    }
                }
                store::load_secret(
                    &session,
                    &op_scope,
                    secret,
                    connection.credential_generation,
                )
                .await
                .map_err(map)?;
            }
            GatewayRequestKind::OAuthToken
            | GatewayRequestKind::OAuthDiscovery
            | GatewayRequestKind::AccountProfile => {
                let operation_id = operation_id.ok_or(GatewayFenceError::Refused)?;
                let operation = store::load_operation(&session, &op_scope, operation_id, false)
                    .await
                    .map_err(map)?;
                if !matches!(operation.state.as_str(), "pending" | "staged") {
                    return Err(GatewayFenceError::Refused);
                }
                if request.kind() == GatewayRequestKind::AccountProfile
                    && operation.token_admitted_at.is_none()
                {
                    return Err(GatewayFenceError::Refused);
                }
            }
            _ => return Err(GatewayFenceError::Refused),
        }
        admission
            .verify_current_before(op_deadline.into_std())
            .map_err(|_| GatewayFenceError::Unavailable)?;
        Ok(Box::new(Permit {
            session,
            cancel,
            deadline: op_deadline,
            close,
            released: false,
            _admission: admission,
        }))
    }
}

// Whole-owner enrollment uses the original token runner's one-use control shape.
// No Current, Auth, transaction or grant is retained by this SDK Arc.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EnrollmentRequestKind {
    Metadata,
    Profile,
}
impl EnrollmentRequestKind {
    fn request_kind(self) -> GatewayRequestKind {
        match self {
            Self::Metadata => GatewayRequestKind::OAuthDiscovery,
            Self::Profile => GatewayRequestKind::AccountProfile,
        }
    }
}
pub(crate) struct EnrollmentAcquireControl {
    pub(crate) request: GatewayRequestDescriptor,
    pub(crate) cancel: CancellationToken,
    pub(crate) reply:
        tokio::sync::oneshot::Sender<Result<EnrollmentPermitControl, GatewayFenceError>>,
}
pub(crate) struct EnrollmentPermitControl {
    pub(crate) release: tokio::sync::oneshot::Sender<()>,
    pub(crate) ack: tokio::sync::oneshot::Receiver<Result<(), GatewayFenceError>>,
}
pub(crate) struct EnrollmentFenceControl {
    pub(crate) acquire: tokio::sync::oneshot::Receiver<EnrollmentAcquireControl>,
    pub(crate) call_end: tokio::sync::oneshot::Receiver<EnrollmentFenceEnd>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EnrollmentFenceEnd {
    HeadersRelease,
    RequestEnded,
    Cancelled,
    Deadline,
    CallAbandoned,
}
struct EnrollmentAuthority {
    kind: EnrollmentRequestKind,
    acquire: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<EnrollmentAcquireControl>>>,
    recovery_gate: RecoveryReadGate,
    deadline: Option<Instant>,
}
#[async_trait]
impl GatewayHttpAuthority for EnrollmentAuthority {
    async fn before_request(
        &self,
        request: GatewayRequestDescriptor,
        cancel: CancellationToken,
    ) -> Result<Box<dyn GatewayHttpPermit>, GatewayFenceError> {
        let sender = self
            .acquire
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .ok_or(GatewayFenceError::Refused)?;
        if request.kind() != self.kind.request_kind()
            || request.streaming()
            || cancel.is_cancelled()
        {
            return Err(GatewayFenceError::Refused);
        }
        let deadline = self.deadline.ok_or(GatewayFenceError::Refused)?;
        let admission = admitted(&self.recovery_gate, deadline).await?;
        let (reply, receive) = tokio::sync::oneshot::channel();
        sender
            .send(EnrollmentAcquireControl {
                request,
                cancel: cancel.clone(),
                reply,
            })
            .map_err(|_| GatewayFenceError::Unavailable)?;
        let control = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(GatewayFenceError::CleanupUnknown),
            result = receive => result.map_err(|_| GatewayFenceError::CleanupUnknown)??,
        };
        // A refused recheck drops the delivered control, ending that header owner.
        admission
            .verify_current_before(deadline.into_std())
            .map_err(|_| GatewayFenceError::Unavailable)?;
        Ok(Box::new(EnrollmentPermit {
            control: Some(control),
            _admission: admission,
        }))
    }
}
struct EnrollmentPermit {
    control: Option<EnrollmentPermitControl>,
    _admission: RecoveryWorkerLease<'static>,
}
#[async_trait]
impl GatewayHttpPermit for EnrollmentPermit {
    async fn release_after_headers(mut self: Box<Self>) -> Result<(), GatewayFenceError> {
        let control = self
            .control
            .take()
            .ok_or(GatewayFenceError::CleanupUnknown)?;
        control
            .release
            .send(())
            .map_err(|_| GatewayFenceError::CleanupUnknown)?;
        control
            .ack
            .await
            .map_err(|_| GatewayFenceError::CleanupUnknown)?
    }
}
struct EnrollmentEndSignal(
    std::sync::Mutex<Option<tokio::sync::oneshot::Sender<EnrollmentFenceEnd>>>,
);
impl EnrollmentEndSignal {
    fn send(&self, end: EnrollmentFenceEnd) {
        if let Some(sender) = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = sender.send(end);
        }
    }
}
pub(crate) struct EnrollmentEndGuard {
    signal: Arc<EnrollmentEndSignal>,
    armed: bool,
}
impl EnrollmentEndGuard {
    pub(crate) fn finish(mut self, end: EnrollmentFenceEnd) {
        self.armed = false;
        self.signal.send(end);
    }
}
impl Drop for EnrollmentEndGuard {
    fn drop(&mut self) {
        if self.armed {
            self.signal.send(EnrollmentFenceEnd::CallAbandoned);
        }
    }
}
pub(crate) fn enrollment_headers_channel(
    kind: EnrollmentRequestKind,
    recovery_gate: RecoveryReadGate,
    deadline: Option<Instant>,
) -> (
    Arc<dyn GatewayHttpAuthority>,
    EnrollmentFenceControl,
    EnrollmentEndGuard,
) {
    let (acquire, acquire_receive) = tokio::sync::oneshot::channel();
    let (call_end, call_end_receive) = tokio::sync::oneshot::channel();
    (
        Arc::new(EnrollmentAuthority {
            kind,
            acquire: std::sync::Mutex::new(Some(acquire)),
            recovery_gate,
            deadline,
        }),
        EnrollmentFenceControl {
            acquire: acquire_receive,
            call_end: call_end_receive,
        },
        EnrollmentEndGuard {
            signal: Arc::new(EnrollmentEndSignal(std::sync::Mutex::new(Some(call_end)))),
            armed: true,
        },
    )
}
