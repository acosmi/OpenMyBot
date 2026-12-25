//! Authenticated ScreenSession ticket issuance, control, input, and thread-computer
//! administration through the single `ApplicationService` boundary (`spec revision R487`).

use async_trait::async_trait;
use openmybot_contracts::auth::AuthContext;
use openmybot_contracts::error::AppError;
use openmybot_contracts::ids::ThreadId;
use openmybot_contracts::ids::thread::ThreadIdentity;
use openmybot_contracts::screen::{
    ScreenControlRequest, ScreenControlState, ScreenInputAccepted, ScreenInputRequest,
    ScreenSessionRequest, ScreenSessionTicket, ThreadComputerView,
};

use crate::ports::ThreadDirectory;

/// Stable Computer-port failures without ticket, origin, actor, or stream values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ScreenSessionAdministrationError {
    /// Closed request/binding validation failed.
    #[error("screen_session_invalid field={field}")]
    InvalidInput {
        /// Static field name only.
        field: &'static str,
    },
    /// The exact target is absent or invisible under current authority.
    #[error("screen_session_not_visible")]
    NotVisible,
    /// Active viewers plus pending tickets reached the configured cap.
    #[error("screen_session_viewer_limit")]
    ViewerLimit,
    /// Control lease transition or human input conflict (HTTP 409 `screen_control`).
    #[error("screen_session_control_conflict")]
    ControlConflict,
    /// CSPRNG, clock, or ScreenHub authority is unavailable.
    #[error("screen_session_unavailable")]
    Unavailable,
}

impl ScreenSessionAdministrationError {
    /// Stable public application mapping.
    #[must_use]
    pub const fn into_app_error(self) -> AppError {
        match self {
            Self::InvalidInput { field } => AppError::MalformedPayload { field },
            Self::NotVisible => AppError::NotVisible,
            Self::ViewerLimit => AppError::RequestConflict {
                resource: "screen_viewers",
            },
            Self::ControlConflict => AppError::RequestConflict {
                resource: "screen_control",
            },
            Self::Unavailable => AppError::DependencyUnavailable {
                dependency: "screen_sessions",
            },
        }
    }
}

/// Screen ticket and control authority implemented by `openmybot-computer` / Desktop
/// and shared across Server and Desktop.
#[async_trait]
pub trait ScreenSessionAdministration: Send + Sync {
    /// Resolve the exact target under current auth and issue one host-bound ticket.
    async fn issue(
        &self,
        auth: &AuthContext,
        request: ScreenSessionRequest,
    ) -> Result<ScreenSessionTicket, ScreenSessionAdministrationError>;

    /// Take, release, or stop human control of an active screen session (`spec revision R487`).
    async fn control(
        &self,
        _auth: &AuthContext,
        _request: ScreenControlRequest,
    ) -> Result<ScreenControlState, ScreenSessionAdministrationError> {
        Err(ScreenSessionAdministrationError::Unavailable)
    }

    /// Forward a bounded batch of validated human input events (`spec revision R487`).
    async fn apply_input(
        &self,
        _auth: &AuthContext,
        _request: ScreenInputRequest,
    ) -> Result<ScreenInputAccepted, ScreenSessionAdministrationError> {
        Err(ScreenSessionAdministrationError::Unavailable)
    }

    /// Read the active browser computer state for a thread without launching Engine (`spec revision R487`).
    async fn thread_computer(
        &self,
        _auth: &AuthContext,
        _thread_id: &ThreadId,
    ) -> Result<ThreadComputerView, ScreenSessionAdministrationError> {
        Err(ScreenSessionAdministrationError::Unavailable)
    }
}

/// Fail-closed default until a Computer authority is explicitly injected.
#[derive(Debug, Default)]
pub struct NoScreenSessionAdministration;

#[async_trait]
impl ScreenSessionAdministration for NoScreenSessionAdministration {
    async fn issue(
        &self,
        _auth: &AuthContext,
        _request: ScreenSessionRequest,
    ) -> Result<ScreenSessionTicket, ScreenSessionAdministrationError> {
        Err(ScreenSessionAdministrationError::Unavailable)
    }
}

/// Issue an actor-scoped ScreenSession ticket without moving authority into transport.
pub async fn issue_screen_session(
    port: &dyn ScreenSessionAdministration,
    auth: &AuthContext,
    request: ScreenSessionRequest,
) -> Result<ScreenSessionTicket, AppError> {
    port.issue(auth, request)
        .await
        .map_err(ScreenSessionAdministrationError::into_app_error)
}

/// Apply a closed `take` / `release` / `stop` transition through the screen authority port.
pub async fn control_screen_session(
    port: &dyn ScreenSessionAdministration,
    auth: &AuthContext,
    request: ScreenControlRequest,
) -> Result<ScreenControlState, AppError> {
    port.control(auth, request)
        .await
        .map_err(ScreenSessionAdministrationError::into_app_error)
}

/// Forward a bounded batch of human screen input events through the screen authority port.
pub async fn apply_screen_input(
    port: &dyn ScreenSessionAdministration,
    auth: &AuthContext,
    request: ScreenInputRequest,
) -> Result<ScreenInputAccepted, AppError> {
    port.apply_input(auth, request)
        .await
        .map_err(ScreenSessionAdministrationError::into_app_error)
}

/// Read the active browser computer state for one visible thread without launching Engine.
///
/// The port is queried first so hosts whose port uses the default `Unavailable` implementation
/// (such as Server) return `503 dependency_unavailable` unconditionally without leaking thread
/// existence; when a Desktop host implements `thread_computer`, thread plausibility (`400`) and
/// actor visibility (`404`) are still enforced centrally here.
pub async fn get_thread_computer<D: ThreadDirectory>(
    port: &dyn ScreenSessionAdministration,
    threads: &D,
    auth: &AuthContext,
    thread_id: &ThreadId,
) -> Result<ThreadComputerView, AppError> {
    let view = port
        .thread_computer(auth, thread_id)
        .await
        .map_err(ScreenSessionAdministrationError::into_app_error)?;
    if !ThreadIdentity::is_plausible(thread_id) {
        return Err(AppError::MalformedPayload { field: "thread_id" });
    }
    let known = threads
        .thread_known(auth.deployment(), auth.tenant(), auth.actor(), thread_id)
        .await
        .map_err(|error| error.into_app_error())?;
    if !known {
        return Err(AppError::NotVisible);
    }
    Ok(view)
}
