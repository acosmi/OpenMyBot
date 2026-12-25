//! Application use cases for the five macOS native accessibility control commands
//! (`spec revision R491`).

use openmybot_contracts::auth::AuthContext;
use openmybot_contracts::error::AppError;
use openmybot_contracts::ids::ThreadId;
use openmybot_contracts::ids::thread::ThreadIdentity;
use openmybot_contracts::native_control::{
    NativeControlStateResponse, NativeOsPermission, NativeOsPermissionsResponse,
    NativeTargetCandidatesResponse, valid_native_candidate_id,
};

use crate::native::NativeComputer;
use crate::ports::ThreadDirectory;

fn require_native_computer(
    port: Option<&dyn NativeComputer>,
) -> Result<&dyn NativeComputer, AppError> {
    port.ok_or(AppError::DependencyUnavailable {
        dependency: "native_control",
    })
}

async fn require_visible_thread<D: ThreadDirectory>(
    threads: &D,
    auth: &AuthContext,
    thread_id: &ThreadId,
) -> Result<(), AppError> {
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
    Ok(())
}

/// Read current native accessibility control state for one visible thread.
pub async fn get_native_control_state<D: ThreadDirectory>(
    port: Option<&dyn NativeComputer>,
    threads: &D,
    auth: &AuthContext,
    thread_id: ThreadId,
) -> Result<NativeControlStateResponse, AppError> {
    let native = require_native_computer(port)?;
    require_visible_thread(threads, auth, &thread_id).await?;
    native
        .state(auth, &thread_id)
        .await
        .map_err(|error| error.into_app_error())
}

/// Enumerate eligible native target window candidates for the local user.
pub async fn list_native_target_candidates(
    port: Option<&dyn NativeComputer>,
    auth: &AuthContext,
) -> Result<NativeTargetCandidatesResponse, AppError> {
    let native = require_native_computer(port)?;
    native
        .candidates(auth)
        .await
        .map_err(|error| error.into_app_error())
}

/// Authorize one candidate window for native control on a visible thread.
pub async fn grant_native_target<D: ThreadDirectory>(
    port: Option<&dyn NativeComputer>,
    threads: &D,
    auth: &AuthContext,
    thread_id: ThreadId,
    candidate_id: String,
) -> Result<NativeControlStateResponse, AppError> {
    let native = require_native_computer(port)?;
    if !valid_native_candidate_id(&candidate_id) {
        return Err(AppError::MalformedPayload {
            field: "candidateId",
        });
    }
    require_visible_thread(threads, auth, &thread_id).await?;
    native
        .grant(auth, &thread_id, &candidate_id)
        .await
        .map_err(|error| error.into_app_error())
}

/// Idempotently revoke native target authorization on a visible thread.
pub async fn revoke_native_target<D: ThreadDirectory>(
    port: Option<&dyn NativeComputer>,
    threads: &D,
    auth: &AuthContext,
    thread_id: ThreadId,
) -> Result<NativeControlStateResponse, AppError> {
    let native = require_native_computer(port)?;
    require_visible_thread(threads, auth, &thread_id).await?;
    native
        .revoke(auth, &thread_id)
        .await
        .map_err(|error| error.into_app_error())
}

/// Prompt the OS for the closed native permission kind (`accessibility`).
pub async fn request_native_os_permission(
    port: Option<&dyn NativeComputer>,
    auth: &AuthContext,
    permission: NativeOsPermission,
) -> Result<NativeOsPermissionsResponse, AppError> {
    let native = require_native_computer(port)?;
    native
        .request_os_permission(auth, permission)
        .await
        .map_err(|error| error.into_app_error())
}
