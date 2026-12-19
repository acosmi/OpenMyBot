//! Bounded same-origin Desktop HTTP framing for macOS native accessibility control
//! (`spec revision R491`).
//!
//! Only performs request path/payload validation and closed response decoding. Target authority,
//! exclusion rules, OS permission checks, and local confirmation remain enforced by the host.

#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]

use openmybot_contracts::ids::ThreadId;
#[cfg(target_arch = "wasm32")]
use openmybot_contracts::native_control::{
    GrantNativeTargetRequest, NativeOsPermission, RequestNativeOsPermissionRequest,
};
use openmybot_contracts::native_control::{
    MAX_NATIVE_DISPLAY_TEXT_BYTES, MAX_NATIVE_TARGET_CANDIDATES, NATIVE_CONTROL_SCHEMA_VERSION,
    NativeControlStateResponse, NativeOsPermissionsResponse, NativeTargetCandidatesResponse,
    valid_native_candidate_id,
};

use super::ApiError;

/// Maximum native target grant duration in whole seconds (15 minutes).
pub(crate) const MAX_NATIVE_TARGET_GRANT_SECONDS: u32 = 900;
const MAX_THREAD_ID_BYTES: usize = 128;

const TARGET_CANDIDATES_PATH: &str = "/api/native/target-candidates";
const OS_PERMISSION_PATH: &str = "/api/native/os-permission";

fn thread_state_path(thread_id: &ThreadId) -> Result<String, ApiError> {
    let raw = thread_id.as_str();
    if raw.is_empty() || raw.len() > MAX_THREAD_ID_BYTES || raw.as_bytes().contains(&0) {
        return Err(ApiError::NotSubmitted);
    }
    Ok(format!(
        "/api/native/threads/{}",
        super::encode_url_component(raw)
    ))
}

fn thread_target_path(thread_id: &ThreadId) -> Result<String, ApiError> {
    Ok(format!("{}/target", thread_state_path(thread_id)?))
}

pub(crate) fn validate_candidates_response(
    response: &NativeTargetCandidatesResponse,
) -> Result<(), ApiError> {
    if response.schema_version != NATIVE_CONTROL_SCHEMA_VERSION
        || response.candidates.len() > MAX_NATIVE_TARGET_CANDIDATES
    {
        return Err(ApiError::InvalidResponse);
    }
    for candidate in &response.candidates {
        if !valid_native_candidate_id(&candidate.candidate_id)
            || candidate.app_name.len() > MAX_NATIVE_DISPLAY_TEXT_BYTES
            || candidate.window_title.len() > MAX_NATIVE_DISPLAY_TEXT_BYTES
        {
            return Err(ApiError::InvalidResponse);
        }
    }
    Ok(())
}

pub(crate) fn validate_state_response(
    response: &NativeControlStateResponse,
) -> Result<(), ApiError> {
    if response.schema_version != NATIVE_CONTROL_SCHEMA_VERSION {
        return Err(ApiError::InvalidResponse);
    }
    if let Some(target) = &response.target
        && (target.target_id.is_empty()
            || target.remaining_seconds > MAX_NATIVE_TARGET_GRANT_SECONDS
            || target.app_name.len() > MAX_NATIVE_DISPLAY_TEXT_BYTES
            || target.window_title.len() > MAX_NATIVE_DISPLAY_TEXT_BYTES)
    {
        return Err(ApiError::InvalidResponse);
    }
    Ok(())
}

pub(crate) fn validate_os_permissions_response(
    response: &NativeOsPermissionsResponse,
) -> Result<(), ApiError> {
    if response.schema_version != NATIVE_CONTROL_SCHEMA_VERSION {
        return Err(ApiError::InvalidResponse);
    }
    Ok(())
}

/// `GET /api/native/target-candidates`: enumerate eligible candidate windows on explicit user action.
pub(crate) async fn list_target_candidates() -> Result<NativeTargetCandidatesResponse, ApiError> {
    #[cfg(target_arch = "wasm32")]
    {
        use crate::api::request::Request;

        let response = Request::send(Request::get(TARGET_CANDIDATES_PATH)).await?;
        if response.status() != 200 {
            return Err(super::response_error(&response).await);
        }
        let payload = Request::decode::<NativeTargetCandidatesResponse>(&response).await?;
        validate_candidates_response(&payload)?;
        Ok(payload)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        Err(ApiError::Unavailable)
    }
}

/// `GET /api/native/threads/{thread_id}`: read authoritative native control state for one thread.
pub(crate) async fn get_control_state(
    thread_id: &ThreadId,
) -> Result<NativeControlStateResponse, ApiError> {
    let path = thread_state_path(thread_id)?;
    #[cfg(target_arch = "wasm32")]
    {
        use crate::api::request::Request;

        let response = Request::send(Request::get(&path)).await?;
        if response.status() != 200 {
            return Err(super::response_error(&response).await);
        }
        let payload = Request::decode::<NativeControlStateResponse>(&response).await?;
        validate_state_response(&payload)?;
        Ok(payload)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = path;
        Err(ApiError::Unavailable)
    }
}

/// `PUT /api/native/threads/{thread_id}/target`: grant one listed candidate window to this thread.
///
/// Requires fresh local confirmation on the Desktop host; returns `ApiError::LocalConfirmationRequired`
/// when the host replies `401 identity_sensitive_write_session_not_fresh` (caller must never replay
/// automatically) and `ApiError::NotFound` when the candidate expired or the window disappeared.
pub(crate) async fn grant_target(
    thread_id: &ThreadId,
    candidate_id: &str,
) -> Result<NativeControlStateResponse, ApiError> {
    let path = thread_target_path(thread_id)?;
    if !valid_native_candidate_id(candidate_id) {
        return Err(ApiError::NotSubmitted);
    }
    #[cfg(target_arch = "wasm32")]
    {
        use crate::api::request::Request;

        let body = GrantNativeTargetRequest {
            candidate_id: candidate_id.to_owned(),
        };
        let request = Request::put(&path)
            .json(&body)
            .map_err(|_| ApiError::NotSubmitted)?;
        let response = Request::send(request).await?;
        if response.status() != 200 {
            return Err(super::response_error(&response).await);
        }
        let payload = Request::decode::<NativeControlStateResponse>(&response).await?;
        validate_state_response(&payload)?;
        Ok(payload)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = path;
        Err(ApiError::Unavailable)
    }
}

/// `DELETE /api/native/threads/{thread_id}/target`: idempotently revoke the thread's native target.
pub(crate) async fn revoke_target(
    thread_id: &ThreadId,
) -> Result<NativeControlStateResponse, ApiError> {
    let path = thread_target_path(thread_id)?;
    #[cfg(target_arch = "wasm32")]
    {
        use crate::api::request::Request;

        let response = Request::send(Request::delete(&path)).await?;
        if response.status() != 200 {
            return Err(super::response_error(&response).await);
        }
        let payload = Request::decode::<NativeControlStateResponse>(&response).await?;
        validate_state_response(&payload)?;
        Ok(payload)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = path;
        Err(ApiError::Unavailable)
    }
}

/// `POST /api/native/os-permission`: ask the Desktop host to prompt for macOS Accessibility access.
pub(crate) async fn request_accessibility_permission()
-> Result<NativeOsPermissionsResponse, ApiError> {
    #[cfg(target_arch = "wasm32")]
    {
        use crate::api::request::Request;

        let body = RequestNativeOsPermissionRequest {
            permission: NativeOsPermission::Accessibility,
        };
        let request = Request::post(OS_PERMISSION_PATH)
            .json(&body)
            .map_err(|_| ApiError::NotSubmitted)?;
        let response = Request::send(request).await?;
        if response.status() != 200 {
            return Err(super::response_error(&response).await);
        }
        let payload = Request::decode::<NativeOsPermissionsResponse>(&response).await?;
        validate_os_permissions_response(&payload)?;
        Ok(payload)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        Err(ApiError::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use openmybot_contracts::native_control::{
        NativeAccessibilityPermissionState, NativeControlMode, NativeGrantedTarget,
        NativeOsPermissions, NativeTargetCandidate,
    };

    use super::*;

    #[test]
    fn thread_paths_encode_single_segment_and_reject_invalid_ids() {
        assert_eq!(
            thread_state_path(&ThreadId::new("thread/1?x=2")).unwrap(),
            "/api/native/threads/thread%2F1%3Fx%3D2"
        );
        assert_eq!(
            thread_target_path(&ThreadId::new("thread-abc")).unwrap(),
            "/api/native/threads/thread-abc/target"
        );
        assert_eq!(
            thread_state_path(&ThreadId::new("")).unwrap_err(),
            ApiError::NotSubmitted
        );
        assert_eq!(
            thread_state_path(&ThreadId::new("a\0b")).unwrap_err(),
            ApiError::NotSubmitted
        );
        assert_eq!(
            thread_state_path(&ThreadId::new("t".repeat(MAX_THREAD_ID_BYTES + 1))).unwrap_err(),
            ApiError::NotSubmitted
        );
    }

    #[test]
    fn response_validators_enforce_closed_schema_bounds_and_candidate_ids() {
        let valid_id = "nc-0123456789abcdef0123456789abcdef";
        let valid_candidates = NativeTargetCandidatesResponse {
            schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
            candidates: vec![NativeTargetCandidate {
                candidate_id: valid_id.to_owned(),
                app_name: "TextEdit".to_owned(),
                window_title: "Notes.txt".to_owned(),
            }],
            truncated: false,
        };
        assert!(validate_candidates_response(&valid_candidates).is_ok());

        let mut bad_schema = valid_candidates.clone();
        bad_schema.schema_version = 2;
        assert_eq!(
            validate_candidates_response(&bad_schema).unwrap_err(),
            ApiError::InvalidResponse
        );

        let mut bad_id = valid_candidates.clone();
        bad_id.candidates[0].candidate_id = "bad-id".to_owned();
        assert_eq!(
            validate_candidates_response(&bad_id).unwrap_err(),
            ApiError::InvalidResponse
        );

        let mut too_many = valid_candidates;
        too_many.candidates = (0..=MAX_NATIVE_TARGET_CANDIDATES)
            .map(|idx| NativeTargetCandidate {
                candidate_id: format!("nc-{idx:032x}"),
                app_name: "App".to_owned(),
                window_title: "Win".to_owned(),
            })
            .collect();
        assert_eq!(
            validate_candidates_response(&too_many).unwrap_err(),
            ApiError::InvalidResponse
        );

        let valid_state = NativeControlStateResponse {
            schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
            permissions: NativeOsPermissions {
                accessibility: NativeAccessibilityPermissionState::Granted,
            },
            target: Some(NativeGrantedTarget {
                target_id: "nt-1".to_owned(),
                app_name: "TextEdit".to_owned(),
                window_title: "Draft".to_owned(),
                remaining_seconds: MAX_NATIVE_TARGET_GRANT_SECONDS,
            }),
            control: NativeControlMode::Idle,
        };
        assert!(validate_state_response(&valid_state).is_ok());

        let mut over_ttl = valid_state;
        over_ttl.target.as_mut().unwrap().remaining_seconds = MAX_NATIVE_TARGET_GRANT_SECONDS + 1;
        assert_eq!(
            validate_state_response(&over_ttl).unwrap_err(),
            ApiError::InvalidResponse
        );

        assert!(
            validate_os_permissions_response(&NativeOsPermissionsResponse {
                schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
                permissions: NativeOsPermissions {
                    accessibility: NativeAccessibilityPermissionState::Required,
                },
            })
            .is_ok()
        );
        assert_eq!(
            validate_os_permissions_response(&NativeOsPermissionsResponse {
                schema_version: 99,
                permissions: NativeOsPermissions {
                    accessibility: NativeAccessibilityPermissionState::Required,
                },
            })
            .unwrap_err(),
            ApiError::InvalidResponse
        );
    }

    #[test]
    fn status_error_mapping_distinguishes_freshness_not_visible_reconciliation_and_503() {
        assert_eq!(
            super::super::status_error_with_body(
                401,
                r#"{"code":"identity_sensitive_write_session_not_fresh"}"#
            ),
            ApiError::LocalConfirmationRequired
        );
        assert_eq!(
            super::super::status_error_with_body(401, r#"{"code":"unauthenticated"}"#),
            ApiError::Unauthorized
        );
        assert_eq!(
            super::super::status_error_with_body(404, r#"{"code":"not_visible"}"#),
            ApiError::NotFound
        );
        assert_eq!(
            super::super::status_error_with_body(202, r#"{"code":"reconciliation_required"}"#),
            ApiError::ReconciliationRequired
        );
        assert_eq!(
            super::super::status_error_with_body(503, r#"{"code":"dependency_unavailable"}"#),
            ApiError::Server
        );
    }
}
