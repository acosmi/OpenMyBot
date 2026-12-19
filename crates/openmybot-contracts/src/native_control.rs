//! Closed WASM-safe DTOs for macOS native accessibility control commands (`spec revision R491`).
//!
//! Window titles and application names carried here are untrusted display text only, never
//! authorization inputs. Candidate identifiers are opaque per-listing tokens (`nc-` + 32
//! lowercase hexadecimal characters).

use serde::{Deserialize, Serialize};

fn deserialize_required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// Current closed schema version for native control DTO responses.
pub const NATIVE_CONTROL_SCHEMA_VERSION: u32 = 1;
/// Maximum candidates returned by `ListNativeTargetCandidates`.
pub const MAX_NATIVE_TARGET_CANDIDATES: usize = 64;
/// Maximum UTF-8 byte length for untrusted display text (`appName`, `windowTitle`).
pub const MAX_NATIVE_DISPLAY_TEXT_BYTES: usize = 256;
/// Prefix required on every opaque native target candidate identifier.
pub const NATIVE_CANDIDATE_ID_PREFIX: &str = "nc-";
/// Exact lowercase hexadecimal suffix length for native target candidate identifiers.
pub const NATIVE_CANDIDATE_ID_HEX_LEN: usize = 32;

/// Validate the closed `nc-` + 32 lowercase hex character candidate identifier format.
#[must_use]
pub fn valid_native_candidate_id(value: &str) -> bool {
    let Some(hex) = value.strip_prefix(NATIVE_CANDIDATE_ID_PREFIX) else {
        return false;
    };
    hex.len() == NATIVE_CANDIDATE_ID_HEX_LEN
        && hex
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Closed OS permission kind that may be requested by the local user (`spec revision R491`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeOsPermission {
    /// macOS Accessibility permission (`AXIsProcessTrustedWithOptions`).
    Accessibility,
}

/// Closed accessibility permission state reported by the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeAccessibilityPermissionState {
    /// Accessibility permission is granted to the current host process.
    Granted,
    /// Accessibility permission is not granted and user action is required.
    Required,
    /// Accessibility permission could not be observed (e.g., owner lock not held or unresolved).
    Unknown,
}

/// Closed permission bundle returned by native control state and permission-request commands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NativeOsPermissions {
    /// Current accessibility permission state.
    pub accessibility: NativeAccessibilityPermissionState,
}

/// Closed host control mode for native accessibility control.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeControlMode {
    /// Host is ready and not currently running a native action.
    Idle,
    /// A native action is currently in flight.
    Acting,
    /// A prior native action had an unknown commit state; host restart is required to recover.
    ReconciliationRequired,
    /// Native control is unavailable (lock not held, OS permission denied, or unsupported host).
    Unavailable,
}

/// Request body for `PUT /api/native/threads/{thread_id}/target`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GrantNativeTargetRequest {
    /// Opaque candidate identifier from the actor's latest candidate listing.
    pub candidate_id: String,
}

/// Request body for `POST /api/native/os-permission`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RequestNativeOsPermissionRequest {
    /// Closed OS permission to request.
    pub permission: NativeOsPermission,
}

/// One candidate window presented to the local user for explicit target authorization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NativeTargetCandidate {
    /// Opaque candidate identifier (`nc-` + 32 lowercase hex digits), valid only for its listing.
    pub candidate_id: String,
    /// Untrusted application display name (bounded to 256 UTF-8 bytes).
    pub app_name: String,
    /// Untrusted window title display text (bounded to 256 UTF-8 bytes).
    pub window_title: String,
}

/// Response DTO for [`crate::command::AppCommand::ListNativeTargetCandidates`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NativeTargetCandidatesResponse {
    /// Closed response schema version (`1`).
    pub schema_version: u32,
    /// Bounded list of eligible candidate windows (at most 64).
    pub candidates: Vec<NativeTargetCandidate>,
    /// True when enumeration stopped at the 64-window cap.
    pub truncated: bool,
}

/// Currently authorized target window summary for a thread.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NativeGrantedTarget {
    /// Opaque target handle returned by the native control kernel.
    pub target_id: String,
    /// Untrusted application display name (bounded to 256 UTF-8 bytes).
    pub app_name: String,
    /// Untrusted window title display text (bounded to 256 UTF-8 bytes).
    pub window_title: String,
    /// Remaining authorization lifetime in whole seconds (up to 900 seconds).
    pub remaining_seconds: u32,
}

/// Response DTO for [`crate::command::AppCommand::GetNativeControlState`],
/// [`crate::command::AppCommand::GrantNativeTarget`], and
/// [`crate::command::AppCommand::RevokeNativeTarget`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NativeControlStateResponse {
    /// Closed response schema version (`1`).
    pub schema_version: u32,
    /// Current OS permission state.
    pub permissions: NativeOsPermissions,
    /// Active target grant for this thread, or `null` when none is granted.
    #[serde(deserialize_with = "deserialize_required_option")]
    pub target: Option<NativeGrantedTarget>,
    /// Current host native control mode.
    pub control: NativeControlMode,
}

/// Response DTO for [`crate::command::AppCommand::RequestNativeOsPermission`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NativeOsPermissionsResponse {
    /// Closed response schema version (`1`).
    pub schema_version: u32,
    /// Observed OS permission state after handling the request.
    pub permissions: NativeOsPermissions,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    #[test]
    fn candidate_id_validation_accepts_only_nc_plus_32_lowercase_hex() {
        assert!(valid_native_candidate_id(
            "nc-0123456789abcdef0123456789abcdef"
        ));
        assert!(!valid_native_candidate_id(
            "nc-0123456789ABCDEF0123456789abcdef"
        ));
        assert!(!valid_native_candidate_id("nc-0123456789abcdef"));
        assert!(!valid_native_candidate_id(
            "xx-0123456789abcdef0123456789abcdef"
        ));
        assert!(!valid_native_candidate_id(
            "nc-0123456789abcdef0123456789abcdef0"
        ));
        assert!(!valid_native_candidate_id(
            "nc-0123456789abcdef0123456789abcdeg"
        ));
    }

    #[test]
    fn native_control_dtos_roundtrip_and_reject_unknown_or_missing_fields() {
        let candidates = NativeTargetCandidatesResponse {
            schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
            candidates: vec![NativeTargetCandidate {
                candidate_id: "nc-0123456789abcdef0123456789abcdef".to_owned(),
                app_name: "TextEdit".to_owned(),
                window_title: "Notes.txt".to_owned(),
            }],
            truncated: false,
        };
        let encoded: Value = serde_json::to_value(&candidates).unwrap();
        assert_eq!(
            encoded,
            json!({
                "schemaVersion": 1,
                "candidates": [{
                    "candidateId": "nc-0123456789abcdef0123456789abcdef",
                    "appName": "TextEdit",
                    "windowTitle": "Notes.txt"
                }],
                "truncated": false
            })
        );
        assert_eq!(
            serde_json::from_value::<NativeTargetCandidatesResponse>(encoded).unwrap(),
            candidates
        );
        assert!(
            serde_json::from_value::<NativeTargetCandidatesResponse>(json!({
                "schemaVersion": 1,
                "candidates": [],
                "truncated": false,
                "extra": true
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<NativeTargetCandidatesResponse>(json!({
                "schemaVersion": 1,
                "candidates": []
            }))
            .is_err()
        );

        let idle_state = NativeControlStateResponse {
            schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
            permissions: NativeOsPermissions {
                accessibility: NativeAccessibilityPermissionState::Granted,
            },
            target: None,
            control: NativeControlMode::Idle,
        };
        let encoded_state: Value = serde_json::to_value(&idle_state).unwrap();
        assert_eq!(
            encoded_state,
            json!({
                "schemaVersion": 1,
                "permissions": { "accessibility": "granted" },
                "target": null,
                "control": "idle"
            })
        );
        assert_eq!(
            serde_json::from_value::<NativeControlStateResponse>(encoded_state).unwrap(),
            idle_state
        );
        // Missing `target` field must be rejected rather than defaulted.
        assert!(
            serde_json::from_value::<NativeControlStateResponse>(json!({
                "schemaVersion": 1,
                "permissions": { "accessibility": "granted" },
                "control": "idle"
            }))
            .is_err()
        );

        let granted_state = NativeControlStateResponse {
            schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
            permissions: NativeOsPermissions {
                accessibility: NativeAccessibilityPermissionState::Granted,
            },
            target: Some(NativeGrantedTarget {
                target_id: "nt-1".to_owned(),
                app_name: "TextEdit".to_owned(),
                window_title: "Draft".to_owned(),
                remaining_seconds: 895,
            }),
            control: NativeControlMode::Acting,
        };
        let encoded_granted = serde_json::to_value(&granted_state).unwrap();
        assert_eq!(
            encoded_granted["target"],
            json!({
                "targetId": "nt-1",
                "appName": "TextEdit",
                "windowTitle": "Draft",
                "remainingSeconds": 895
            })
        );
        assert_eq!(
            serde_json::from_value::<NativeControlStateResponse>(encoded_granted).unwrap(),
            granted_state
        );

        let perms = NativeOsPermissionsResponse {
            schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
            permissions: NativeOsPermissions {
                accessibility: NativeAccessibilityPermissionState::Required,
            },
        };
        assert_eq!(
            serde_json::to_value(perms).unwrap(),
            json!({
                "schemaVersion": 1,
                "permissions": { "accessibility": "required" }
            })
        );

        assert!(
            serde_json::from_value::<RequestNativeOsPermissionRequest>(json!({
                "permission": "accessibility"
            }))
            .is_ok()
        );
        assert!(
            serde_json::from_value::<RequestNativeOsPermissionRequest>(json!({
                "permission": "screen_recording"
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<GrantNativeTargetRequest>(json!({
                "candidateId": "nc-0123456789abcdef0123456789abcdef",
                "extra": 1
            }))
            .is_err()
        );
        assert!(serde_json::from_value::<GrantNativeTargetRequest>(json!({})).is_err());
    }
}
