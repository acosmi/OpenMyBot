//! Closed non-secret DTOs for Desktop Local SDK gateway login, connection listing, and local
//! disconnect (`spec revision R490`).
//!
//! Authorization URLs, OAuth codes, PKCE verifiers, client secrets, vendor account/organization
//! identifiers, and token sets never cross this contract boundary.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// Maximum persisted SDK gateway connections returned in one actor listing.
pub const MAX_SDK_GATEWAY_CONNECTIONS: usize = 100;
/// Maximum UTF-8 bytes in a user-visible SDK gateway connection display name.
pub const MAX_SDK_GATEWAY_CONNECTION_NAME_BYTES: usize = 100;
/// Default SDK gateway connection display name when omitted or blank (`spec revision R494`).
pub const DEFAULT_SDK_GATEWAY_CONNECTION_NAME: &str = "Acosmi";

/// Request payload for `POST /api/me/sdk-gateway-logins` (`BeginSdkGatewayLogin`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BeginSdkGatewayLogin {
    /// Optional user-supplied display name (trimmed to 1..=100 UTF-8 bytes without control
    /// characters; omitted or whitespace-only normalizes to [`DEFAULT_SDK_GATEWAY_CONNECTION_NAME`]).
    #[serde(default)]
    pub name: String,
}

impl BeginSdkGatewayLogin {
    /// Trim leading and trailing whitespace and validate the bounded non-control display name.
    /// Omitted or space-only input normalizes to [`DEFAULT_SDK_GATEWAY_CONNECTION_NAME`]
    /// (`spec revision R494`); control characters and oversized input remain rejected (`None`).
    #[must_use]
    pub fn trimmed_name(&self) -> Option<&str> {
        let trimmed = self.name.trim();
        if trimmed.is_empty() {
            if self.name.len() > MAX_SDK_GATEWAY_CONNECTION_NAME_BYTES
                || self.name.chars().any(char::is_control)
            {
                return None;
            }
            return Some(DEFAULT_SDK_GATEWAY_CONNECTION_NAME);
        }
        valid_sdk_gateway_connection_name(trimmed).then_some(trimmed)
    }
}

/// Closed nine-state lifecycle for one host-memory SDK gateway login task (`spec revision R490`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SdkGatewayLoginState {
    /// Accepted by the host; authorization URL handoff has not yet completed.
    Starting,
    /// Authorization URL handed to the system browser; awaiting loopback callback.
    Waiting,
    /// Verified callback received; exchanging token and enrolling connection.
    Completing,
    /// Connection binding read back as `ready`; `connectionId` is present.
    Enrolled,
    /// Terminated by cancellation at any step.
    Cancelled,
    /// Terminated by the 180-second task deadline at any step.
    Expired,
    /// User denied authorization on the callback.
    Denied,
    /// Outcome could not be proven (`*Unknown`, late ack, or unproven readback/rollback).
    Unknown,
    /// Any other closed failure.
    Failed,
}

impl SdkGatewayLoginState {
    /// Returns `true` for the six terminal login states.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Enrolled
                | Self::Cancelled
                | Self::Expired
                | Self::Denied
                | Self::Unknown
                | Self::Failed
        )
    }
}

/// Non-secret status snapshot of one host-memory SDK gateway login task (`spec revision R490`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SdkGatewayLogin {
    /// Host-minted login task UUID.
    pub login_id: String,
    /// Closed nine-state lifecycle value.
    pub state: SdkGatewayLoginState,
    /// Absolute task expiry timestamp (accepted time + 180 seconds).
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// Enrolled SDK gateway connection UUID; present if and only if `state == Enrolled`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_id: Option<String>,
}

impl SdkGatewayLogin {
    /// Validate closed UUID shapes and state-to-`connection_id` coupling.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        if !valid_sdk_gateway_uuid(&self.login_id) {
            return false;
        }
        match (self.state, self.connection_id.as_deref()) {
            (SdkGatewayLoginState::Enrolled, Some(id)) => valid_sdk_gateway_uuid(id),
            (SdkGatewayLoginState::Enrolled, None) => false,
            (_, Some(_)) => false,
            (_, None) => true,
        }
    }
}

/// Persisted operational state of one SDK gateway connection (`native_0033` four values).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SdkGatewayConnectionState {
    /// Connection holds current-generation credentials and is ready for operations.
    Ready,
    /// Connection has no active credential set.
    Missing,
    /// A credential rotation was started and has not finalized.
    RotationPending,
    /// Re-authentication is required before further gateway calls.
    AuthRequired,
}

impl SdkGatewayConnectionState {
    /// Stable storage and wire literal.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Missing => "missing",
            Self::RotationPending => "rotation_pending",
            Self::AuthRequired => "auth_required",
        }
    }

    /// Parse the exact persisted connection state literal.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "ready" => Some(Self::Ready),
            "missing" => Some(Self::Missing),
            "rotation_pending" => Some(Self::RotationPending),
            "auth_required" => Some(Self::AuthRequired),
            _ => None,
        }
    }
}

/// Non-secret summary of one actor-owned SDK gateway connection (`spec revision R490`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SdkGatewayConnectionSummary {
    /// Persisted connection UUID.
    pub connection_id: String,
    /// Positive monotonic connection revision.
    pub revision: i64,
    /// User-visible connection display name (UI account summary).
    pub name: String,
    /// Persisted `native_0033` connection state.
    pub state: SdkGatewayConnectionState,
    /// Whether the connection is enabled.
    pub enabled: bool,
    /// True whenever the connection is inoperable except for a fresh (< 60s) `rotation_pending`.
    pub needs_login: bool,
}

impl SdkGatewayConnectionSummary {
    /// Validate closed field invariants.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        valid_sdk_gateway_uuid(&self.connection_id)
            && self.revision > 0
            && valid_sdk_gateway_connection_name(&self.name)
    }
}

/// Bounded listing of the current actor's non-deleted SDK gateway connections (`spec revision R490`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SdkGatewayConnectionList {
    /// Up to 100 connections ordered by `(created_at ASC, id ASC)`.
    pub connections: Vec<SdkGatewayConnectionSummary>,
    /// True when more than 100 non-deleted connections exist for the current actor.
    pub truncated: bool,
}

impl SdkGatewayConnectionList {
    /// Validate page size and every entry invariant.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.connections.len() <= MAX_SDK_GATEWAY_CONNECTIONS
            && self
                .connections
                .iter()
                .all(SdkGatewayConnectionSummary::is_valid)
    }
}

/// Closed HTTP request body for `POST /api/me/sdk-gateway-connections/{connection_id}/disconnect`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DisconnectSdkGatewayConnectionBody {
    /// Positive owner-observed connection revision.
    pub expected_revision: i64,
}

/// Command input for `AppCommand::DisconnectSdkGatewayConnection`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DisconnectSdkGatewayConnection {
    /// Target SDK gateway connection UUID.
    pub connection_id: String,
    /// Positive owner-observed connection revision.
    pub expected_revision: i64,
}

impl DisconnectSdkGatewayConnection {
    /// Validate the connection UUID shape.
    #[must_use]
    pub fn has_valid_connection_id(&self) -> bool {
        valid_sdk_gateway_uuid(&self.connection_id)
    }
}

/// Closed vendor revocation disposition on local SDK gateway disconnect (`spec revision R490`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SdkGatewayVendorRevocation {
    /// First-release Desktop Local never calls vendor logout/revocation.
    NotAttempted,
}

/// Confirmation reply for `DisconnectSdkGatewayConnection` (`spec revision R490`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SdkGatewayDisconnected {
    /// Locally disconnected SDK gateway connection UUID.
    pub connection_id: String,
    /// Always `not_attempted` in first-release Desktop Local.
    pub vendor_revocation: SdkGatewayVendorRevocation,
}

impl SdkGatewayDisconnected {
    /// Validate the disconnected connection UUID shape.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        valid_sdk_gateway_uuid(&self.connection_id)
    }
}

/// Validate a trimmed SDK gateway connection display name (`1..=100` UTF-8 bytes, no control chars).
#[must_use]
pub fn valid_sdk_gateway_connection_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SDK_GATEWAY_CONNECTION_NAME_BYTES
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

/// Validate a canonical 36-byte hyphenated UUID string.
#[must_use]
pub fn valid_sdk_gateway_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            if *byte != b'-' {
                return false;
            }
        } else if !byte.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_UUID: &str = "01234567-89ab-4def-8123-456789abcdef";

    #[test]
    fn begin_login_trims_defaults_blank_and_rejects_oversized_or_control_names() {
        let ok = BeginSdkGatewayLogin {
            name: "  Personal Gateway  ".to_owned(),
        };
        assert_eq!(ok.trimmed_name(), Some("Personal Gateway"));

        let omitted: BeginSdkGatewayLogin = serde_json::from_str("{}").expect("default empty");
        assert_eq!(
            omitted.trimmed_name(),
            Some(DEFAULT_SDK_GATEWAY_CONNECTION_NAME)
        );

        let spaces = BeginSdkGatewayLogin {
            name: "   ".to_owned(),
        };
        assert_eq!(
            spaces.trimmed_name(),
            Some(DEFAULT_SDK_GATEWAY_CONNECTION_NAME)
        );

        let blank_control = BeginSdkGatewayLogin {
            name: "   \t ".to_owned(),
        };
        assert_eq!(blank_control.trimmed_name(), None);

        let oversized_spaces = BeginSdkGatewayLogin {
            name: " ".repeat(101),
        };
        assert_eq!(oversized_spaces.trimmed_name(), None);

        let control = BeginSdkGatewayLogin {
            name: "bad\nname".to_owned(),
        };
        assert_eq!(control.trimmed_name(), None);

        let oversized = BeginSdkGatewayLogin {
            name: "a".repeat(101),
        };
        assert_eq!(oversized.trimmed_name(), None);
    }

    #[test]
    fn login_dto_enforces_connection_id_only_when_enrolled_and_closed_fields() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let starting = SdkGatewayLogin {
            login_id: SAMPLE_UUID.to_owned(),
            state: SdkGatewayLoginState::Starting,
            expires_at: now,
            connection_id: None,
        };
        assert!(starting.is_valid());
        let encoded = serde_json::to_string(&starting).expect("serialize");
        assert!(!encoded.contains("connectionId"));
        assert!(encoded.contains("\"state\":\"starting\""));

        let bad_starting = SdkGatewayLogin {
            connection_id: Some(SAMPLE_UUID.to_owned()),
            ..starting.clone()
        };
        assert!(!bad_starting.is_valid());

        let enrolled = SdkGatewayLogin {
            state: SdkGatewayLoginState::Enrolled,
            connection_id: Some(SAMPLE_UUID.to_owned()),
            ..starting.clone()
        };
        assert!(enrolled.is_valid());
        let missing_id = SdkGatewayLogin {
            state: SdkGatewayLoginState::Enrolled,
            connection_id: None,
            ..starting
        };
        assert!(!missing_id.is_valid());

        assert!(
            serde_json::from_str::<BeginSdkGatewayLogin>(r#"{"name":"ok","extra":1}"#).is_err()
        );
        assert!(
            serde_json::from_str::<DisconnectSdkGatewayConnectionBody>(
                r#"{"expectedRevision":1,"extra":true}"#
            )
            .is_err()
        );
    }

    #[test]
    fn disconnected_and_connection_summary_round_trip() {
        let disconnected = SdkGatewayDisconnected {
            connection_id: SAMPLE_UUID.to_owned(),
            vendor_revocation: SdkGatewayVendorRevocation::NotAttempted,
        };
        assert!(disconnected.is_valid());
        let json = serde_json::to_value(&disconnected).expect("json");
        assert_eq!(json["vendorRevocation"], "not_attempted");

        let summary = SdkGatewayConnectionSummary {
            connection_id: SAMPLE_UUID.to_owned(),
            revision: 2,
            name: "Work".to_owned(),
            state: SdkGatewayConnectionState::RotationPending,
            enabled: true,
            needs_login: false,
        };
        assert!(summary.is_valid());
        let summary_json = serde_json::to_value(&summary).expect("summary json");
        assert_eq!(summary_json["state"], "rotation_pending");
        assert_eq!(summary_json["needsLogin"], false);
    }
}
