//! Standalone `openmybot-channel/1` wire types matching the local OpenMyBot daemon contract.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

pub const PROTOCOL: &str = "openmybot-channel/1";
pub const FRAME_MAX: usize = 1 << 20;

/// Daemon to plugin, over the plugin's stdin.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ToPlugin {
    Hello {
        protocol: String,
        channel_kind: String,
        limits: Limits,
    },
    Verify {
        credential: String,
        source_key: Option<String>,
    },
    Start {
        source_key: String,
        credential: String,
        last_event_key: Option<String>,
        last_accepted_at: Option<String>,
    },
    Stop {},
    Send {
        delivery_id: String,
        chat_key: String,
        body: String,
        idempotency_key: String,
    },
    Accepted {
        event_key: String,
    },
}

impl fmt::Debug for ToPlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hello {
                protocol,
                channel_kind,
                limits,
            } => f
                .debug_struct("Hello")
                .field("protocol", protocol)
                .field("channel_kind", channel_kind)
                .field("limits", limits)
                .finish(),
            Self::Verify { source_key, .. } => f
                .debug_struct("Verify")
                .field("credential", &"<redacted>")
                .field("source_key", source_key)
                .finish(),
            Self::Start {
                source_key,
                last_event_key,
                last_accepted_at,
                ..
            } => f
                .debug_struct("Start")
                .field("source_key", source_key)
                .field("credential", &"<redacted>")
                .field("last_event_key", last_event_key)
                .field("last_accepted_at", last_accepted_at)
                .finish(),
            Self::Stop {} => f.debug_struct("Stop").finish(),
            Self::Send {
                delivery_id,
                chat_key,
                idempotency_key,
                ..
            } => f
                .debug_struct("Send")
                .field("delivery_id", delivery_id)
                .field("chat_key", chat_key)
                .field("idempotency_key", idempotency_key)
                .finish(),
            Self::Accepted { event_key } => f
                .debug_struct("Accepted")
                .field("event_key", event_key)
                .finish(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub send_timeout_ms: u64,
    pub ack_timeout_ms: u64,
}

/// Plugin to daemon, over the plugin's stdout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum FromPlugin {
    HelloOk {
        plugin_name: String,
        plugin_version: String,
        channel_kind: String,
    },
    Verified {
        source_key: String,
    },
    VerifyFailed {
        code: VerifyFailure,
    },
    Event(EventFrame),
    Skipped {
        counter: SkipCounter,
    },
    Gap {
        reason: GapReason,
    },
    GapClosed {},
    Suspend {
        reason: SuspendReason,
    },
    Sent {
        delivery_id: String,
        platform_message_id: Option<String>,
    },
    SendFailed {
        delivery_id: String,
        class: FailureClass,
        code: SendErrorCode,
        retry_after_ms: Option<u64>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventFrame {
    pub event_key: String,
    pub event_type: String,
    pub occurred_at: Option<String>,
    pub private: bool,
    pub sender_key: Option<String>,
    pub chat_key: Option<String>,
    pub kind: EventKind,
    pub text: String,
    pub data: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Text,
    Other,
    #[allow(dead_code)]
    Malformed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipCounter {
    PlatformPayloadUnparseable,
    UnsupportedUpdate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapReason {
    ConnectFailed,
    StreamBroken,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuspendReason {
    CredentialRejected,
    #[allow(dead_code)]
    WebhookConflict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyFailure {
    CredentialRejected,
    #[allow(dead_code)]
    WebhookConflict,
    Unreachable,
    Malformed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureClass {
    Retryable,
    Final,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendErrorCode {
    Unreachable,
    RateLimited,
    ServerError,
    ClientError,
    #[allow(dead_code)]
    ReceiverInactive,
}
