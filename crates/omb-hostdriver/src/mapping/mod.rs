//! Per-surface translation of stdio frames into engine provider events and session row updates.
pub(crate) mod acp;
pub(crate) mod sdk;

use crate::{
    host::DriverSurface,
    permission::PermissionReplyTarget,
    protocol::{LineError, acp as proto_acp, sdk as proto_sdk},
};
use openmybot_application::ProviderEvent;
use serde_json::Value;

/// One child permission request normalized across driver surfaces.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct PermissionRequest {
    pub(crate) native_request_id: String,
    pub(crate) reply_target: PermissionReplyTarget,
    pub(crate) tool_name: String,
    pub(crate) input: Value,
}

/// What one parsed stdout line asks of the session task.
#[derive(Debug, PartialEq)]
pub(crate) enum Mapped {
    Events(Vec<ProviderEvent>),
    /// ACP `initialize` succeeded inside `start()`.
    AcpInitialized,
    /// ACP `initialize` returned a JSON-RPC error response inside `start()`.
    AcpInitError,
    /// The first session init (`system/init` in SDK; `session/new` or `session/resume` in ACP).
    Init {
        session_id: String,
        event: ProviderEvent,
    },
    Permission(PermissionRequest),
    /// A child request answered immediately with pre-encoded wire bytes.
    Refuse(Vec<u8>),
    /// A successful result: events to send before `Completed`, and the row's result summary.
    Success {
        events: Vec<ProviderEvent>,
        summary: Option<String>,
    },
    /// ACP `session/prompt` returned `stopReason: "cancelled"`.
    Cancelled,
    /// SDK result error, or ACP `session/prompt` error / non-`end_turn` stopReason, or `session/new` error.
    ResultError,
    /// ACP `session/resume` returned a JSON-RPC error response.
    ResumeError,
    /// Protocol invariant broken (duplicate init, output before init, missing `tool_call`, or success without text).
    Violation,
}

/// Active mapper for one run's driver surface.
pub(crate) enum SurfaceMapper {
    Sdk(sdk::Mapper),
    Acp(acp::Mapper),
}
impl SurfaceMapper {
    pub(crate) fn new(surface: DriverSurface, resuming: Option<String>) -> Self {
        match surface {
            DriverSurface::Sdk => Self::Sdk(sdk::Mapper::default()),
            DriverSurface::Acp => Self::Acp(acp::Mapper::new(resuming)),
        }
    }
    pub(crate) fn seq(&self) -> u64 {
        match self {
            Self::Sdk(mapper) => mapper.seq,
            Self::Acp(mapper) => mapper.seq,
        }
    }
    pub(crate) fn is_initialized(&self) -> bool {
        match self {
            Self::Sdk(mapper) => mapper.init,
            Self::Acp(mapper) => mapper.is_session_initialized(),
        }
    }
    pub(crate) fn session_id(&self) -> Option<&str> {
        match self {
            Self::Sdk(_) => None,
            Self::Acp(mapper) => mapper.session_id(),
        }
    }
    pub(crate) fn parse_and_map(
        &mut self,
        line: &[u8],
        line_max: usize,
    ) -> Result<Mapped, LineError> {
        match self {
            Self::Sdk(mapper) => Ok(mapper.map(proto_sdk::parse_line(line, line_max)?)),
            Self::Acp(mapper) => Ok(mapper.map(proto_acp::parse_line(line, line_max)?)),
        }
    }
    /// Used while draining stdout during stop grace: true when this line is the terminal result
    /// frame for the active surface.
    pub(crate) fn is_result_line(&self, line: &[u8]) -> bool {
        match self {
            Self::Sdk(_) => matches!(
                proto_sdk::parse_line(line, usize::MAX),
                Ok(proto_sdk::Frame::Result(_))
            ),
            Self::Acp(_) => matches!(
                proto_acp::parse_line(line, usize::MAX),
                Ok(proto_acp::AcpFrame::Response { id, .. })
                    if id == serde_json::json!(proto_acp::PROMPT_REQUEST_ID)
            ),
        }
    }
}
