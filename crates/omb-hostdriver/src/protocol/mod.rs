//! Crate-private stdio wire protocols spoken with host children (`sdk` and `acp`).
//! Nothing here leaves the crate; `mapping` alone turns parsed frames into engine events and rows.
pub(crate) mod acp;
pub(crate) mod sdk;

use omb_store::KEY_MAX;
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LineError {
    LineLimit,
    Protocol,
}

pub(crate) fn bounded(value: &Value) -> Result<String, LineError> {
    value
        .as_str()
        .filter(|text| !text.is_empty() && text.len() <= KEY_MAX && !text.contains('\0'))
        .map(str::to_owned)
        .ok_or(LineError::Protocol)
}

pub(crate) fn line(value: Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(&value).unwrap_or_default();
    bytes.push(b'\n');
    bytes
}
