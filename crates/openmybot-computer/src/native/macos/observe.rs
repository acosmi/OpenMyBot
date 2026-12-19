//! Accessibility tree projection, target revalidation, and 64 KiB output capping
//! (`spec revision R491` §10.7 items 3, 5, 12).

use std::collections::HashSet;
use std::time::Instant;

use openmybot_application::native::{
    MAX_NATIVE_OBSERVATION_OUTPUT_BYTES, NativeElementFrame, NativeNodeRole, NativeObservation,
    NativeObservedNode, NativeToolErrorCode,
};
use serde::Serialize;
use time::OffsetDateTime;
use wrok_bot_macos_accessibility::AccessibilityError;

use crate::native::identity::{NativeTarget, ObservationGeneration};

use super::{CapturedProcess, MacOsNativeOs, OsElementKey, OsWindowKey, truncate_utf8};

pub(crate) const MAX_OBSERVED_NODES: usize = 256;
pub(crate) const MAX_OBSERVED_DEPTH: usize = 16;
pub(crate) const OBSERVATION_DEADLINE_MS: u64 = 700;
const MAX_LABEL_BYTES: usize = 256;
const MAX_VALUE_BYTES: usize = 1024;
const MAX_TITLE_BYTES: usize = 256;

/// Retained element identity and projected comparison fields from the latest observation.
#[derive(Clone, Debug)]
pub(crate) struct RetainedElement {
    pub(crate) key: OsElementKey,
    pub(crate) role: NativeNodeRole,
    pub(crate) label: String,
    pub(crate) value: Option<String>,
    pub(crate) enabled: bool,
}

/// Complete result of observing one authorized target window.
#[derive(Debug)]
pub(crate) struct ObservedSnapshot {
    pub(crate) observation: NativeObservation,
    pub(crate) elements: Vec<RetainedElement>,
    pub(crate) started_wall: OffsetDateTime,
    pub(crate) started_mono: Instant,
    pub(crate) updated_target: NativeTarget,
    pub(crate) updated_window_title: String,
}

/// Map raw macOS `AXRole` + `AXSubrole` strings onto the closed 25-role set (`spec revision R491`).
pub(crate) fn map_ax_role(role: &str, subrole: Option<&str>) -> NativeNodeRole {
    if subrole == Some("AXSecureTextField") || role == "AXSecureTextField" {
        return NativeNodeRole::SecureTextField;
    }
    match role {
        "AXWindow" => NativeNodeRole::Window,
        "AXSheet" => NativeNodeRole::Sheet,
        "AXGroup" => NativeNodeRole::Group,
        "AXButton" => NativeNodeRole::Button,
        "AXCheckBox" => NativeNodeRole::Checkbox,
        "AXRadioButton" => NativeNodeRole::RadioButton,
        "AXTextField" => NativeNodeRole::TextField,
        "AXTextArea" => NativeNodeRole::TextArea,
        "AXStaticText" => NativeNodeRole::StaticText,
        "AXLink" => NativeNodeRole::Link,
        "AXMenuButton" => NativeNodeRole::MenuButton,
        "AXPopUpButton" => NativeNodeRole::PopUpButton,
        "AXComboBox" => NativeNodeRole::ComboBox,
        "AXSlider" => NativeNodeRole::Slider,
        "AXList" => NativeNodeRole::List,
        "AXTable" => NativeNodeRole::Table,
        "AXOutline" => NativeNodeRole::Outline,
        "AXRow" => NativeNodeRole::Row,
        "AXCell" => NativeNodeRole::Cell,
        "AXTabGroup" => NativeNodeRole::TabGroup,
        "AXToolbar" => NativeNodeRole::Toolbar,
        "AXScrollArea" => NativeNodeRole::ScrollArea,
        "AXImage" => NativeNodeRole::Image,
        _ => NativeNodeRole::Other,
    }
}

/// Map read-only AX boundary errors onto closed tool error codes (`spec revision R491` §10.7 item 5).
pub(crate) fn map_read_ax_error(err: AccessibilityError) -> NativeToolErrorCode {
    match err {
        AccessibilityError::CannotComplete => NativeToolErrorCode::NativeTargetUnresponsive,
        AccessibilityError::InvalidElement => NativeToolErrorCode::NativeTargetGone,
        AccessibilityError::NotTrusted => NativeToolErrorCode::NativeOsPermissionRequired,
        AccessibilityError::YieldedForAction => NativeToolErrorCode::NativeOwnerBusy,
        AccessibilityError::UnsupportedPlatform
        | AccessibilityError::Busy
        | AccessibilityError::InvalidInput
        | AccessibilityError::WriteFailed { .. }
        | AccessibilityError::Unavailable => NativeToolErrorCode::NativeUnavailable,
    }
}

/// Revalidate process identity, window identity, and display identity, then capture and project
/// the bounded accessibility tree (`spec revision R491` §10.7 items 3 & 5).
///
/// Moving or resizing a window on the same display is allowed and updates the bounds without
/// invalidating the target. A changed PID/birth, closed/minimized window, or moved display
/// returns `Err(NativeToolErrorCode::NativeTargetGone)`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn observe_window_snapshot(
    os: &dyn MacOsNativeOs,
    installation_id: &str,
    uid: u32,
    target_handle: &str,
    app_name: &str,
    registered_target: &NativeTarget,
    process: &CapturedProcess,
    window_key: OsWindowKey,
    next_generation: ObservationGeneration,
) -> Result<ObservedSnapshot, NativeToolErrorCode> {
    let started_wall = OffsetDateTime::now_utc();
    let started_mono = Instant::now();

    if os.query_session_state().map_err(map_read_ax_error)?
        != wrok_bot_macos_accessibility::OsSessionState::Active
    {
        return Err(NativeToolErrorCode::NativeSessionLocked);
    }

    if !os.is_trusted().map_err(map_read_ax_error)? {
        return Err(NativeToolErrorCode::NativeOsPermissionRequired);
    }

    // Revalidate process birth/boot identity first.
    if !os.revalidate_process(&process.token) {
        return Err(NativeToolErrorCode::NativeTargetGone);
    }

    let expected_pid =
        i32::try_from(process.pid).map_err(|_| NativeToolErrorCode::NativeTargetGone)?;
    let win_meta = os
        .revalidate_window(window_key, expected_pid)
        .map_err(map_read_ax_error)?;

    if !win_meta.width.is_finite()
        || !win_meta.height.is_finite()
        || win_meta.width <= 0.0
        || win_meta.height <= 0.0
    {
        return Err(NativeToolErrorCode::NativeTargetGone);
    }

    let rebuilt = super::targets::build_native_target(
        installation_id,
        uid,
        process,
        registered_target.window_id(),
        win_meta.display_id,
        win_meta.width,
        win_meta.height,
        next_generation,
    );
    if !registered_target.matches_environment(&rebuilt) {
        return Err(NativeToolErrorCode::NativeTargetGone);
    }

    let raw_tree = os
        .observe_window_tree(
            window_key,
            expected_pid,
            MAX_OBSERVED_NODES,
            MAX_OBSERVED_DEPTH,
            OBSERVATION_DEADLINE_MS,
        )
        .map_err(map_read_ax_error)?;

    let mut truncated = raw_tree.truncated;
    let mut nodes: Vec<NativeObservedNode> = Vec::new();
    let mut elements: Vec<RetainedElement> = Vec::new();
    let mut dropped_keys: Vec<OsElementKey> = Vec::new();
    let mut old_to_new: Vec<Option<u8>> = vec![None; raw_tree.nodes.len()];
    let mut dropped_indices: HashSet<usize> = HashSet::new();

    for (raw_idx, raw) in raw_tree.nodes.into_iter().enumerate() {
        let foreign_pid = raw.pid.is_some_and(|pid| pid != expected_pid);
        let parent_dropped = raw
            .parent
            .is_some_and(|parent| dropped_indices.contains(&(parent as usize)));
        if foreign_pid || parent_dropped {
            truncated = true;
            dropped_indices.insert(raw_idx);
            dropped_keys.push(raw.key);
            continue;
        }
        let Ok(element_ref) = u8::try_from(nodes.len()) else {
            truncated = true;
            dropped_indices.insert(raw_idx);
            dropped_keys.push(raw.key);
            continue;
        };
        let parent = match raw.parent {
            None => None,
            Some(parent_raw) => match old_to_new.get(parent_raw as usize).copied().flatten() {
                Some(mapped) => Some(mapped),
                None => {
                    truncated = true;
                    dropped_indices.insert(raw_idx);
                    dropped_keys.push(raw.key);
                    continue;
                }
            },
        };

        let role = map_ax_role(&raw.role, raw.subrole.as_deref());
        let label_raw = raw
            .title
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| raw.description.as_deref().filter(|s| !s.is_empty()))
            .unwrap_or("");
        let label = truncate_utf8(label_raw, MAX_LABEL_BYTES);
        let value = if role == NativeNodeRole::SecureTextField {
            None
        } else {
            raw.value
                .as_deref()
                .map(|v| truncate_utf8(v, MAX_VALUE_BYTES))
        };
        let frame = NativeElementFrame {
            x: round_point(raw.x - win_meta.x),
            y: round_point(raw.y - win_meta.y),
            width: round_point(raw.width),
            height: round_point(raw.height),
        };
        let actions = role.action_hints();

        old_to_new[raw_idx] = Some(element_ref);
        elements.push(RetainedElement {
            key: raw.key,
            role,
            label: label.clone(),
            value: value.clone(),
            enabled: raw.enabled,
        });
        nodes.push(NativeObservedNode {
            element_ref,
            parent,
            role,
            label,
            value,
            enabled: raw.enabled,
            focused: raw.focused,
            frame,
            actions,
        });
    }

    let window_title = truncate_utf8(&win_meta.title, MAX_TITLE_BYTES);
    let mut observation = NativeObservation {
        target: target_handle.to_owned(),
        observation: next_generation.get(),
        app_name: truncate_utf8(app_name, MAX_TITLE_BYTES),
        window_title: window_title.clone(),
        width: round_u32(win_meta.width),
        height: round_u32(win_meta.height),
        truncated,
        nodes,
    };

    // Enforce the 64 KiB serialized tool output ceiling by trimming trailing nodes.
    while serialized_observation_len(&observation) > MAX_NATIVE_OBSERVATION_OUTPUT_BYTES as usize
        && observation.nodes.len() > 1
    {
        observation.nodes.pop();
        if let Some(removed) = elements.pop() {
            dropped_keys.push(removed.key);
        }
        observation.truncated = true;
    }

    if !dropped_keys.is_empty() {
        let _ = os.release_elements(dropped_keys);
    }

    Ok(ObservedSnapshot {
        observation,
        elements,
        started_wall,
        started_mono,
        updated_target: rebuilt,
        updated_window_title: window_title,
    })
}

fn round_point(val: f64) -> i32 {
    if !val.is_finite() {
        return 0;
    }
    let rounded = val.round();
    if rounded <= f64::from(i32::MIN) {
        i32::MIN
    } else if rounded >= f64::from(i32::MAX) {
        i32::MAX
    } else {
        rounded as i32
    }
}

fn round_u32(val: f64) -> u32 {
    if !val.is_finite() || val <= 0.0 {
        return 0;
    }
    let rounded = val.round();
    if rounded >= f64::from(u32::MAX) {
        u32::MAX
    } else {
        rounded as u32
    }
}

/// Wire-accurate size estimator matching §10.7 item 12 `native_observe` JSON schema.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ObservationWireView<'a> {
    target: &'a str,
    observation: u64,
    app_name: &'a str,
    window_title: &'a str,
    width: u32,
    height: u32,
    truncated: bool,
    nodes: Vec<ObservedNodeWireView<'a>>,
}

#[derive(Serialize)]
struct ObservedNodeWireView<'a> {
    #[serde(rename = "ref")]
    element_ref: u8,
    parent: Option<u8>,
    role: &'static str,
    label: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<&'a str>,
    enabled: bool,
    focused: bool,
    frame: [i32; 4],
    actions: &'static [&'static str],
}

pub(crate) fn serialized_observation_len(obs: &NativeObservation) -> usize {
    let view = ObservationWireView {
        target: &obs.target,
        observation: obs.observation,
        app_name: &obs.app_name,
        window_title: &obs.window_title,
        width: obs.width,
        height: obs.height,
        truncated: obs.truncated,
        nodes: obs
            .nodes
            .iter()
            .map(|n| ObservedNodeWireView {
                element_ref: n.element_ref,
                parent: n.parent,
                role: n.role.as_str(),
                label: &n.label,
                value: n.value.as_deref(),
                enabled: n.enabled,
                focused: n.focused,
                frame: [n.frame.x, n.frame.y, n.frame.width, n.frame.height],
                actions: n.actions,
            })
            .collect(),
    };
    serde_json::to_vec(&view).map_or(usize::MAX, |bytes| bytes.len())
}
