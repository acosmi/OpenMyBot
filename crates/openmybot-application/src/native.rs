//! Non-Serde application port and domain-level types for macOS native accessibility control
//! (`spec revision R491`).
//!
//! `openmybot-infra` never depends on `openmybot-computer`; both application use cases and the tool
//! executor reach the macOS native adapter solely through [`NativeComputer`].

use core::fmt;

use async_trait::async_trait;
use openmybot_contracts::auth::{AuthContext, AuthGeneration};
use openmybot_contracts::error::AppError;
use openmybot_contracts::ids::{ActorId, CapabilityId, PolicyDecisionId, RunId, ThreadId};
use openmybot_contracts::native_control::{
    NativeControlStateResponse, NativeOsPermission, NativeOsPermissionsResponse,
    NativeTargetCandidatesResponse,
};
use openmybot_domain::runtime_capabilities::{PermissionFact, SourceFact};
use openmybot_domain::tool::commit::CommitState;

/// Maximum UTF-8 byte length for `insert_text` payloads (`spec revision R491`).
pub const MAX_NATIVE_INSERT_TEXT_BYTES: usize = 4096;
/// Maximum byte length for an opaque target handle accepted at the tool boundary.
pub const MAX_NATIVE_TARGET_HANDLE_BYTES: usize = 256;
/// Maximum serialized byte size for a single native tool output (`native_observe` / `native_perform_action`).
pub const MAX_NATIVE_OBSERVATION_OUTPUT_BYTES: u32 = 64 * 1024;

/// Closed application command failures returned by [`NativeComputer`] for the five host commands.
///
/// Maps strictly onto existing HTTP error codes without introducing new public error codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NativeControlCommandError {
    /// Request shape failed closed validation (400 `malformed_payload`).
    #[error("native_control_invalid_input field={field}")]
    InvalidInput {
        /// Static field name only.
        field: &'static str,
    },
    /// Thread is not visible, candidate is absent/expired, or target registration failed (404 `not_visible`).
    #[error("native_control_not_visible")]
    NotVisible,
    /// Host does not assemble native control, lacks owner lock/accessibility, or holds an unresolved effect (503 `dependency_unavailable`).
    #[error("native_control_unavailable")]
    Unavailable,
}

impl NativeControlCommandError {
    /// Map onto the closed [`AppError`] contract without exposing OS error text.
    #[must_use]
    pub const fn into_app_error(self) -> AppError {
        match self {
            Self::InvalidInput { field } => AppError::MalformedPayload { field },
            Self::NotVisible => AppError::NotVisible,
            Self::Unavailable => AppError::DependencyUnavailable {
                dependency: "native_control",
            },
        }
    }
}

/// Closed set of 14 native tool result error codes (`spec revision R491`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NativeToolErrorCode {
    /// Native control is unavailable or could not initialize a session.
    NativeUnavailable,
    /// macOS Accessibility permission is not granted.
    NativeOsPermissionRequired,
    /// No active target authorization matches this thread, actor, and auth generation.
    NativeTargetNotGranted,
    /// Authorized window, owning process, or display identity changed or vanished.
    NativeTargetGone,
    /// Target application timed out or failed to respond within the bounded AX budget.
    NativeTargetUnresponsive,
    /// Element observation generation is stale or exceeded the 1-second pre-action window.
    NativeObservationStale,
    /// Re-observed element's role, label, value, or enabled state diverged after approval.
    NativeTargetChanged,
    /// Referenced element does not support the requested action.
    NativeElementUnsupported,
    /// Another native action is in flight or contended for the acting owner.
    NativeOwnerBusy,
    /// Human hardware input occurred while the authorized target app was frontmost.
    NativeHumanTakeover,
    /// OS session is locked, off-console, terminated, or resumed from sleep.
    NativeSessionLocked,
    /// Active native session or run was stopped before the effect was dispatched.
    NativeStopped,
    /// A prior native action left a sticky process-level unresolved effect until restart.
    NativeUnresolvedEffect,
    /// This action crossed the write boundary with an unknown commit outcome.
    NativeReconciliationRequired,
}

impl NativeToolErrorCode {
    /// Complete closed list of all 14 native tool error codes.
    pub const ALL: [Self; 14] = [
        Self::NativeUnavailable,
        Self::NativeOsPermissionRequired,
        Self::NativeTargetNotGranted,
        Self::NativeTargetGone,
        Self::NativeTargetUnresponsive,
        Self::NativeObservationStale,
        Self::NativeTargetChanged,
        Self::NativeElementUnsupported,
        Self::NativeOwnerBusy,
        Self::NativeHumanTakeover,
        Self::NativeSessionLocked,
        Self::NativeStopped,
        Self::NativeUnresolvedEffect,
        Self::NativeReconciliationRequired,
    ];

    /// Stable `ToolExecutionReport.error_code` string literal.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NativeUnavailable => "native_unavailable",
            Self::NativeOsPermissionRequired => "native_os_permission_required",
            Self::NativeTargetNotGranted => "native_target_not_granted",
            Self::NativeTargetGone => "native_target_gone",
            Self::NativeTargetUnresponsive => "native_target_unresponsive",
            Self::NativeObservationStale => "native_observation_stale",
            Self::NativeTargetChanged => "native_target_changed",
            Self::NativeElementUnsupported => "native_element_unsupported",
            Self::NativeOwnerBusy => "native_owner_busy",
            Self::NativeHumanTakeover => "native_human_takeover",
            Self::NativeSessionLocked => "native_session_locked",
            Self::NativeStopped => "native_stopped",
            Self::NativeUnresolvedEffect => "native_unresolved_effect",
            Self::NativeReconciliationRequired => "native_reconciliation_required",
        }
    }

    /// Commit state assigned to this tool error code (`spec revision R491`).
    ///
    /// Only `native_reconciliation_required` records `CommitState::Unknown`; all other 13 native
    /// codes record `CommitState::NotCommitted`.
    #[must_use]
    pub const fn commit_state(self) -> CommitState {
        match self {
            Self::NativeReconciliationRequired => CommitState::Unknown,
            Self::NativeUnavailable
            | Self::NativeOsPermissionRequired
            | Self::NativeTargetNotGranted
            | Self::NativeTargetGone
            | Self::NativeTargetUnresponsive
            | Self::NativeObservationStale
            | Self::NativeTargetChanged
            | Self::NativeElementUnsupported
            | Self::NativeOwnerBusy
            | Self::NativeHumanTakeover
            | Self::NativeSessionLocked
            | Self::NativeStopped
            | Self::NativeUnresolvedEffect => CommitState::NotCommitted,
        }
    }
}

/// Side-effect-free runtime capability facts observed for `native_control` (`spec revision R491`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeControlFact {
    /// Owner-lock and unresolved-effect source state (`Present`, `Absent`, or `Unknown`).
    pub source: SourceFact,
    /// Accessibility permission observation (`Granted`, `Denied`, or `Unknown` when source != `Present`).
    pub accessibility: PermissionFact,
}

/// Closed set of 25 projected macOS Accessibility node roles (`spec revision R491`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NativeNodeRole {
    /// Window root (`AXWindow`).
    Window,
    /// Sheet (`AXSheet`).
    Sheet,
    /// Group container (`AXGroup`).
    Group,
    /// Button (`AXButton`).
    Button,
    /// Check box (`AXCheckBox`).
    Checkbox,
    /// Radio button (`AXRadioButton`).
    RadioButton,
    /// Text field (`AXTextField`, non-secure).
    TextField,
    /// Multi-line text area (`AXTextArea`).
    TextArea,
    /// Secure text field (`AXSecureTextField`); value is never projected and actions stay empty.
    SecureTextField,
    /// Static text (`AXStaticText`).
    StaticText,
    /// Link (`AXLink`).
    Link,
    /// Menu button (`AXMenuButton`).
    MenuButton,
    /// Pop-up button (`AXPopUpButton`).
    PopUpButton,
    /// Combo box (`AXComboBox`).
    ComboBox,
    /// Slider (`AXSlider`).
    Slider,
    /// List (`AXList`).
    List,
    /// Table (`AXTable`).
    Table,
    /// Outline (`AXOutline`).
    Outline,
    /// Row (`AXRow`).
    Row,
    /// Cell (`AXCell`).
    Cell,
    /// Tab group (`AXTabGroup`).
    TabGroup,
    /// Toolbar (`AXToolbar`).
    Toolbar,
    /// Scroll area (`AXScrollArea`).
    ScrollArea,
    /// Image (`AXImage`).
    Image,
    /// Fallback for any other AX role.
    Other,
}

impl NativeNodeRole {
    /// Complete closed list of all 25 projected node roles.
    pub const ALL: [Self; 25] = [
        Self::Window,
        Self::Sheet,
        Self::Group,
        Self::Button,
        Self::Checkbox,
        Self::RadioButton,
        Self::TextField,
        Self::TextArea,
        Self::SecureTextField,
        Self::StaticText,
        Self::Link,
        Self::MenuButton,
        Self::PopUpButton,
        Self::ComboBox,
        Self::Slider,
        Self::List,
        Self::Table,
        Self::Outline,
        Self::Row,
        Self::Cell,
        Self::TabGroup,
        Self::Toolbar,
        Self::ScrollArea,
        Self::Image,
        Self::Other,
    ];

    /// Stable JSON literal used in tool observation output and policy evaluation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Window => "window",
            Self::Sheet => "sheet",
            Self::Group => "group",
            Self::Button => "button",
            Self::Checkbox => "checkbox",
            Self::RadioButton => "radio_button",
            Self::TextField => "text_field",
            Self::TextArea => "text_area",
            Self::SecureTextField => "secure_text_field",
            Self::StaticText => "static_text",
            Self::Link => "link",
            Self::MenuButton => "menu_button",
            Self::PopUpButton => "pop_up_button",
            Self::ComboBox => "combo_box",
            Self::Slider => "slider",
            Self::List => "list",
            Self::Table => "table",
            Self::Outline => "outline",
            Self::Row => "row",
            Self::Cell => "cell",
            Self::TabGroup => "tab_group",
            Self::Toolbar => "toolbar",
            Self::ScrollArea => "scroll_area",
            Self::Image => "image",
            Self::Other => "other",
        }
    }

    /// Role-derived action hints projected during observation without extra AX queries.
    #[must_use]
    pub const fn action_hints(self) -> &'static [&'static str] {
        match self {
            Self::Button
            | Self::Checkbox
            | Self::RadioButton
            | Self::Link
            | Self::MenuButton
            | Self::PopUpButton
            | Self::Row
            | Self::Cell => &["ax_press"],
            Self::TextField | Self::TextArea | Self::ComboBox => &["insert_text"],
            Self::Window
            | Self::Sheet
            | Self::Group
            | Self::SecureTextField
            | Self::StaticText
            | Self::Slider
            | Self::List
            | Self::Table
            | Self::Outline
            | Self::TabGroup
            | Self::Toolbar
            | Self::ScrollArea
            | Self::Image
            | Self::Other => &[],
        }
    }
}

/// Window-local logical point bounding box (`[x, y, width, height]`, rounded integer points).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeElementFrame {
    /// Horizontal offset from the window top-left corner in logical points.
    pub x: i32,
    /// Vertical offset from the window top-left corner in logical points.
    pub y: i32,
    /// Width in logical points.
    pub width: i32,
    /// Height in logical points.
    pub height: i32,
}

/// One projected accessibility element inside a [`NativeObservation`].
#[derive(Clone, PartialEq, Eq)]
pub struct NativeObservedNode {
    /// Zero-based observation-local element index (`0` is the window root; `0..=255`).
    pub element_ref: u8,
    /// Parent element index, or `None` for the window root.
    pub parent: Option<u8>,
    /// Closed projected role.
    pub role: NativeNodeRole,
    /// Untrusted label (`AXTitle`, fallback `AXDescription`, bounded to 256 UTF-8 bytes).
    pub label: String,
    /// Optional untrusted value (bounded to 1024 UTF-8 bytes; always `None` for `SecureTextField`).
    pub value: Option<String>,
    /// Whether the element reports `AXEnabled`.
    pub enabled: bool,
    /// Whether the element reports `AXFocused`.
    pub focused: bool,
    /// Window-local logical point frame.
    pub frame: NativeElementFrame,
    /// Role-derived action hints.
    pub actions: &'static [&'static str],
}

impl fmt::Debug for NativeObservedNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeObservedNode")
            .field("element_ref", &self.element_ref)
            .field("parent", &self.parent)
            .field("role", &self.role)
            .field("label_bytes", &self.label.len())
            .field("value_bytes", &self.value.as_ref().map(String::len))
            .field("enabled", &self.enabled)
            .field("focused", &self.focused)
            .field("frame", &self.frame)
            .field("actions", &self.actions)
            .finish()
    }
}

/// Accessibility projection returned by `native_observe` and as `postObservation` after an action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeObservation {
    /// Opaque target handle for the authorized window.
    pub target: String,
    /// Monotonically increasing observation generation for this target.
    pub observation: u64,
    /// Untrusted application name (bounded to 256 UTF-8 bytes).
    pub app_name: String,
    /// Untrusted window title (bounded to 256 UTF-8 bytes).
    pub window_title: String,
    /// Window width in logical points.
    pub width: u32,
    /// Window height in logical points.
    pub height: u32,
    /// True when node/depth/deadline/foreign-PID/size bounds truncated the tree.
    pub truncated: bool,
    /// Breadth-first projected accessibility nodes.
    pub nodes: Vec<NativeObservedNode>,
}

/// Active authorized target entry returned by `native_list_targets`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeTargetSummary {
    /// Opaque target handle.
    pub target: String,
    /// Untrusted application name (bounded to 256 UTF-8 bytes).
    pub app_name: String,
    /// Untrusted window title (bounded to 256 UTF-8 bytes).
    pub window_title: String,
}

/// Closed two-action allowlist for `native_perform_action` (`spec revision R491`).
#[derive(Clone, PartialEq, Eq)]
pub enum NativeToolAction {
    /// Perform `AXPress` on the referenced element (`ax_element` fidelity, focus-independent).
    AxPress {
        /// Observation-local element index (`0..=255`).
        element: u8,
    },
    /// Replace current selection on the referenced text element via `AXSelectedText` (`1..=4096` UTF-8 bytes).
    InsertText {
        /// Observation-local element index (`0..=255`).
        element: u8,
        /// Completed text to insert (1..=4096 UTF-8 bytes).
        text: String,
    },
}

impl fmt::Debug for NativeToolAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AxPress { element } => {
                f.debug_struct("AxPress").field("element", element).finish()
            }
            Self::InsertText { element, text } => f
                .debug_struct("InsertText")
                .field("element", element)
                .field("text_bytes", &text.len())
                .finish(),
        }
    }
}

impl NativeToolAction {
    /// Referenced element index (`0..=255`).
    #[must_use]
    pub const fn element(&self) -> u8 {
        match self {
            Self::AxPress { element } | Self::InsertText { element, .. } => *element,
        }
    }

    /// Closed action kind literal.
    #[must_use]
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::AxPress { .. } => "ax_press",
            Self::InsertText { .. } => "insert_text",
        }
    }

    /// Policy intent required for `PolicyContext` evaluation (`activate` or `type`).
    #[must_use]
    pub const fn policy_intent(&self) -> &'static str {
        match self {
            Self::AxPress { .. } => "activate",
            Self::InsertText { .. } => "type",
        }
    }
}

/// Non-Serde request for [`NativeComputer::list_targets`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeListTargetsRequest {
    /// Authoritative actor derived from the run context.
    pub actor: ActorId,
    /// Authoritative actor `auth_generation`.
    pub auth_generation: AuthGeneration,
    /// Authoritative thread scope for the run.
    pub thread: ThreadId,
}

/// Non-Serde request for [`NativeComputer::observe`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeObserveRequest {
    /// Authoritative actor derived from the run context.
    pub actor: ActorId,
    /// Authoritative actor `auth_generation`.
    pub auth_generation: AuthGeneration,
    /// Authoritative thread scope for the run.
    pub thread: ThreadId,
    /// Opaque target handle supplied by the tool call.
    pub target: String,
}

/// Non-Serde request for [`NativeComputer::resolve_action`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeResolveActionRequest {
    /// Authoritative actor derived from the run context.
    pub actor: ActorId,
    /// Authoritative actor `auth_generation`.
    pub auth_generation: AuthGeneration,
    /// Authoritative thread scope for the run.
    pub thread: ThreadId,
    /// Opaque target handle supplied by the tool call.
    pub target: String,
    /// Referenced observation generation (`G1`).
    pub observation: u64,
    /// Closed native action payload.
    pub action: NativeToolAction,
}

/// Authoritative pre-approval resolution result returned by [`NativeComputer::resolve_action`].
///
/// Feeds both `PolicyContext` (`element{ref, role, name}`) and the first-party approval card
/// summary (marking `app_name` and `window_title` as untrusted display text).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeResolvedAction {
    /// Authorized target handle.
    pub target: String,
    /// Untrusted application name for the approval summary.
    pub app_name: String,
    /// Untrusted window title for the approval summary.
    pub window_title: String,
    /// Referenced element index (`0..=255`).
    pub element_ref: u8,
    /// Projected element role in `G1`.
    pub element_role: NativeNodeRole,
    /// Projected element label in `G1` (used as `PolicyContext` `element.name`).
    pub element_label: String,
}

/// Non-Serde request for [`NativeComputer::perform`] (`spec revision R491`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativePerformRequest {
    /// Authoritative actor from the active run.
    pub actor: ActorId,
    /// Current `auth_generation` confirmed by the pre-execution SQL recheck.
    pub auth_generation: AuthGeneration,
    /// Authoritative thread of the run.
    pub thread: ThreadId,
    /// Active run identifier.
    pub run_id: RunId,
    /// Durable policy/approval decision identifier.
    pub decision_id: PolicyDecisionId,
    /// One-shot capability identifier redeemed for this attempt.
    pub capability_id: CapabilityId,
    /// Authorized target handle.
    pub target: String,
    /// Approved observation generation (`G1`).
    pub observation: u64,
    /// Closed action payload.
    pub action: NativeToolAction,
}

/// Post-action observation outcome (`G3`) attached to [`NativePerformOutcome`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NativePostObservation {
    /// Independent post-action observation succeeded.
    Observed(NativeObservation),
    /// Post-action observation failed; does not alter the action's `commit_state`.
    Failed(NativeToolErrorCode),
}

/// Non-Serde outcome returned by [`NativeComputer::perform`] (`spec revision R491`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativePerformOutcome {
    /// Authoritative commit state determined by whether the kernel effect was entered and confirmed.
    pub commit_state: CommitState,
    /// `None` on confirmed success, or one of the 14 closed [`NativeToolErrorCode`] values.
    pub code: Option<NativeToolErrorCode>,
    /// Rust-minted operation ID when the kernel effect was entered.
    pub operation_id: Option<String>,
    /// Independent post-action observation (`G3`) or its failure code when `commit_state == Committed`.
    pub post_observation: Option<NativePostObservation>,
}

/// Async non-Serde port implemented by `openmybot-computer`'s macOS native accessibility adapter
/// (`spec revision R491`).
#[async_trait]
pub trait NativeComputer: Send + Sync {
    /// Enumerate eligible candidate windows for the local user (`ListNativeTargetCandidates`).
    async fn candidates(
        &self,
        auth: &AuthContext,
    ) -> Result<NativeTargetCandidatesResponse, NativeControlCommandError>;

    /// Authorize one candidate window for the given visible thread (`GrantNativeTarget`).
    async fn grant(
        &self,
        auth: &AuthContext,
        thread_id: &ThreadId,
        candidate_id: &str,
    ) -> Result<NativeControlStateResponse, NativeControlCommandError>;

    /// Idempotently revoke native target authorization for the given visible thread (`RevokeNativeTarget`).
    async fn revoke(
        &self,
        auth: &AuthContext,
        thread_id: &ThreadId,
    ) -> Result<NativeControlStateResponse, NativeControlCommandError>;

    /// Read current native control state for the given visible thread (`GetNativeControlState`).
    async fn state(
        &self,
        auth: &AuthContext,
        thread_id: &ThreadId,
    ) -> Result<NativeControlStateResponse, NativeControlCommandError>;

    /// Prompt the OS for the named native permission (`RequestNativeOsPermission`).
    async fn request_os_permission(
        &self,
        auth: &AuthContext,
        permission: NativeOsPermission,
    ) -> Result<NativeOsPermissionsResponse, NativeControlCommandError>;

    /// Read side-effect-free runtime capability facts without triggering checks or revocations.
    async fn facts(&self) -> NativeControlFact;

    /// List active target authorizations visible to the calling thread (`native_list_targets`).
    async fn list_targets(
        &self,
        request: NativeListTargetsRequest,
    ) -> Result<Vec<NativeTargetSummary>, NativeToolErrorCode>;

    /// Revalidate and capture an accessibility projection for the authorized target (`native_observe`).
    async fn observe(
        &self,
        request: NativeObserveRequest,
    ) -> Result<NativeObservation, NativeToolErrorCode>;

    /// Validate `G1` and verify element actionability before policy evaluation and approval.
    async fn resolve_action(
        &self,
        request: NativeResolveActionRequest,
    ) -> Result<NativeResolvedAction, NativeToolErrorCode>;

    /// Execute the approved action under kernel mutual exclusion, pre-write recheck, and post-observation.
    async fn perform(&self, request: NativePerformRequest) -> NativePerformOutcome;

    /// Trigger session-level stop for an in-flight native action belonging to `run_id`.
    async fn request_stop(&self, run_id: &RunId);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn native_tool_error_codes_have_14_unique_literals_and_exact_commit_states() {
        let mut names = BTreeSet::new();
        for code in NativeToolErrorCode::ALL {
            assert!(names.insert(code.as_str()));
            if code == NativeToolErrorCode::NativeReconciliationRequired {
                assert_eq!(code.commit_state(), CommitState::Unknown);
            } else {
                assert_eq!(code.commit_state(), CommitState::NotCommitted);
            }
        }
        assert_eq!(names.len(), 14);
    }

    #[test]
    fn native_node_roles_have_25_unique_literals_and_secure_field_has_no_action_hints() {
        let mut names = BTreeSet::new();
        for role in NativeNodeRole::ALL {
            assert!(names.insert(role.as_str()));
        }
        assert_eq!(names.len(), 25);
        assert!(NativeNodeRole::SecureTextField.action_hints().is_empty());
        assert_eq!(NativeNodeRole::Button.action_hints(), &["ax_press"]);
        assert_eq!(NativeNodeRole::TextField.action_hints(), &["insert_text"]);
    }

    #[test]
    fn native_tool_action_debug_redacts_inserted_text() {
        let secret = "super-secret-insert-payload";
        let action = NativeToolAction::InsertText {
            element: 7,
            text: secret.to_owned(),
        };
        let rendered = format!("{action:?}");
        assert!(!rendered.contains(secret));
        assert!(rendered.contains("text_bytes"));
        assert_eq!(action.element(), 7);
        assert_eq!(action.kind_str(), "insert_text");
        assert_eq!(action.policy_intent(), "type");
    }

    #[test]
    fn command_error_maps_only_to_existing_app_errors() {
        assert_eq!(
            NativeControlCommandError::InvalidInput {
                field: "candidateId"
            }
            .into_app_error(),
            AppError::MalformedPayload {
                field: "candidateId"
            }
        );
        assert_eq!(
            NativeControlCommandError::NotVisible.into_app_error(),
            AppError::NotVisible
        );
        assert_eq!(
            NativeControlCommandError::Unavailable.into_app_error(),
            AppError::DependencyUnavailable {
                dependency: "native_control"
            }
        );
    }
}
