//! Durable approval projection and the interactive Leptos page.
//!
//! The component consumes only the closed current-actor DTO and posts only a decision plus the
//! Server-minted id. It cannot mint or modify actor, Bot, run, target, effect, arguments, policy,
//! catalog generation or expiry bindings.

use core::fmt;

use openmybot_contracts::ids::{BotId, RunId, ToolCallId};
use openmybot_contracts::tool::{PendingToolApproval, ToolApprovalClass, ToolApprovalEffect};

use crate::features::threads::tool_name::read_tool_name;

pub(crate) mod attention;
mod component;
pub(crate) mod unknown;

pub use component::ApprovalPage;
pub(crate) use component::{InlineToolApprovals, ToolApprovalActions};

/// Closed native accessibility action kind displayed on a `native_window` approval card.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum NativeApprovalActionKind {
    /// Accessibility press action (`ax_press`).
    AxPress,
    /// Full-text insertion (`insert_text`).
    InsertText,
}

/// Structured, host-authored projection of a `native_window` approval payload (`spec revision R491`).
///
/// Cleared synchronously in `ToolApprovalActions::begin` when the user decides, and redacted in
/// `ApprovalCardView`'s `Debug` implementation so `insert_text` never leaks after decision.
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub struct NativeWindowApprovalView {
    /// Untrusted application display name.
    pub app_name: String,
    /// Untrusted window title display text.
    pub window_title: String,
    /// Closed action kind (`ax_press` or `insert_text`).
    pub action: NativeApprovalActionKind,
    /// Observation-bound element reference number.
    pub element_ref: u16,
    /// Closed accessibility role name.
    pub element_role: String,
    /// Untrusted element label (may be empty).
    pub element_label: String,
    /// Complete UTF-8 text to insert when `action == InsertText` (never truncated).
    pub insert_text: Option<String>,
}

/// Authority-only view model for one approval card.
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub struct ApprovalCardView {
    /// Durable approval id used by the typed decision command.
    pub approval_id: String,
    /// Original trusted source identities, never chosen by the renderer.
    pub run_id: RunId,
    /// Bot bound by the pending approval authority.
    pub bot_id: BotId,
    /// Original tool call, separate from compiled/remote decision identities.
    pub call_id: ToolCallId,
    /// Humanized catalog tool name.
    pub tool_title: String,
    /// True when this pending approval is for the built-in `native_perform_action` tool.
    pub is_native_window_action: bool,
    /// Optional server label for MCP/Drive tools.
    pub server: Option<String>,
    /// First-party effect; the component localizes this enum.
    pub effect: ToolApprovalEffect,
    /// First-party target kind.
    pub target_kind: String,
    /// First-party target id.
    pub target_id: String,
    /// Pretty, already-redacted bounded arguments.
    pub arguments: String,
    /// Structured projection when `target_kind == "native_window"` matches the closed schema.
    pub native_window: Option<NativeWindowApprovalView>,
    /// Optional first-party diff/change summary.
    pub change: Option<String>,
    /// Reuse class shown in details.
    pub approval_class: ToolApprovalClass,
    /// Database-clock request time of the original operation.
    pub requested_at: time::OffsetDateTime,
    /// Inclusive expiry for the visible countdown.
    pub expires_at: time::OffsetDateTime,
}

impl ApprovalCardView {
    /// Project a server-authored pending DTO. No model reason/narrative field exists in either type.
    #[must_use]
    pub fn from_pending(pending: &PendingToolApproval) -> Self {
        let display = read_tool_name(&pending.tool_name);
        let native_window = if pending.target_kind == "native_window" {
            parse_native_window_approval(&pending.arguments_summary)
        } else {
            None
        };
        Self {
            approval_id: pending.approval_id.clone(),
            run_id: pending.run_id.clone(),
            bot_id: pending.bot_id.clone(),
            call_id: pending.call_id.clone(),
            tool_title: display.label,
            is_native_window_action: pending.tool_name == "native_perform_action",
            server: display.detail,
            effect: pending.effect,
            target_kind: pending.target_kind.clone(),
            target_id: pending.target_id.clone(),
            arguments: pretty(&pending.arguments_summary),
            native_window,
            change: pending.change_summary.as_ref().map(pretty),
            approval_class: pending.approval_class,
            requested_at: pending.requested_at,
            expires_at: pending.expires_at,
        }
    }
}

fn parse_native_window_approval(value: &serde_json::Value) -> Option<NativeWindowApprovalView> {
    let obj = value.as_object()?;
    let display = obj.get("untrustedDisplay")?.as_object()?;
    let app_name = display.get("appName")?.as_str()?.to_owned();
    let window_title = display.get("windowTitle")?.as_str()?.to_owned();
    let action = match obj.get("action")?.as_str()? {
        "ax_press" => NativeApprovalActionKind::AxPress,
        "insert_text" => NativeApprovalActionKind::InsertText,
        _ => return None,
    };
    let element = obj.get("element")?.as_object()?;
    let element_ref = u16::try_from(element.get("ref")?.as_u64()?).ok()?;
    let element_role = element.get("role")?.as_str()?.to_owned();
    let element_label = element.get("label")?.as_str()?.to_owned();
    let insert_text = match action {
        NativeApprovalActionKind::AxPress => {
            if obj.get("text").is_some_and(|text| !text.is_null()) {
                return None;
            }
            None
        }
        NativeApprovalActionKind::InsertText => Some(obj.get("text")?.as_str()?.to_owned()),
    };
    Some(NativeWindowApprovalView {
        app_name,
        window_title,
        action,
        element_ref,
        element_role,
        element_label,
        insert_text,
    })
}

impl fmt::Debug for ApprovalCardView {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApprovalCardView")
            .field("approval_id", &self.approval_id)
            .field("run_id", &self.run_id)
            .field("bot_id", &self.bot_id)
            .field("tool_title", &self.tool_title)
            .field("is_native_window_action", &self.is_native_window_action)
            .field("server", &self.server)
            .field("effect", &self.effect)
            .field("target_kind", &self.target_kind)
            .field("target_id", &self.target_id)
            .field("arguments", &"<redacted>")
            .field("native_window", &self.native_window.is_some())
            .field("change", &self.change.is_some())
            .field("approval_class", &self.approval_class)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

fn pretty(value: &serde_json::Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|_| "null".to_owned())
}

#[cfg(test)]
mod tests {
    use openmybot_contracts::ids::{BotId, RunId, ToolCallId};
    use openmybot_contracts::tool::PendingToolApproval;
    use time::{Duration, OffsetDateTime};

    use super::*;

    #[test]
    fn card_uses_authoritative_effect_target_and_redacted_summary_not_model_prose() {
        let pending = PendingToolApproval {
            approval_id: "approval-1".to_owned(),
            call_id: ToolCallId::new("call-1"),
            run_id: RunId::new("run-1"),
            bot_id: BotId::new("bot-1"),
            tool_name: "mcp__notes__delete_note".to_owned(),
            target_kind: "mcp_tool".to_owned(),
            target_id: "notes/delete_note".to_owned(),
            effect: ToolApprovalEffect::Write,
            approval_class: ToolApprovalClass::EveryCall,
            arguments_summary: serde_json::json!({"id":"note-1","token":"[redacted]"}),
            change_summary: Some(serde_json::json!({"kind":"delete","count":1})),
            requested_at: OffsetDateTime::UNIX_EPOCH,
            expires_at: OffsetDateTime::UNIX_EPOCH + Duration::minutes(5),
        };
        let card = ApprovalCardView::from_pending(&pending);
        assert_eq!(card.tool_title, "Delete note");
        assert_eq!(card.server.as_deref(), Some("notes"));
        assert_eq!(card.effect, ToolApprovalEffect::Write);
        assert_eq!(card.target_id, "notes/delete_note");
        assert!(card.arguments.contains("[redacted]"));
        assert!(card.change.as_ref().unwrap().contains("delete"));
        assert!(!format!("{card:?}").contains("note-1"));
        assert!(!card.is_native_window_action);
        assert!(card.native_window.is_none());
    }

    #[test]
    fn native_window_approval_parses_ax_press_and_untruncated_insert_text_with_redacted_debug() {
        let full_text = format!("Hello <script>alert(1)</script> {}", "x".repeat(4000));
        let insert_pending = PendingToolApproval {
            approval_id: "approval-native-1".to_owned(),
            call_id: ToolCallId::new("call-native-1"),
            run_id: RunId::new("run-native-1"),
            bot_id: BotId::new("bot-1"),
            tool_name: "native_perform_action".to_owned(),
            target_kind: "native_window".to_owned(),
            target_id: "nt-1".to_owned(),
            effect: ToolApprovalEffect::Write,
            approval_class: ToolApprovalClass::EveryCall,
            arguments_summary: serde_json::json!({
                "target": "nt-1",
                "untrustedDisplay": {
                    "notice": "Untrusted display text",
                    "appName": "TextEdit",
                    "windowTitle": "SecretDraft.txt"
                },
                "action": "insert_text",
                "element": {
                    "ref": 7,
                    "role": "text_area",
                    "label": "Document body"
                },
                "text": full_text
            }),
            change_summary: None,
            requested_at: OffsetDateTime::UNIX_EPOCH,
            expires_at: OffsetDateTime::UNIX_EPOCH + Duration::minutes(5),
        };
        let card = ApprovalCardView::from_pending(&insert_pending);
        assert!(card.is_native_window_action);
        let native = card
            .native_window
            .as_ref()
            .expect("native window view parsed");
        assert_eq!(native.app_name, "TextEdit");
        assert_eq!(native.window_title, "SecretDraft.txt");
        assert_eq!(native.action, NativeApprovalActionKind::InsertText);
        assert_eq!(native.element_ref, 7);
        assert_eq!(native.element_role, "text_area");
        assert_eq!(native.element_label, "Document body");
        assert_eq!(native.insert_text.as_deref(), Some(full_text.as_str()));

        let debug = format!("{card:?}");
        assert!(!debug.contains("SecretDraft.txt"));
        assert!(!debug.contains("<script>"));
        assert!(!debug.contains("Document body"));

        let mut modified = insert_pending.clone();
        modified.arguments_summary["text"] = serde_json::json!("different text");
        let modified_card = ApprovalCardView::from_pending(&modified);
        assert_ne!(
            super::attention::binding(&card),
            super::attention::binding(&modified_card)
        );

        let press_pending = PendingToolApproval {
            arguments_summary: serde_json::json!({
                "target": "nt-1",
                "untrustedDisplay": {
                    "notice": "Untrusted display text",
                    "appName": "TextEdit",
                    "windowTitle": "Dialog"
                },
                "action": "ax_press",
                "element": {
                    "ref": 2,
                    "role": "button",
                    "label": "Save"
                }
            }),
            ..insert_pending.clone()
        };
        let press_card = ApprovalCardView::from_pending(&press_pending);
        let press_native = press_card.native_window.as_ref().expect("ax_press parsed");
        assert_eq!(press_native.action, NativeApprovalActionKind::AxPress);
        assert_eq!(press_native.insert_text, None);

        // Malformed payload falls back to raw redacted arguments without panicking or dropping fields.
        let malformed = PendingToolApproval {
            arguments_summary: serde_json::json!({"action": "insert_text"}),
            ..insert_pending
        };
        let fallback_card = ApprovalCardView::from_pending(&malformed);
        assert!(fallback_card.native_window.is_none());
        assert!(fallback_card.arguments.contains("insert_text"));
    }
}
