//! Principal-scoped explicit model preference persistence and single consume-once channel
//! start handoff (`UI spec v5.3 V53-14`).

use leptos::prelude::*;
use openmybot_contracts::ids::{BotId, RunId, ThreadId};
use openmybot_contracts::model_connections::RunModelSelection;
#[cfg(any(target_arch = "wasm32", test))]
use openmybot_contracts::runtime_capabilities::{
    RuntimeCapabilityEntry, RuntimeCapabilityReasonCode, RuntimeCapabilityState,
};
use openmybot_contracts::versioned_model_selection::{
    ModelSelectionIntentSource, RunModelSelectionV2,
};
use serde::{Deserialize, Serialize};

#[cfg(any(target_arch = "wasm32", test))]
use crate::runtime_capabilities::RuntimeCapabilitiesStatus;
use crate::shell::app_sidebar::account::ShellAccount;

/// Closed `localStorage` key storing the last explicitly chosen model per authenticated principal.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) const MODEL_PREFERENCE_STORAGE_KEY: &str = "wrokbot.model.preference.v1";

/// Persisted explicit model preference (never stores `AgentDefault`; choosing default deletes the key).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub(crate) enum PreferredModel {
    /// Explicit v2 multi-source selection identity (re-bound to live revisions on hydration).
    V2 {
        source: ModelSelectionIntentSource,
        #[serde(rename = "connectionId")]
        connection_id: String,
        #[serde(rename = "modelId")]
        model_id: String,
    },
    /// Explicit v1 custom-model connection identity (re-bound to live revision on hydration).
    V1 {
        #[serde(rename = "connectionId")]
        connection_id: String,
    },
}

impl PreferredModel {
    /// The underlying connection UUID/ID used for targeted disconnect/delete cleanup.
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    #[must_use]
    pub(crate) fn connection_id(&self) -> &str {
        match self {
            Self::V2 { connection_id, .. } | Self::V1 { connection_id } => connection_id.as_str(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StoredPreferenceEnvelope {
    principal_id: String,
    preference: PreferredModel,
}

/// Pure encoder for one principal-scoped preference envelope.
#[must_use]
pub(crate) fn encode_preference_envelope(
    principal_id: &str,
    preference: &PreferredModel,
) -> Option<String> {
    if principal_id.is_empty() {
        return None;
    }
    serde_json::to_string(&StoredPreferenceEnvelope {
        principal_id: principal_id.to_owned(),
        preference: preference.clone(),
    })
    .ok()
}

/// Pure decoder rejecting malformed payloads, unknown keys, or mismatched principals.
#[must_use]
pub(crate) fn parse_preference_envelope(
    raw: &str,
    expected_principal_id: &str,
) -> Option<PreferredModel> {
    if expected_principal_id.is_empty() {
        return None;
    }
    let envelope: StoredPreferenceEnvelope = serde_json::from_str(raw).ok()?;
    if envelope.principal_id != expected_principal_id {
        return None;
    }
    match &envelope.preference {
        PreferredModel::V2 {
            connection_id,
            model_id,
            ..
        } if !connection_id.is_empty() && !model_id.is_empty() => Some(envelope.preference),
        PreferredModel::V1 { connection_id } if !connection_id.is_empty() => {
            Some(envelope.preference)
        }
        _ => None,
    }
}

/// Single auth-scoped, consume-once handoff carrying the frozen first-turn selection and
/// accepted Run identity from `/` or `/channel/new` to `/channel/:id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChannelStartHandoff {
    pub(crate) channel_id: String,
    pub(crate) thread_id: Option<ThreadId>,
    pub(crate) run_id: RunId,
    pub(crate) agent_id: BotId,
    pub(crate) model_selection: Option<RunModelSelection>,
    pub(crate) model_selection_v2: Option<RunModelSelectionV2>,
}

/// Limited pre-send guard for missing deployment default model (`UI spec v5.3 V53-14`,
/// Decision #2): only blocks Desktop Local built-in sends with no explicit model when
/// capabilities are `Ready` and `AgentTools == Unconfigured(ModelKeyMissing)`.
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn requires_explicit_model_because_default_missing(
    is_desktop_local: bool,
    caps_status: RuntimeCapabilitiesStatus,
    agent_tools_entry: Option<RuntimeCapabilityEntry>,
    target_is_builtin: bool,
    has_explicit_model: bool,
) -> bool {
    is_desktop_local
        && caps_status == RuntimeCapabilitiesStatus::Ready
        && target_is_builtin
        && !has_explicit_model
        && matches!(
            agent_tools_entry,
            Some(entry)
                if entry.state() == RuntimeCapabilityState::Unconfigured
                    && entry.reason_code() == RuntimeCapabilityReasonCode::ModelKeyMissing
        )
}

/// App-owned model preference and channel handoff controller.
///
/// Must be provided in `AppLayout` **after** `ShellAccount::provide()` so both Server and
/// Desktop Local isolate stored preferences by `ShellAccount.current_user.id`.
#[derive(Clone, Copy)]
pub(crate) struct ModelPreferenceControl {
    account: ShellAccount,
    handoff: RwSignal<Option<ChannelStartHandoff>>,
    /// Bumped whenever stored preference changes so mounted listeners stay deterministic.
    #[allow(dead_code)]
    pub(crate) version: RwSignal<u64>,
}

impl ModelPreferenceControl {
    /// Provide the controller under `AppLayout` after `ShellAccount::provide()`.
    pub(crate) fn provide() -> Self {
        let account = expect_context::<ShellAccount>();
        let control = Self {
            account,
            handoff: RwSignal::new(None),
            version: RwSignal::new(0),
        };
        provide_context(control);
        control
    }

    /// True once `ShellAccount.current_user` has resolved.
    #[must_use]
    pub(crate) fn principal_ready(self) -> bool {
        self.account
            .current_user
            .with(|user| user.as_ref().is_some_and(|u| !u.id.as_str().is_empty()))
    }

    /// True if `ShellAccount` failed to resolve the current user.
    #[must_use]
    pub(crate) fn principal_error(self) -> bool {
        self.account.account_error.get()
    }

    /// Untracked current principal identifier (`ShellAccount.current_user.id`).
    #[must_use]
    pub(crate) fn principal_id_untracked(self) -> Option<String> {
        self.account
            .current_user
            .with_untracked(|user| user.as_ref().map(|u| u.id.as_str().to_owned()))
            .filter(|id| !id.is_empty())
    }

    /// Load the current principal's stored preference, if any.
    #[must_use]
    pub(crate) fn load_untracked(self) -> Option<PreferredModel> {
        let principal = self.principal_id_untracked()?;
        let raw = read_storage_raw()?;
        parse_preference_envelope(&raw, &principal)
    }

    /// Whether a stored explicit preference is pending hydration for this principal (or an
    /// unparsed raw blob exists while cold-start auth resolution is still pending).
    #[must_use]
    pub(crate) fn has_stored_preference(self) -> bool {
        if self.principal_id_untracked().is_some() {
            self.load_untracked().is_some()
        } else {
            read_storage_raw().is_some_and(|raw| !raw.trim().is_empty())
        }
    }

    /// Persist an explicit v2 selection for the current principal.
    pub(crate) fn save_v2(self, selection: &RunModelSelectionV2) {
        let Some(principal) = self.principal_id_untracked() else {
            return;
        };
        let pref = PreferredModel::V2 {
            source: selection.source(),
            connection_id: selection.connection_id().to_owned(),
            model_id: selection.model_id().to_owned(),
        };
        if let Some(encoded) = encode_preference_envelope(&principal, &pref) {
            write_storage_raw(&encoded);
            self.version.try_update(|v| *v = v.saturating_add(1));
        }
    }

    /// Persist an explicit v1 custom connection selection for the current principal.
    pub(crate) fn save_v1(self, connection_id: &str) {
        let Some(principal) = self.principal_id_untracked() else {
            return;
        };
        let pref = PreferredModel::V1 {
            connection_id: connection_id.to_owned(),
        };
        if let Some(encoded) = encode_preference_envelope(&principal, &pref) {
            write_storage_raw(&encoded);
            self.version.try_update(|v| *v = v.saturating_add(1));
        }
    }

    /// Delete the stored explicit preference (used when selecting Agent default or signing out).
    pub(crate) fn clear_stored(self) {
        remove_storage_raw();
        self.version.try_update(|v| *v = v.saturating_add(1));
    }

    /// Clear the stored preference only when it points at the disconnected/deleted `connection_id`.
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(crate) fn clear_if_connection_matches(self, connection_id: &str) {
        if let Some(stored) = self.load_untracked()
            && stored.connection_id() == connection_id
        {
            self.clear_stored();
        }
    }

    /// Record the single consume-once handoff for the channel just created/started.
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(crate) fn set_channel_handoff(self, handoff: ChannelStartHandoff) {
        self.handoff.set(Some(handoff));
    }

    /// Consume the pending handoff if it matches `channel_id`.
    pub(crate) fn take_channel_handoff_for(self, channel_id: &str) -> Option<ChannelStartHandoff> {
        let mut taken = None;
        self.handoff.try_update(|slot| {
            if slot.as_ref().is_some_and(|h| h.channel_id == channel_id) {
                taken = slot.take();
            }
        });
        taken
    }
}

#[cfg(target_arch = "wasm32")]
fn read_storage_raw() -> Option<String> {
    web_sys::window()
        .and_then(|window| window.local_storage().ok().flatten())
        .and_then(|storage| {
            storage
                .get_item(MODEL_PREFERENCE_STORAGE_KEY)
                .ok()
                .flatten()
        })
}

#[cfg(not(target_arch = "wasm32"))]
fn read_storage_raw() -> Option<String> {
    None
}

#[cfg(target_arch = "wasm32")]
fn write_storage_raw(value: &str) {
    if let Some(storage) =
        web_sys::window().and_then(|window| window.local_storage().ok().flatten())
    {
        _ = storage.set_item(MODEL_PREFERENCE_STORAGE_KEY, value);
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn write_storage_raw(_value: &str) {}

#[cfg(target_arch = "wasm32")]
fn remove_storage_raw() {
    if let Some(storage) =
        web_sys::window().and_then(|window| window.local_storage().ok().flatten())
    {
        _ = storage.remove_item(MODEL_PREFERENCE_STORAGE_KEY);
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn remove_storage_raw() {}

/// Client-persisted reasoning / thinking effort preference per model (`D7`).
/// Stored locally until the backend adds `RunModelSelectionV2.thinking_effort` pass-through.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) const THINKING_EFFORT_STORAGE_KEY: &str = "wrokbot.ui.thinking_effort.v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ThinkingEffort {
    Low,
    Medium,
    High,
    Max,
}

impl ThinkingEffort {
    pub(crate) const ALL: [Self; 4] = [Self::Low, Self::Medium, Self::High, Self::Max];

    #[must_use]
    pub(crate) fn default_for_model(model: &str, name: &str) -> Self {
        let hay = format!("{} {}", model.to_ascii_lowercase(), name.to_ascii_lowercase());
        if hay.contains("opus") || hay.contains("o3") || hay.contains("o4") || hay.contains("r1") {
            Self::High
        } else {
            Self::Medium
        }
    }

    #[must_use]
    pub(crate) fn label(self, locale: crate::i18n::Locale) -> &'static str {
        match self {
            Self::Low => crate::i18n::td_string!(locale, models.picker_effort_low),
            Self::Medium => crate::i18n::td_string!(locale, models.picker_effort_medium),
            Self::High => crate::i18n::td_string!(locale, models.picker_effort_high),
            Self::Max => crate::i18n::td_string!(locale, models.picker_effort_max),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ThinkingEffortControl {
    efforts: RwSignal<std::collections::BTreeMap<String, ThinkingEffort>>,
}

impl ThinkingEffortControl {
    pub(crate) fn provide() -> Self {
        let initial = read_effort_map();
        let control = Self {
            efforts: RwSignal::new(initial),
        };
        provide_context(control);
        control
    }

    #[must_use]
    pub(crate) fn get(self, key: &str, model: &str, name: &str) -> ThinkingEffort {
        self.efforts
            .with(|map| map.get(key).copied())
            .unwrap_or_else(|| ThinkingEffort::default_for_model(model, name))
    }

    pub(crate) fn set(self, key: String, effort: ThinkingEffort) {
        self.efforts.update(|map| {
            map.insert(key, effort);
            write_effort_map(map);
        });
    }
}

#[cfg(target_arch = "wasm32")]
fn read_effort_map() -> std::collections::BTreeMap<String, ThinkingEffort> {
    web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|s| s.get_item(THINKING_EFFORT_STORAGE_KEY).ok().flatten())
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

#[cfg(not(target_arch = "wasm32"))]
fn read_effort_map() -> std::collections::BTreeMap<String, ThinkingEffort> {
    std::collections::BTreeMap::new()
}

#[cfg(target_arch = "wasm32")]
fn write_effort_map(map: &std::collections::BTreeMap<String, ThinkingEffort>) {
    if let Ok(raw) = serde_json::to_string(map)
        && let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten())
    {
        _ = storage.set_item(THINKING_EFFORT_STORAGE_KEY, &raw);
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn write_effort_map(_map: &std::collections::BTreeMap<String, ThinkingEffort>) {}

#[cfg(test)]
mod tests {
    use super::*;
    use openmybot_contracts::runtime_capabilities::RuntimeCapabilityId;

    #[test]
    fn preference_envelope_is_closed_and_principal_isolated() {
        let v2 = PreferredModel::V2 {
            source: ModelSelectionIntentSource::SdkGateway,
            connection_id: "01234567-89ab-4def-8123-456789abcdef".to_owned(),
            model_id: "sdk_gateway:01234567-89ab-4def-8123-456789abcdef:gpt-5".to_owned(),
        };
        let encoded = encode_preference_envelope("user-a", &v2).expect("encode");
        assert_eq!(parse_preference_envelope(&encoded, "user-a"), Some(v2));
        assert_eq!(parse_preference_envelope(&encoded, "user-b"), None);
        assert_eq!(parse_preference_envelope(&encoded, ""), None);
        assert_eq!(
            parse_preference_envelope(
                r#"{"principalId":"user-a","preference":{"kind":"v1","connectionId":"c1"},"extra":1}"#,
                "user-a"
            ),
            None
        );
        assert_eq!(
            parse_preference_envelope(
                r#"{"principalId":"user-a","preference":{"kind":"agentDefault"}}"#,
                "user-a"
            ),
            None
        );
    }

    #[test]
    fn default_model_missing_guard_only_blocks_desktop_local_builtin_without_explicit_model() {
        let missing = RuntimeCapabilityEntry::try_new(
            RuntimeCapabilityId::AgentTools,
            RuntimeCapabilityState::Unconfigured,
            RuntimeCapabilityReasonCode::ModelKeyMissing,
        )
        .expect("missing");
        let ready = RuntimeCapabilityEntry::try_new(
            RuntimeCapabilityId::AgentTools,
            RuntimeCapabilityState::Ready,
            RuntimeCapabilityReasonCode::CurrentChecksAvailable,
        )
        .expect("ready");

        // Blocks only Desktop Local + Ready + built-in + no explicit model + ModelKeyMissing.
        assert!(requires_explicit_model_because_default_missing(
            true,
            RuntimeCapabilitiesStatus::Ready,
            Some(missing),
            true,
            false,
        ));
        // Does NOT block Server (Managed routes may work without package OpenAI key).
        assert!(!requires_explicit_model_because_default_missing(
            false,
            RuntimeCapabilitiesStatus::Ready,
            Some(missing),
            true,
            false,
        ));
        // Does NOT block remote AG-UI, explicit model, Loading/Failed caps, or Ready AgentTools.
        assert!(!requires_explicit_model_because_default_missing(
            true,
            RuntimeCapabilitiesStatus::Ready,
            Some(missing),
            false,
            false,
        ));
        assert!(!requires_explicit_model_because_default_missing(
            true,
            RuntimeCapabilitiesStatus::Ready,
            Some(missing),
            true,
            true,
        ));
        assert!(!requires_explicit_model_because_default_missing(
            true,
            RuntimeCapabilitiesStatus::Loading,
            Some(missing),
            true,
            false,
        ));
        assert!(!requires_explicit_model_because_default_missing(
            true,
            RuntimeCapabilitiesStatus::Ready,
            Some(ready),
            true,
            false,
        ));
    }

    #[test]
    fn channel_handoff_is_single_consume_once_and_channel_scoped() {
        assert_eq!(MODEL_PREFERENCE_STORAGE_KEY, "wrokbot.model.preference.v1");
        let pref = PreferredModel::V1 {
            connection_id: "conn-1".to_owned(),
        };
        assert_eq!(pref.connection_id(), "conn-1");

        Owner::new().with(|| {
            ShellAccount::provide();
            let control = ModelPreferenceControl::provide();
            let handoff = ChannelStartHandoff {
                channel_id: "ch-1".to_owned(),
                thread_id: Some(ThreadId::new("thread-1")),
                run_id: RunId::new("run-1"),
                agent_id: BotId::new("bot-1"),
                model_selection: None,
                model_selection_v2: None,
            };
            control.set_channel_handoff(handoff.clone());
            assert_eq!(control.take_channel_handoff_for("ch-other"), None);
            assert_eq!(control.take_channel_handoff_for("ch-1"), Some(handoff));
            assert_eq!(control.take_channel_handoff_for("ch-1"), None);
        });
    }
}
