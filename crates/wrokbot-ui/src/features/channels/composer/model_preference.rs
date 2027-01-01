//! Principal-scoped explicit model preference persistence and single consume-once channel
//! start handoff (`UI spec v5.3 V53-14`).

use leptos::prelude::*;
use openmybot_contracts::ids::{BotId, RunId, ThreadId};
use openmybot_contracts::model_connections::RunModelSelection;
#[cfg(any(target_arch = "wasm32", test))]
use openmybot_contracts::runtime_capabilities::{
    RuntimeCapabilityEntry, RuntimeCapabilityReasonCode, RuntimeCapabilityState,
};
pub(crate) use openmybot_contracts::thinking_effort::ThinkingEffort;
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
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) const THINKING_EFFORT_STORAGE_KEY: &str = "wrokbot.ui.thinking_effort.v1";

#[must_use]
pub(crate) fn thinking_effort_label(
    effort: ThinkingEffort,
    locale: crate::i18n::Locale,
) -> &'static str {
    match effort {
        ThinkingEffort::Off => crate::i18n::td_string!(locale, models.picker_effort_off),
        ThinkingEffort::Low => crate::i18n::td_string!(locale, models.picker_effort_low),
        ThinkingEffort::Medium => crate::i18n::td_string!(locale, models.picker_effort_medium),
        ThinkingEffort::High => crate::i18n::td_string!(locale, models.picker_effort_high),
        ThinkingEffort::Xhigh => crate::i18n::td_string!(locale, models.picker_effort_xhigh),
        ThinkingEffort::Max => crate::i18n::td_string!(locale, models.picker_effort_max),
    }
}

/// Return the active thinking effort only when explicitly saved and still whitelisted (`A-2`).
#[must_use]
pub(crate) fn active_thinking_effort(
    saved: Option<ThinkingEffort>,
    supported: &[ThinkingEffort],
) -> Option<ThinkingEffort> {
    saved.filter(|e| supported.contains(e))
}

#[derive(Clone, Copy)]
pub(crate) struct ThinkingEffortControl {
    account: Option<ShellAccount>,
    efforts: RwSignal<std::collections::BTreeMap<String, ThinkingEffort>>,
}

impl ThinkingEffortControl {
    pub(crate) fn provide() -> Self {
        let account = use_context::<ShellAccount>();
        let initial = account
            .and_then(|acct| {
                acct.current_user
                    .with_untracked(|u| u.as_ref().map(|user| user.id.as_str().to_owned()))
            })
            .filter(|id| !id.is_empty())
            .map(|principal| read_effort_envelope(&principal))
            .unwrap_or_default();
        let efforts = RwSignal::new(initial);
        if let Some(acct) = account {
            Effect::new(move |_| {
                let principal = acct
                    .current_user
                    .with(|u| u.as_ref().map(|user| user.id.as_str().to_owned()))
                    .filter(|id| !id.is_empty());
                let next = principal
                    .as_deref()
                    .map(read_effort_envelope)
                    .unwrap_or_default();
                efforts.set(next);
            });
        }
        let control = Self { account, efforts };
        provide_context(control);
        control
    }

    #[must_use]
    pub(crate) fn get_saved(self, key: &str) -> Option<ThinkingEffort> {
        self.efforts.with(|map| map.get(key).copied())
    }

    #[must_use]
    pub(crate) fn get_saved_untracked(self, key: &str) -> Option<ThinkingEffort> {
        self.efforts.with_untracked(|map| map.get(key).copied())
    }

    pub(crate) fn set(self, key: String, effort: ThinkingEffort) {
        let principal = self
            .account
            .and_then(|acct| {
                acct.current_user
                    .with_untracked(|u| u.as_ref().map(|user| user.id.as_str().to_owned()))
            })
            .filter(|id| !id.is_empty());
        self.efforts.update(|map| {
            map.insert(key, effort);
            if let Some(principal_id) = principal.as_deref()
                && let Some(encoded) = encode_effort_envelope(principal_id, map)
            {
                write_effort_raw(&encoded);
            }
        });
    }

    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(crate) fn clear_stored(self) {
        remove_effort_raw();
        self.efforts.set(std::collections::BTreeMap::new());
    }
}

/// Shared non-generic thinking effort flyout rendered identically by v1 and v2 model pickers.
#[inline(never)]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code, unused_variables))]
pub(crate) fn render_thinking_effort_flyout(
    i18n: leptos_i18n::I18nContext<crate::i18n::Locale>,
    supported_efforts: Vec<ThinkingEffort>,
    current_effort: Option<ThinkingEffort>,
    on_select: UnsyncCallback<ThinkingEffort>,
) -> AnyView {
    use crate::icons::Icon;
    use crate::primitives::{IconSize, IconView};
    view! {
        <div
            class="ob-picker-effort-flyout"
            role="menu"
            aria-label=move || crate::i18n::t_string!(i18n, models.picker_thinking_effort).to_owned()
        >
            <div class="ob-picker-flyout-head">
                <span>{move || crate::i18n::t!(i18n, models.picker_thinking_effort)}</span>
                <span
                    class="ob-picker-flyout-info"
                    title=move || crate::i18n::t_string!(i18n, models.picker_effort_hint).to_owned()
                >
                    <IconView icon=Icon::Info size=IconSize::Inline />
                </span>
            </div>
            {supported_efforts.into_iter().map(|level| {
                let is_active = current_effort == Some(level);
                view! {
                    <button
                        type="button"
                        role="menuitemradio"
                        class="ob-picker-effort-opt"
                        aria-checked=is_active.to_string()
                        on:click=move |ev| {
                            ev.stop_propagation();
                            on_select.run(level);
                        }
                    >
                        <span>{move || thinking_effort_label(level, i18n.get_locale())}</span>
                        {is_active.then(|| view! {
                            <IconView icon=Icon::Check size=IconSize::Inline />
                        })}
                    </button>
                }
            }).collect_view()}
        </div>
    }
    .into_any()
}

/// Shared non-generic picker header bar rendered identically by v1 and v2 model pickers.
#[inline(never)]
pub(crate) fn render_picker_header_bar(
    i18n: leptos_i18n::I18nContext<crate::i18n::Locale>,
    on_refresh: UnsyncCallback<()>,
) -> AnyView {
    use crate::icons::Icon;
    use crate::primitives::{IconSize, IconView};
    view! {
        <div class="ob-picker-header">
            <span class="ob-picker-title">{move || crate::i18n::t!(i18n, models.picker_heading)}</span>
            <button
                type="button"
                class="ob-picker-refresh"
                aria-label=move || crate::i18n::t_string!(i18n, models.picker_refresh).to_owned()
                title=move || crate::i18n::t_string!(i18n, models.picker_refresh).to_owned()
                on:click=move |_| on_refresh.run(())
            >
                <IconView icon=Icon::RefreshCw size=IconSize::Inline />
            </button>
        </div>
    }
    .into_any()
}

/// Shared non-generic picker modality pill bar (`0=All`, `1=Vision`, `2=Text`).
#[inline(never)]
pub(crate) fn render_picker_modality_bar(
    i18n: leptos_i18n::I18nContext<crate::i18n::Locale>,
    active: Signal<u8>,
    on_select: UnsyncCallback<u8>,
) -> AnyView {
    view! {
        <div class="ob-picker-modality">
            <button
                type="button"
                class="ob-picker-pill"
                aria-pressed=move || (active.get() == 0).to_string()
                on:click=move |_| on_select.run(0)
            >
                {move || crate::i18n::t!(i18n, models.picker_tab_all)}
            </button>
            <button
                type="button"
                class="ob-picker-pill"
                aria-pressed=move || (active.get() == 1).to_string()
                on:click=move |_| on_select.run(1)
            >
                <svg class="ob-picker-micro-icon" width="12" height="12" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                    <path d="M1.5 8s2.5-4 6.5-4 6.5 4 6.5 4-2.5 4-6.5 4-6.5-4-6.5-4Z" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/>
                    <circle cx="8" cy="8" r="2" stroke="currentColor" stroke-width="1.4"/>
                </svg>
                <span>{move || crate::i18n::t!(i18n, models.picker_tab_vision)}</span>
            </button>
            <button
                type="button"
                class="ob-picker-pill"
                aria-pressed=move || (active.get() == 2).to_string()
                on:click=move |_| on_select.run(2)
            >
                <span class="ob-picker-glyph-t" aria-hidden="true">"T"</span>
                <span>{move || crate::i18n::t!(i18n, models.picker_tab_text)}</span>
            </button>
        </div>
    }
    .into_any()
}

/// Shared non-generic picker footer link to `/settings/models`.
#[inline(never)]
pub(crate) fn render_picker_footer_link(
    i18n: leptos_i18n::I18nContext<crate::i18n::Locale>,
    on_navigate: UnsyncCallback<()>,
) -> AnyView {
    use crate::icons::Icon;
    use crate::primitives::{IconSize, IconView};
    view! {
        <a
            class="ob-picker-footer"
            href="/settings/models"
            on:click=move |_| on_navigate.run(())
        >
            <IconView icon=Icon::Plus size=IconSize::Inline />
            <span>{move || crate::i18n::t!(i18n, models.picker_manage_custom)}</span>
            <IconView icon=Icon::ChevronRight size=IconSize::Inline />
        </a>
    }
    .into_any()
}

/// Encode principal-isolated thinking efforts envelope (`{"principalId":...,"efforts":{...}}`).
pub(crate) fn encode_effort_envelope(
    principal_id: &str,
    map: &std::collections::BTreeMap<String, ThinkingEffort>,
) -> Option<String> {
    if principal_id.is_empty() {
        return None;
    }
    let mut efforts_obj = serde_json::Map::with_capacity(map.len());
    for (k, v) in map {
        efforts_obj.insert(k.clone(), serde_json::Value::String(v.as_str().to_owned()));
    }
    let mut root = serde_json::Map::with_capacity(2);
    root.insert(
        "principalId".to_owned(),
        serde_json::Value::String(principal_id.to_owned()),
    );
    root.insert("efforts".to_owned(), serde_json::Value::Object(efforts_obj));
    serde_json::to_string(&serde_json::Value::Object(root)).ok()
}

/// Decode a principal-isolated effort envelope leniently per entry; rejects mismatched principals.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) fn parse_effort_envelope(
    raw: &str,
    expected_principal: &str,
) -> std::collections::BTreeMap<String, ThinkingEffort> {
    if expected_principal.is_empty() {
        return std::collections::BTreeMap::new();
    }
    let Ok(serde_json::Value::Object(root)) = serde_json::from_str::<serde_json::Value>(raw) else {
        return std::collections::BTreeMap::new();
    };
    if root.get("principalId").and_then(serde_json::Value::as_str) != Some(expected_principal) {
        return std::collections::BTreeMap::new();
    }
    let Some(serde_json::Value::Object(entries)) = root.get("efforts") else {
        return std::collections::BTreeMap::new();
    };
    let mut out = std::collections::BTreeMap::new();
    for (key, value) in entries {
        if let Some(effort) = value.as_str().and_then(ThinkingEffort::parse) {
            out.insert(key.clone(), effort);
        }
    }
    out
}

/// Entry-by-entry lenient decoder so one invalid legacy value never wipes other saved entries.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn parse_effort_map(raw: &str) -> std::collections::BTreeMap<String, ThinkingEffort> {
    let Ok(serde_json::Value::Object(entries)) = serde_json::from_str::<serde_json::Value>(raw)
    else {
        return std::collections::BTreeMap::new();
    };
    let mut out = std::collections::BTreeMap::new();
    for (key, value) in entries {
        if let Some(effort) = value.as_str().and_then(ThinkingEffort::parse) {
            out.insert(key, effort);
        }
    }
    out
}

#[cfg(target_arch = "wasm32")]
fn read_effort_envelope(principal_id: &str) -> std::collections::BTreeMap<String, ThinkingEffort> {
    web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|s| s.get_item(THINKING_EFFORT_STORAGE_KEY).ok().flatten())
        .map(|raw| parse_effort_envelope(&raw, principal_id))
        .unwrap_or_default()
}

#[cfg(not(target_arch = "wasm32"))]
fn read_effort_envelope(_principal_id: &str) -> std::collections::BTreeMap<String, ThinkingEffort> {
    std::collections::BTreeMap::new()
}

#[cfg(target_arch = "wasm32")]
fn write_effort_raw(raw: &str) {
    if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        _ = storage.set_item(THINKING_EFFORT_STORAGE_KEY, raw);
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn write_effort_raw(_raw: &str) {}

#[cfg(target_arch = "wasm32")]
fn remove_effort_raw() {
    if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
        _ = storage.remove_item(THINKING_EFFORT_STORAGE_KEY);
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[allow(dead_code)]
fn remove_effort_raw() {}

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

    #[test]
    fn parse_effort_map_decodes_valid_entries_leniently() {
        let map = parse_effort_map(
            r#"{"custom:a":"off","custom:b":"bogus","custom:c":42,"sdk_gateway:1:m":"xhigh","custom:d":"max"}"#,
        );
        assert_eq!(map.len(), 3);
        assert_eq!(map.get("custom:a"), Some(&ThinkingEffort::Off));
        assert_eq!(map.get("sdk_gateway:1:m"), Some(&ThinkingEffort::Xhigh));
        assert_eq!(map.get("custom:d"), Some(&ThinkingEffort::Max));
        assert!(parse_effort_map("not json").is_empty());
        assert!(parse_effort_map("[]").is_empty());
    }

    #[test]
    fn effort_envelope_is_principal_isolated_and_lenient_per_entry() {
        let mut map = std::collections::BTreeMap::new();
        map.insert("custom:a".to_owned(), ThinkingEffort::High);
        let encoded = encode_effort_envelope("user-a", &map).expect("encode");
        assert_eq!(parse_effort_envelope(&encoded, "user-a"), map);
        assert!(parse_effort_envelope(&encoded, "user-b").is_empty());
        assert!(parse_effort_envelope(&encoded, "").is_empty());
        let mixed = r#"{"principalId":"user-a","efforts":{"k1":"low","k2":"bogus","k3":"max"}}"#;
        let parsed = parse_effort_envelope(mixed, "user-a");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed.get("k1"), Some(&ThinkingEffort::Low));
        assert_eq!(parsed.get("k3"), Some(&ThinkingEffort::Max));
        assert!(encode_effort_envelope("", &map).is_none());
    }

    #[test]
    fn active_thinking_effort_requires_explicit_saved_whitelisted_level() {
        let supported = [ThinkingEffort::Low, ThinkingEffort::High];
        assert_eq!(active_thinking_effort(None, &supported), None);
        assert_eq!(
            active_thinking_effort(Some(ThinkingEffort::Medium), &supported),
            None
        );
        assert_eq!(
            active_thinking_effort(Some(ThinkingEffort::High), &supported),
            Some(ThinkingEffort::High)
        );
    }
}
