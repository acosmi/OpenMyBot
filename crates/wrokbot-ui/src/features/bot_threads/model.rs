//! Shared multi-source v2 model catalog picker for direct-Bot (`/bot`) and channel entries.
//!
//! Every enabled catalog entry freezes its exact `(source, connectionId,
//! expectedConnectionRevision, modelId, expectedCatalogRevision)` tuple without guessing or
//! repairing revisions. Disabled entries are shown disabled and never become selections.

use leptos::prelude::*;
use openmybot_contracts::account_bridge::AccountBridgeModelCatalogEntry;
use openmybot_contracts::custom_model_catalog::CustomModelCatalogEntry;
use openmybot_contracts::ids::BotId;
use openmybot_contracts::sdk_gateway_model_catalog::SdkGatewayModelCatalogEntry;
use openmybot_contracts::vendor_brand::ModelVendorBrand;
use openmybot_contracts::versioned_model_selection::{
    ModelSelectionIntentSource, RunModelSelectionV2,
};

use crate::api::ApiError;
#[cfg(target_arch = "wasm32")]
use crate::api::{
    get_account_bridge_usage_summary, get_sdk_gateway_quota_summary,
    list_account_bridge_connections, list_all_account_bridge_model_catalog,
    list_all_custom_model_catalog, list_all_sdk_gateway_model_catalog,
    list_sdk_gateway_connections,
};
use crate::dom_id::bounded_dom_token;
use crate::features::channels::composer::model_preference::{
    ModelPreferenceControl, PreferredModel, ThinkingEffort, ThinkingEffortControl,
    active_thinking_effort, thinking_effort_label,
};
use crate::features::channels::composer::models::ModelSelectionStatus;
use crate::features::channels::composer::status::SlotNotice;
use crate::i18n::{Locale, t, t_string, td_string, use_i18n};
use crate::icons::Icon;
use crate::primitives::{
    IconSize, IconView, Notice, NoticePresentation, NoticeTone, Select, SelectContent, SelectItem,
    SelectTrigger, VendorBrandLogo,
};
use crate::runtime_capabilities::RuntimeCapabilitiesDirectory;
#[cfg(any(target_arch = "wasm32", test))]
use crate::runtime_capabilities::{allow_catalog_in_picker, is_account_bridge_source_unproven};
#[cfg(target_arch = "wasm32")]
use crate::shell::app_sidebar::{
    account_bridge_usage_allowed, gateway_connection_operable, gateway_summary_rows,
    primary_gateway_connection, render_bridge_usage_body, render_usage_ring_rows,
    resolve_bridge_usage_target,
};
#[cfg(target_arch = "wasm32")]
use openmybot_contracts::account_bridge::AccountBridgeUsageSummaryResponse;
#[cfg(any(target_arch = "wasm32", test))]
use openmybot_contracts::runtime_capabilities::RuntimeCapabilityEntry;
#[cfg(target_arch = "wasm32")]
use openmybot_contracts::runtime_capabilities::RuntimeCapabilityId;
#[cfg(target_arch = "wasm32")]
use openmybot_contracts::sdk_gateway_model_catalog::SdkGatewayQuotaSummaryResponse;

const AGENT_DEFAULT_VALUE: &str = "agent-default";
const MODEL_SELECTION_KEY_DOMAIN: &str = "wrokbot.picker.model_selection_v2.v1";
const MODEL_DISABLED_VALUE_DOMAIN: &str = "wrokbot.picker.model_disabled_choice.v1";
const MODEL_OPTION_DOM_ID_DOMAIN: &str = "wrokbot.picker.model_option_dom_id.v1";

/// Unified capability gate for fetching SDK Gateway and Account Bridge catalogs in the v2 picker.
#[cfg(any(target_arch = "wasm32", test))]
const fn picker_catalog_flags(
    picker_v2_enabled: bool,
    sdk_gateway_entry: Option<RuntimeCapabilityEntry>,
    account_bridge_entry: Option<RuntimeCapabilityEntry>,
) -> (bool, bool, bool) {
    let include_sdk_gateway = allow_catalog_in_picker(sdk_gateway_entry, picker_v2_enabled);
    let bridge_candidate_unproven = is_account_bridge_source_unproven(account_bridge_entry);
    let include_account_bridge = allow_catalog_in_picker(account_bridge_entry, picker_v2_enabled);
    (
        include_sdk_gateway,
        include_account_bridge,
        bridge_candidate_unproven,
    )
}

/// Closed status of the catalog the picker reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CatalogStatus {
    /// The catalog has not been read yet.
    Idle,
    /// A read is in flight.
    Loading,
    /// The catalog is loaded and usable.
    Ready,
    /// The catalog could not be read.
    Failed,
}

/// One catalog row the unified v2 picker shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CatalogChoice {
    /// Model source discriminator (`custom`, `sdk_gateway`, `account_bridge`).
    pub(crate) source: ModelSelectionIntentSource,
    /// Stable connection identity.
    pub(crate) connection_id: String,
    /// Unique catalog model identity (`<source>:<connection_id>[:<model>]`).
    pub(crate) model_id: String,
    /// User-visible name.
    pub(crate) name: String,
    /// Provider model name.
    pub(crate) model: String,
    /// Tri-state image input capability: `Some(true)`, `Some(false)`, or `None` (no claim).
    pub(crate) image_input: Option<bool>,
    /// Tri-state subscription free-pool eligibility metadata (`Some(true)` only surfaces the neutral
    /// featured label; `Some(false)` and `None` render nothing).
    pub(crate) free_pool_eligible: Option<bool>,
    /// True for sources whose catalog entries carry no unit price table (`Unpriced`).
    pub(crate) unpriced: bool,
    /// True when the entry comes from an Account Bridge in `AccountBridgeSourceUnproven`
    /// candidate mode (`V53-12` / `R494`), requiring an explicit "Unproven candidate" badge.
    pub(crate) candidate_unproven: bool,
    /// Declared selectable thinking effort levels (`None` / `Some([])` hides the submenu).
    pub(crate) supported_thinking_efforts: Option<Vec<ThinkingEffort>>,
    /// Optional default thinking effort level inside `supported_thinking_efforts`.
    pub(crate) default_thinking_effort: Option<ThinkingEffort>,
    /// Optional explicit presentation-only vendor brand (`None` falls back to heuristic).
    pub(crate) vendor_brand: Option<ModelVendorBrand>,
    /// Optional promotional discount capsule (`None` hides capsule; Plan Appendix A).
    pub(crate) promo_badge: Option<String>,
    /// Optional billing multiplier label e.g. `0.5x` (`None` hides multiplier; Plan Appendix A).
    pub(crate) billing_multiplier: Option<String>,
    /// The exact v2 selection this entry produces; `None` exactly for a disabled entry, which is
    /// shown but can never be chosen.
    pub(crate) selection: Option<RunModelSelectionV2>,
}

/// Build the versioned selection one custom catalog entry stands for; a disabled entry has none.
pub(crate) fn selection_v2(entry: &CustomModelCatalogEntry) -> Option<RunModelSelectionV2> {
    if !entry.enabled {
        return None;
    }
    RunModelSelectionV2::new(
        ModelSelectionIntentSource::Custom,
        entry.connection_id.clone(),
        entry.connection_revision,
        entry.model_id.clone(),
        entry.catalog_revision,
    )
    .ok()
}

/// Build the versioned selection one SDK gateway catalog entry stands for; disabled entries return `None`.
pub(crate) fn selection_v2_sdk_gateway(
    entry: &SdkGatewayModelCatalogEntry,
) -> Option<RunModelSelectionV2> {
    if !entry.enabled {
        return None;
    }
    RunModelSelectionV2::new(
        ModelSelectionIntentSource::SdkGateway,
        entry.connection_id.clone(),
        entry.connection_revision,
        entry.model_id.clone(),
        entry.catalog_revision,
    )
    .ok()
}

/// Build the versioned selection one account bridge catalog entry stands for; disabled or retired
/// entries return `None`.
pub(crate) fn selection_v2_account_bridge(
    entry: &AccountBridgeModelCatalogEntry,
) -> Option<RunModelSelectionV2> {
    if !entry.enabled || entry.retired {
        return None;
    }
    RunModelSelectionV2::new(
        ModelSelectionIntentSource::AccountBridge,
        entry.connection_id.clone(),
        entry.connection_revision,
        entry.model_id.clone(),
        entry.catalog_revision,
    )
    .ok()
}

/// Convert one custom catalog entry into a unified picker row.
pub(crate) fn choice_from_custom(entry: &CustomModelCatalogEntry) -> CatalogChoice {
    CatalogChoice {
        source: ModelSelectionIntentSource::Custom,
        connection_id: entry.connection_id.clone(),
        model_id: entry.model_id.clone(),
        name: entry.name.clone(),
        model: entry.model.clone(),
        image_input: entry.image_input,
        free_pool_eligible: None,
        unpriced: false,
        candidate_unproven: false,
        supported_thinking_efforts: entry.supported_thinking_efforts.clone(),
        default_thinking_effort: entry.default_thinking_effort,
        vendor_brand: entry.vendor_brand,
        promo_badge: None,
        billing_multiplier: None,
        selection: selection_v2(entry),
    }
}

/// Convert one SDK gateway catalog entry into a unified picker row.
pub(crate) fn choice_from_sdk_gateway(entry: &SdkGatewayModelCatalogEntry) -> CatalogChoice {
    CatalogChoice {
        source: ModelSelectionIntentSource::SdkGateway,
        connection_id: entry.connection_id.clone(),
        model_id: entry.model_id.clone(),
        name: entry.name.clone(),
        model: entry.model.clone(),
        image_input: entry.image_input,
        free_pool_eligible: entry.free_pool_eligible,
        unpriced: true,
        candidate_unproven: false,
        supported_thinking_efforts: entry.supported_thinking_efforts.clone(),
        default_thinking_effort: entry.default_thinking_effort,
        vendor_brand: entry.vendor_brand,
        promo_badge: None,
        billing_multiplier: None,
        selection: selection_v2_sdk_gateway(entry),
    }
}

/// Convert one account bridge catalog entry into a unified picker row.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn choice_from_account_bridge(entry: &AccountBridgeModelCatalogEntry) -> CatalogChoice {
    choice_from_account_bridge_with_status(entry, false)
}

/// Convert one account bridge catalog entry into a unified picker row, explicitly marking whether
/// the source is in `AccountBridgeSourceUnproven` candidate mode (`V53-12`).
pub(crate) fn choice_from_account_bridge_with_status(
    entry: &AccountBridgeModelCatalogEntry,
    candidate_unproven: bool,
) -> CatalogChoice {
    CatalogChoice {
        source: ModelSelectionIntentSource::AccountBridge,
        connection_id: entry.connection_id.clone(),
        model_id: entry.model_id.clone(),
        name: entry.name.clone(),
        model: entry.model.clone(),
        image_input: entry.image_input,
        free_pool_eligible: None,
        unpriced: true,
        candidate_unproven,
        supported_thinking_efforts: entry.supported_thinking_efforts.clone(),
        default_thinking_effort: entry.default_thinking_effort,
        vendor_brand: entry.vendor_brand,
        promo_badge: None,
        billing_multiplier: None,
        selection: selection_v2_account_bridge(entry),
    }
}

/// Localized badge label for one v2 selection source.
#[must_use]
pub(crate) fn source_badge_label(
    locale: Locale,
    source: ModelSelectionIntentSource,
) -> &'static str {
    match source {
        ModelSelectionIntentSource::Custom => td_string!(locale, models.custom_source),
        ModelSelectionIntentSource::SdkGateway => td_string!(locale, models.sdk_gateway_source),
        ModelSelectionIntentSource::AccountBridge => {
            td_string!(locale, models.account_bridge_source)
        }
    }
}

/// Tri-state image-input label; returns `None` when unknown so the UI makes zero positive or
/// negative image-capability claim.
#[must_use]
pub(crate) fn image_input_label(locale: Locale, image_input: Option<bool>) -> Option<&'static str> {
    match image_input {
        Some(true) => Some(td_string!(locale, models.image_input_supported)),
        Some(false) => Some(td_string!(locale, models.image_input_text_only)),
        None => None,
    }
}

/// Tri-state subscription free-pool eligibility badge label; returns `Some(...)` ONLY for
/// `Some(true)` (`Some(false)` and `None` render nothing and never fall back to name/freeTier guesses).
#[must_use]
pub(crate) fn free_pool_eligible_label(
    locale: Locale,
    free_pool_eligible: Option<bool>,
) -> Option<&'static str> {
    match free_pool_eligible {
        Some(true) => Some(td_string!(locale, models.gateway_free_pool_eligible_badge)),
        Some(false) | None => None,
    }
}

/// Compact metadata line for one picker row (`model · source [· Unproven candidate] [· Unpriced] [· Free pool] [· image] [· Disabled]`).
#[must_use]
pub(crate) fn choice_summary(locale: Locale, choice: &CatalogChoice) -> String {
    let mut parts = vec![
        choice.model.as_str(),
        source_badge_label(locale, choice.source),
    ];
    if choice.candidate_unproven {
        parts.push(td_string!(locale, models.bridge_unproven_candidate_badge));
    }
    if choice.unpriced {
        parts.push(td_string!(locale, models.unpriced_badge));
    }
    if let Some(featured) = free_pool_eligible_label(locale, choice.free_pool_eligible) {
        parts.push(featured);
    }
    if let Some(image) = image_input_label(locale, choice.image_input) {
        parts.push(image);
    }
    if choice.selection.is_none() {
        parts.push(td_string!(locale, models.disabled));
    }
    parts.join(" · ")
}

/// Frozen v2 model choice shared by direct-Bot (`/bot`) and channel entries.
///
/// The composer owns signals, not values, so it is copied rather than cloned: every closure that
/// needs the choice works on the same choice.
#[derive(Clone, Copy)]
pub(crate) struct ModelComposerV2 {
    /// The chosen catalog entry's frozen selection, when one is chosen.
    pub(crate) selected: RwSignal<Option<RunModelSelectionV2>>,
    /// The catalog dropped or changed the chosen entry, so it must be chosen again.
    repick: RwSignal<bool>,
    /// True while a stored preference is waiting for capabilities + catalog hydration.
    pub(crate) pending_hydration: RwSignal<bool>,
    /// True once initial hydration or barrier/handoff restore has completed.
    pub(crate) hydrated: RwSignal<bool>,
    /// The catalog rows the picker shows.
    choices: RwSignal<Vec<CatalogChoice>>,
    /// The catalog read status.
    status: RwSignal<CatalogStatus>,
    /// Whether the picker popup is open.
    open: RwSignal<bool>,
    /// Whether the current assistant supports an explicit local model selection.
    pub(crate) supports_explicit: Signal<bool>,
    /// Current target agent used to detect agent drift across send entries.
    agent: Signal<Option<BotId>>,
    /// Agent bound when the user picked the explicit model.
    selected_agent: RwSignal<Option<BotId>>,
    request_epoch: RwSignal<u64>,
}

impl ModelComposerV2 {
    /// Build the unified multi-source v2 composer shared by `/`, `/bot`, `/channel/new`, and
    /// `/channel/:id`, where `"Agent default"` (`None`) is allowed alongside explicit multi-source
    /// v2 selections.
    ///
    /// The catalog is read when the picker is mounted, not here: a conversation that never shows
    /// the picker must not issue a catalog request.
    pub(crate) fn new_for_channel(
        supports_explicit: Signal<bool>,
        agent: Signal<Option<BotId>>,
    ) -> Self {
        let has_stored = use_context::<ModelPreferenceControl>()
            .is_some_and(ModelPreferenceControl::has_stored_preference);
        Self {
            selected: RwSignal::new(None),
            repick: RwSignal::new(false),
            pending_hydration: RwSignal::new(has_stored),
            hydrated: RwSignal::new(false),
            choices: RwSignal::new(Vec::new()),
            status: RwSignal::new(CatalogStatus::Idle),
            open: RwSignal::new(false),
            supports_explicit,
            agent,
            selected_agent: RwSignal::new(None),
            request_epoch: RwSignal::new(0),
        }
    }

    /// Read all authorized v2 model catalogs (bounded to `MAX_MODEL_CATALOG_PAGES` per source).
    pub(crate) fn reload(self) {
        let epoch = self.request_epoch.get_untracked().saturating_add(1);
        self.request_epoch.set(epoch);
        self.status.set(CatalogStatus::Loading);
        #[cfg(target_arch = "wasm32")]
        {
            let caps = use_context::<RuntimeCapabilitiesDirectory>();
            let picker_v2 =
                caps.is_some_and(RuntimeCapabilitiesDirectory::picker_v2_enabled_untracked);
            let sdk_entry =
                caps.and_then(|caps| caps.entry_untracked(RuntimeCapabilityId::ModelSdkGateway));
            let bridge_entry =
                caps.and_then(|caps| caps.entry_untracked(RuntimeCapabilityId::ModelAccountBridge));
            let (include_sdk_gateway, include_account_bridge, bridge_candidate_unproven) =
                picker_catalog_flags(picker_v2, sdk_entry, bridge_entry);
            leptos::task::spawn_local(async move {
                let custom = list_all_custom_model_catalog().await;
                let sdk = if include_sdk_gateway {
                    Some(list_all_sdk_gateway_model_catalog().await)
                } else {
                    None
                };
                let bridge = if include_account_bridge {
                    Some(list_all_account_bridge_model_catalog().await)
                } else {
                    None
                };
                // A newer read, or the end of this conversation, makes this reply irrelevant.
                if self.request_epoch.try_get_untracked() != Some(epoch) {
                    return;
                }
                let Ok(custom_entries) = custom else {
                    self.status.set(CatalogStatus::Failed);
                    return;
                };
                let sdk_entries = match sdk {
                    None => Vec::new(),
                    Some(Ok(entries)) => entries,
                    Some(Err(_)) => {
                        self.status.set(CatalogStatus::Failed);
                        return;
                    }
                };
                let bridge_entries = match bridge {
                    None => Vec::new(),
                    Some(Ok(entries)) => entries,
                    Some(Err(_)) => {
                        self.status.set(CatalogStatus::Failed);
                        return;
                    }
                };
                let mut choices: Vec<CatalogChoice> =
                    custom_entries.iter().map(choice_from_custom).collect();
                choices.extend(sdk_entries.iter().map(choice_from_sdk_gateway));
                choices.extend(bridge_entries.iter().map(|entry| {
                    choice_from_account_bridge_with_status(entry, bridge_candidate_unproven)
                }));
                self.install(choices);
            });
        }
        #[cfg(not(target_arch = "wasm32"))]
        self.status.set(CatalogStatus::Failed);
    }

    /// Show a freshly read catalog. A chosen selection the catalog no longer offers unchanged is
    /// dropped, and the user is told to choose again instead of being moved to another entry.
    fn install(self, choices: Vec<CatalogChoice>) {
        if let Some(selected) = self.selected.get_untracked()
            && !choices
                .iter()
                .any(|choice| choice.selection.as_ref() == Some(&selected))
        {
            self.selected.set(None);
            self.selected_agent.set(None);
            self.repick.set(true);
        }
        self.choices.set(choices);
        self.status.set(CatalogStatus::Ready);
    }

    /// Freeze the entry's selection.
    ///
    /// Returns `Ok(None)` for `"Agent default"`, `Ok(Some(v2))` for a ready matching catalog
    /// entry, and `Err(ApiError::Conflict)` if a previously chosen entry became unavailable
    /// (`repick`), hydration is still pending, the directory is not ready, or the assistant
    /// drifted / does not support explicit selection (never silently downgrading to Agent default).
    pub(crate) fn freeze_channel(self) -> Result<Option<RunModelSelectionV2>, ApiError> {
        let supports_explicit = self.supports_explicit.get_untracked();
        let Some(selection) = self.selected.get_untracked() else {
            return if supports_explicit
                && (self.repick.get_untracked() || self.pending_hydration.get_untracked())
            {
                Err(ApiError::Conflict)
            } else {
                Ok(None)
            };
        };
        if supports_explicit && self.repick.get_untracked() {
            return Err(ApiError::Conflict);
        }
        if !self.supports_explicit.get_untracked() {
            return Err(ApiError::Conflict);
        }
        if self.selected_agent.get_untracked() != self.agent.get_untracked() {
            return Err(ApiError::Conflict);
        }
        if self.status.get_untracked() != CatalogStatus::Ready {
            return Err(ApiError::Conflict);
        }
        let present = self.choices.with_untracked(|choices| {
            choices
                .iter()
                .any(|choice| choice.selection.as_ref() == Some(&selection))
        });
        if !present {
            return Err(ApiError::Conflict);
        }
        Ok(Some(selection))
    }

    /// Freeze an explicitly saved thinking effort only when it hits the selected model's whitelist.
    pub(crate) fn freeze_thinking_effort(
        self,
        selection: Option<&RunModelSelectionV2>,
    ) -> Option<ThinkingEffort> {
        let sel = selection?;
        let effort_control = use_context::<ThinkingEffortControl>()?;
        self.choices.with_untracked(|choices| {
            let choice = choices.iter().find(|c| c.selection.as_ref() == Some(sel))?;
            let list = choice
                .supported_thinking_efforts
                .as_deref()
                .filter(|l| !l.is_empty())?;
            effort_control
                .get_saved_untracked(&choice.model_id)
                .filter(|effort| list.contains(effort))
        })
    }

    /// Reactive selection status (mirrors `ModelComposer::selection_status`).
    pub(crate) fn selection_status(self) -> ModelSelectionStatus {
        let selection = self.selected.get();
        let repick = self.repick.get();
        let pending_hydration = self.pending_hydration.get();
        let status = self.status.get();
        let supports_explicit = self.supports_explicit.get();
        let selected_agent = self.selected_agent.get();
        let current_agent = self.agent.get();
        self.choices.with(|choices| {
            classify_channel_selection_with_hydration(
                status,
                choices,
                selection.as_ref(),
                repick,
                pending_hydration,
                supports_explicit,
                selected_agent.as_ref(),
                current_agent.as_ref(),
            )
        })
    }

    /// Restore a frozen v2 selection (e.g. from an unknown-write recovery barrier or handoff).
    pub(crate) fn restore_selection(
        self,
        selection: Option<RunModelSelectionV2>,
        agent: Option<BotId>,
    ) {
        let selected_agent = selection.as_ref().and(agent);
        self.selected.set(selection);
        self.selected_agent.set(selected_agent);
        self.repick.set(false);
        self.pending_hydration.set(false);
        self.hydrated.set(true);
        self.open.set(false);
    }

    /// Mark hydration complete (e.g. when a recovery barrier or channel handoff won).
    pub(crate) fn mark_hydrated(self) {
        self.pending_hydration.set(false);
        self.hydrated.set(true);
    }

    /// Smoothly rebind an explicit selection on a user-initiated switch to a local built-in
    /// assistant (leaves underlying `freeze_channel()`/`classify_channel_selection()` drift guards intact).
    pub(crate) fn rebind_local_agent(self, new_agent: Option<BotId>) {
        if self.selected.get_untracked().is_some() {
            self.selected_agent.set(new_agent);
        }
    }

    /// Hydrate once from a principal-scoped stored preference against a `Ready` v2 catalog.
    /// Missing, disabled, retired, or deleted connections always set `repick = true`.
    pub(crate) fn hydrate_from_preference(self, pref: Option<PreferredModel>) {
        if self.hydrated.get_untracked()
            || self.selected.get_untracked().is_some()
            || self.repick.get_untracked()
        {
            return;
        }
        let Some(pref) = pref else {
            self.pending_hydration.set(false);
            self.hydrated.set(true);
            return;
        };
        let matched = self.choices.with_untracked(|choices| {
            match &pref {
                PreferredModel::V2 {
                    source,
                    connection_id,
                    model_id,
                } => choices.iter().find_map(|choice| {
                    choice.selection.as_ref().filter(|sel| {
                        sel.source() == *source
                            && sel.connection_id() == connection_id
                            && sel.model_id() == model_id
                    })
                }),
                PreferredModel::V1 { connection_id } => choices.iter().find_map(|choice| {
                    choice.selection.as_ref().filter(|sel| {
                        sel.source() == ModelSelectionIntentSource::Custom
                            && sel.connection_id() == connection_id
                    })
                }),
            }
            .cloned()
        });
        if let Some(selection) = matched {
            self.selected.set(Some(selection));
            self.selected_agent.set(self.agent.get_untracked());
            self.repick.set(false);
        } else {
            self.repick.set(true);
        }
        self.pending_hydration.set(false);
        self.hydrated.set(true);
    }

    /// Clear the explicit selection back to Agent default (and clear any `repick` warning).
    pub(crate) fn clear(self) {
        self.selected.set(None);
        self.selected_agent.set(None);
        self.repick.set(false);
        self.pending_hydration.set(false);
        self.open.set(false);
    }

    /// Notices for the channel status slot when using the v2 picker.
    pub(crate) fn status_notices(
        self,
        i18n: leptos_i18n::I18nContext<Locale>,
        locked: bool,
    ) -> Vec<SlotNotice> {
        let locked_text = || t_string!(i18n, models.selection_unavailable_locked);
        let mut notices = Vec::new();
        match self.selection_status() {
            ModelSelectionStatus::DirectoryFailed => notices.push(SlotNotice::new(
                NoticeTone::Error,
                t_string!(i18n, models.load_failed),
            )),
            ModelSelectionStatus::Unavailable => notices.push(SlotNotice::new(
                NoticeTone::Error,
                if locked {
                    locked_text()
                } else {
                    t_string!(i18n, models.selection_unavailable)
                },
            )),
            ModelSelectionStatus::AgentConflict => notices.push(SlotNotice::new(
                NoticeTone::Error,
                if locked {
                    locked_text()
                } else {
                    t_string!(i18n, models.selection_agent_conflict)
                },
            )),
            ModelSelectionStatus::AgentDefault
            | ModelSelectionStatus::Ready
            | ModelSelectionStatus::Loading => {}
        }
        if self.status.get() == CatalogStatus::Ready
            && !self
                .choices
                .with(|choices| choices.iter().any(|choice| choice.selection.is_some()))
        {
            notices.push(
                SlotNotice::new(NoticeTone::Status, t_string!(i18n, models.v2_setup_note))
                    .with_link("/settings/models", t_string!(i18n, models.v2_setup_action)),
            );
        }
        notices
    }

    /// Apply the value emitted by a catalog option without split-parsing or rebuilding its selection.
    fn choose(self, value: &str) {
        if value == AGENT_DEFAULT_VALUE {
            self.clear();
            self.mark_hydrated();
            if let Some(pref_control) = use_context::<ModelPreferenceControl>() {
                pref_control.clear_stored();
            }
            return;
        }
        if self.status.get_untracked() != CatalogStatus::Ready
            || !self.supports_explicit.get_untracked()
        {
            return;
        }
        let chosen = self.choices.get_untracked().into_iter().find_map(|choice| {
            choice
                .selection
                .filter(|selection| selection_key(selection) == value)
        });
        if let Some(chosen) = chosen {
            if let Some(pref_control) = use_context::<ModelPreferenceControl>() {
                pref_control.save_v2(&chosen);
            }
            self.selected.set(Some(chosen));
            self.selected_agent.set(self.agent.get_untracked());
            self.repick.set(false);
            self.mark_hydrated();
        }
    }
}

#[cfg(test)]
fn classify_channel_selection(
    status: CatalogStatus,
    choices: &[CatalogChoice],
    selection: Option<&RunModelSelectionV2>,
    repick: bool,
    supports_explicit: bool,
    selected_agent: Option<&BotId>,
    current_agent: Option<&BotId>,
) -> ModelSelectionStatus {
    classify_channel_selection_with_hydration(
        status,
        choices,
        selection,
        repick,
        false,
        supports_explicit,
        selected_agent,
        current_agent,
    )
}

#[allow(clippy::too_many_arguments)]
fn classify_channel_selection_with_hydration(
    status: CatalogStatus,
    choices: &[CatalogChoice],
    selection: Option<&RunModelSelectionV2>,
    repick: bool,
    pending_hydration: bool,
    supports_explicit: bool,
    selected_agent: Option<&BotId>,
    current_agent: Option<&BotId>,
) -> ModelSelectionStatus {
    let Some(selection) = selection else {
        return if !supports_explicit {
            ModelSelectionStatus::AgentDefault
        } else if repick {
            ModelSelectionStatus::Unavailable
        } else if pending_hydration {
            if status == CatalogStatus::Failed {
                ModelSelectionStatus::DirectoryFailed
            } else {
                ModelSelectionStatus::Loading
            }
        } else {
            ModelSelectionStatus::AgentDefault
        };
    };
    if !supports_explicit || selected_agent != current_agent {
        return ModelSelectionStatus::AgentConflict;
    }
    match status {
        CatalogStatus::Idle | CatalogStatus::Loading => ModelSelectionStatus::Loading,
        CatalogStatus::Failed => ModelSelectionStatus::DirectoryFailed,
        CatalogStatus::Ready => {
            if choices
                .iter()
                .any(|choice| choice.selection.as_ref() == Some(selection))
            {
                ModelSelectionStatus::Ready
            } else {
                ModelSelectionStatus::Unavailable
            }
        }
    }
}

/// The unified multi-source v2 model picker (shared by `/bot` and v2-ready channel entries).
#[component]
pub fn ModelPickerV2(state: ModelComposerV2, disabled: Signal<bool>) -> impl IntoView {
    let i18n = use_i18n();
    let caps = use_context::<RuntimeCapabilitiesDirectory>();
    if state.status.get_untracked() == CatalogStatus::Idle {
        state.reload();
    }
    if let Some(caps) = caps {
        type PickerReloadKey = (
            u64,
            bool,
            bool,
            Option<openmybot_contracts::runtime_capabilities::RuntimeCapabilityEntry>,
            Option<openmybot_contracts::runtime_capabilities::RuntimeCapabilityEntry>,
        );
        // Reload whenever v2 catalogs or capabilities change (login, refresh, disconnect, custom edit).
        Effect::new(move |previous: Option<PickerReloadKey>| {
            let current = (
                caps.v2_catalog_epoch.get(),
                caps.model_selection_v2_ready(),
                caps.picker_v2_enabled(),
                caps.entry(
                    openmybot_contracts::runtime_capabilities::RuntimeCapabilityId::ModelSdkGateway,
                ),
                caps.entry(
                    openmybot_contracts::runtime_capabilities::RuntimeCapabilityId::ModelAccountBridge,
                ),
            );
            if previous.is_some_and(|prev| prev != current) {
                state.reload();
            }
            current
        });
        // Guarded one-shot auto-refresh on picker open when SDK gateway is ProviderUnproven (G4).
        Effect::new(move |_| {
            if state.open.get() {
                caps.maybe_auto_refresh_sdk_gateway_from_picker();
            }
        });
    }
    let pref_control = use_context::<ModelPreferenceControl>();
    // Hydrate once only after capabilities are Ready, the principal is resolved, and the active
    // v2 catalog is Ready (failed loads leave `hydrated == false` so retries can hydrate).
    Effect::new(move |_| {
        let caps_ready = caps.is_none_or(|c| {
            c.status.get() == crate::runtime_capabilities::RuntimeCapabilitiesStatus::Ready
        });
        let principal_ready = pref_control.is_some_and(ModelPreferenceControl::principal_ready);
        let principal_error = pref_control.is_some_and(ModelPreferenceControl::principal_error);
        if state.hydrated.get()
            || state.selected.get().is_some()
            || state.repick.get()
            || !caps_ready
            || !state.supports_explicit.get()
            || state.status.get() != CatalogStatus::Ready
        {
            return;
        }
        if let Some(pref_control) = pref_control {
            if principal_error {
                if state.pending_hydration.get_untracked() {
                    state.repick.set(true);
                }
                state.mark_hydrated();
                return;
            }
            if !principal_ready {
                return;
            }
            state.hydrate_from_preference(pref_control.load_untracked());
        } else {
            state.mark_hydrated();
        }
    });
    let picker_value = RwSignal::new(
        state
            .selected
            .get_untracked()
            .map(|selection| selection_key(&selection)),
    );
    Effect::new(move |_| {
        if disabled.get() {
            state.open.set(false);
        }
        let next_value = match state.selection_status() {
            ModelSelectionStatus::AgentDefault => Some(AGENT_DEFAULT_VALUE.to_owned()),
            ModelSelectionStatus::Ready => state
                .selected
                .get()
                .map(|selection| selection_key(&selection)),
            _ => None,
        };
        picker_value.set(next_value);
    });
    let choose = UnsyncCallback::new(move |value: Option<String>| {
        if let Some(value) = value
            && !disabled.get_untracked()
        {
            state.choose(&value);
        }
    });
    let select_id = "run-model-picker-v2";
    let item_prefix = "run-model-v2";

    // D7: 1:1 Stitch v2-model-picker — 3-source segmented control, All/Vision/Text micro-filter,
    // per-row Thinking Effort flyout, and Gauge Usage flyout.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum PickerSourceTab {
        SdkGateway,
        AccountBridge,
        Custom,
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum PickerModalityTab {
        All,
        Vision,
        Text,
    }
    #[derive(Clone, PartialEq, Eq)]
    struct HoveredModel {
        value: String,
        effort_key: String,
        supported_efforts: Vec<ThinkingEffort>,
    }
    #[cfg(target_arch = "wasm32")]
    #[derive(Clone)]
    enum PickerUsageView {
        None,
        Gateway(Box<SdkGatewayQuotaSummaryResponse>),
        Bridge {
            label: String,
            summary: Box<AccountBridgeUsageSummaryResponse>,
        },
        BridgeUnavailable {
            label: Option<String>,
        },
    }
    let effort_control = use_context::<ThinkingEffortControl>();
    #[cfg(target_arch = "wasm32")]
    let caps = use_context::<RuntimeCapabilitiesDirectory>();
    #[cfg(target_arch = "wasm32")]
    let shell_account = use_context::<crate::shell::app_sidebar::ShellAccount>();
    let source_tab = RwSignal::new(PickerSourceTab::SdkGateway);
    let modality_tab = RwSignal::new(PickerModalityTab::All);
    let usage_open = RwSignal::new(false);
    let hovered_model = RwSignal::new(None::<HoveredModel>);
    #[cfg(target_arch = "wasm32")]
    let usage_epoch = RwSignal::new(0_u64);
    #[cfg(target_arch = "wasm32")]
    let usage_loading = RwSignal::new(false);
    #[cfg(target_arch = "wasm32")]
    let usage_error = RwSignal::new(false);
    #[cfg(target_arch = "wasm32")]
    let usage_view = RwSignal::new(PickerUsageView::None);
    #[cfg(target_arch = "wasm32")]
    let bridge_usage_ok = Signal::derive(move || {
        caps.is_some_and(|dir| {
            account_bridge_usage_allowed(
                crate::api::desktop_transport::is_tauri_host(),
                dir.status.get(),
                dir.entry(RuntimeCapabilityId::ModelAccountBridge),
            )
        })
    });
    #[cfg(not(target_arch = "wasm32"))]
    let bridge_usage_ok = Signal::derive(|| false);

    #[cfg(target_arch = "wasm32")]
    let reset_usage = move || {
        usage_epoch.try_update(|e| *e = e.saturating_add(1));
        _ = usage_loading.try_set(false);
        _ = usage_error.try_set(false);
        _ = usage_view.try_set(PickerUsageView::None);
    };
    #[cfg(target_arch = "wasm32")]
    on_cleanup(reset_usage);
    #[cfg(target_arch = "wasm32")]
    Effect::new(move |_| {
        let _sel = state.selected.get();
        let _cat = caps.map_or(0, |d| d.v2_catalog_epoch.get());
        let _user = shell_account.and_then(|a| a.current_user.get().map(|u| u.id));
        reset_usage();
    });

    // Reset transient flyouts on close; auto-pick active source tab on open.
    Effect::new(move |was_open: Option<bool>| {
        let is_open = state.open.get();
        if !is_open {
            usage_open.set(false);
            hovered_model.set(None);
            #[cfg(target_arch = "wasm32")]
            reset_usage();
        } else if was_open != Some(true) {
            if let Some(sel) = state.selected.get_untracked() {
                source_tab.set(match sel.source() {
                    ModelSelectionIntentSource::SdkGateway => PickerSourceTab::SdkGateway,
                    ModelSelectionIntentSource::AccountBridge => PickerSourceTab::AccountBridge,
                    ModelSelectionIntentSource::Custom => PickerSourceTab::Custom,
                });
            } else {
                state.choices.with_untracked(|rows| {
                    let next = if rows
                        .iter()
                        .any(|c| c.source == ModelSelectionIntentSource::SdkGateway)
                    {
                        PickerSourceTab::SdkGateway
                    } else if rows
                        .iter()
                        .any(|c| c.source == ModelSelectionIntentSource::AccountBridge)
                    {
                        PickerSourceTab::AccountBridge
                    } else if rows
                        .iter()
                        .any(|c| c.source == ModelSelectionIntentSource::Custom)
                    {
                        PickerSourceTab::Custom
                    } else {
                        PickerSourceTab::SdkGateway
                    };
                    source_tab.set(next);
                });
            }
        }
        is_open
    });

    let load_picker_usage = move || {
        #[cfg(target_arch = "wasm32")]
        {
            let tab = source_tab.get_untracked();
            if tab == PickerSourceTab::Custom {
                reset_usage();
                return;
            }
            if tab == PickerSourceTab::AccountBridge && !bridge_usage_ok.get_untracked() {
                reset_usage();
                return;
            }
            let epoch = usage_epoch.get_untracked().saturating_add(1);
            usage_epoch.set(epoch);
            usage_loading.set(true);
            usage_error.set(false);
            usage_view.set(PickerUsageView::None);
            let selected_bridge_conn = state
                .selected
                .get_untracked()
                .filter(|sel| sel.source() == ModelSelectionIntentSource::AccountBridge)
                .map(|sel| sel.connection_id().to_owned());
            let fallback_bridge_conns: Vec<String> = state.choices.with_untracked(|rows| {
                let mut seen = Vec::new();
                for c in rows {
                    if c.source == ModelSelectionIntentSource::AccountBridge
                        && !seen.contains(&c.connection_id)
                    {
                        seen.push(c.connection_id.clone());
                    }
                }
                seen
            });
            leptos::task::spawn_local_scoped_with_cancellation(async move {
                match tab {
                    PickerSourceTab::SdkGateway => {
                        let conn_id = list_sdk_gateway_connections().await.ok().and_then(|list| {
                            primary_gateway_connection(&list.connections)
                                .filter(|row| gateway_connection_operable(row))
                                .map(|row| row.connection_id.clone())
                        });
                        if usage_epoch.try_get_untracked() != Some(epoch) {
                            return;
                        }
                        match conn_id {
                            Some(id) => match get_sdk_gateway_quota_summary(&id).await {
                                Ok(summary) => {
                                    if usage_epoch.try_get_untracked() == Some(epoch) {
                                        usage_view.set(PickerUsageView::Gateway(Box::new(summary)));
                                    }
                                }
                                Err(_) => {
                                    if usage_epoch.try_get_untracked() == Some(epoch) {
                                        usage_error.set(true);
                                    }
                                }
                            },
                            None => usage_view.set(PickerUsageView::None),
                        }
                    }
                    PickerSourceTab::AccountBridge => {
                        let list = match list_account_bridge_connections().await {
                            Ok(list) => list,
                            Err(_) => {
                                if usage_epoch.try_get_untracked() == Some(epoch) {
                                    usage_error.set(true);
                                    usage_loading.set(false);
                                }
                                return;
                            }
                        };
                        if usage_epoch.try_get_untracked() != Some(epoch) {
                            return;
                        }
                        let fallback_refs: Vec<&str> =
                            fallback_bridge_conns.iter().map(String::as_str).collect();
                        let target = match resolve_bridge_usage_target(
                            &list.connections,
                            selected_bridge_conn.as_deref(),
                            &fallback_refs,
                        ) {
                            Ok(conn) => (conn.id.clone(), conn.name.clone()),
                            Err(label) => {
                                usage_view.set(PickerUsageView::BridgeUnavailable {
                                    label: label.map(str::to_owned),
                                });
                                usage_loading.set(false);
                                return;
                            }
                        };
                        match get_account_bridge_usage_summary(&target.0).await {
                            Ok(summary) => {
                                if usage_epoch.try_get_untracked() == Some(epoch) {
                                    usage_view.set(PickerUsageView::Bridge {
                                        label: target.1,
                                        summary: Box::new(summary),
                                    });
                                }
                            }
                            Err(_) => {
                                if usage_epoch.try_get_untracked() == Some(epoch) {
                                    usage_error.set(true);
                                }
                            }
                        }
                    }
                    PickerSourceTab::Custom => {}
                }
                if usage_epoch.try_get_untracked() == Some(epoch) {
                    usage_loading.set(false);
                }
            });
        }
    };

    let selected_choice = Memo::new(move |_| {
        if state.selection_status() != ModelSelectionStatus::Ready {
            return None;
        }
        let key = picker_value.get()?;
        state.choices.get().into_iter().find(|choice| {
            choice.selection.as_ref().map(selection_key).as_deref() == Some(key.as_str())
        })
    });

    let filtered_choices = Memo::new(move |_| {
        let src = source_tab.get();
        let modality = modality_tab.get();
        state
            .choices
            .get()
            .into_iter()
            .filter(|choice| {
                let src_ok = match src {
                    PickerSourceTab::SdkGateway => {
                        choice.source == ModelSelectionIntentSource::SdkGateway
                    }
                    PickerSourceTab::AccountBridge => {
                        choice.source == ModelSelectionIntentSource::AccountBridge
                    }
                    PickerSourceTab::Custom => choice.source == ModelSelectionIntentSource::Custom,
                };
                let mod_ok = match modality {
                    PickerModalityTab::All => true,
                    PickerModalityTab::Vision => choice.image_input == Some(true),
                    PickerModalityTab::Text => choice.image_input == Some(false),
                };
                src_ok && mod_ok
            })
            .collect::<Vec<_>>()
    });

    let on_refresh = UnsyncCallback::new(move |()| state.reload());
    let active_modality = Signal::derive(move || match modality_tab.get() {
        PickerModalityTab::All => 0_u8,
        PickerModalityTab::Vision => 1_u8,
        PickerModalityTab::Text => 2_u8,
    });
    let on_modality = UnsyncCallback::new(move |next: u8| {
        modality_tab.set(match next {
            1 => PickerModalityTab::Vision,
            2 => PickerModalityTab::Text,
            _ => PickerModalityTab::All,
        });
    });
    let picker_header = view! {
        <div class="ob-picker-header-stack">
            {crate::features::channels::composer::model_preference::render_picker_header_bar(i18n, on_refresh)}
            <div class="ob-picker-seg" role="tablist" aria-label=move || t_string!(i18n, models.filter_label).to_owned()>
                <button
                    type="button"
                    role="tab"
                    class="ob-picker-tab"
                    aria-selected=move || (source_tab.get() == PickerSourceTab::SdkGateway).to_string()
                    on:click=move |_| {
                        source_tab.set(PickerSourceTab::SdkGateway);
                        hovered_model.set(None);
                        usage_open.set(false);
                        #[cfg(target_arch = "wasm32")]
                        reset_usage();
                    }
                >
                    {move || t!(i18n, models.sdk_gateway_source)}
                </button>
                <button
                    type="button"
                    role="tab"
                    class="ob-picker-tab"
                    aria-selected=move || (source_tab.get() == PickerSourceTab::AccountBridge).to_string()
                    on:click=move |_| {
                        source_tab.set(PickerSourceTab::AccountBridge);
                        hovered_model.set(None);
                        usage_open.set(false);
                        #[cfg(target_arch = "wasm32")]
                        reset_usage();
                    }
                >
                    {move || t!(i18n, models.account_bridge_source)}
                </button>
                <button
                    type="button"
                    role="tab"
                    class="ob-picker-tab"
                    aria-selected=move || (source_tab.get() == PickerSourceTab::Custom).to_string()
                    on:click=move |_| {
                        source_tab.set(PickerSourceTab::Custom);
                        hovered_model.set(None);
                        usage_open.set(false);
                        #[cfg(target_arch = "wasm32")]
                        reset_usage();
                    }
                >
                    {move || t!(i18n, models.custom_source)}
                </button>
            </div>
            {crate::features::channels::composer::model_preference::render_picker_modality_bar(i18n, active_modality, on_modality)}
        </div>
    }
    .into_any();

    let picker_side = view! {
        <Show when=move || !usage_open.get() && hovered_model.get().is_some()>
            {move || {
                let target = hovered_model.get()?;
                if target.supported_efforts.is_empty() {
                    return None;
                }
                let current_effort = active_thinking_effort(
                    effort_control.and_then(|ctrl| ctrl.get_saved(&target.effort_key)),
                    &target.supported_efforts,
                );
                let effort_key = target.effort_key.clone();
                let pick_val = target.value.clone();
                let on_select = UnsyncCallback::new(move |level: ThinkingEffort| {
                    if let Some(ctrl) = effort_control {
                        ctrl.set(effort_key.clone(), level);
                    }
                    if !disabled.get_untracked() {
                        state.choose(&pick_val);
                    }
                    hovered_model.set(None);
                    state.open.set(false);
                });
                Some(
                    crate::features::channels::composer::model_preference::render_thinking_effort_flyout(
                        i18n,
                        target.supported_efforts,
                        current_effort,
                        on_select,
                    ),
                )
            }}
        </Show>
    }
    .into_any();

    let on_manage_models = UnsyncCallback::new(move |()| state.open.set(false));
    let picker_footer = view! {
        <div class="ob-picker-footer-wrap">
            <Show
                when=move || match source_tab.get() {
                    PickerSourceTab::SdkGateway => true,
                    PickerSourceTab::AccountBridge => bridge_usage_ok.get(),
                    PickerSourceTab::Custom => false,
                }
                fallback=move || crate::features::channels::composer::model_preference::render_picker_footer_link(
                    i18n,
                    on_manage_models,
                )
            >
                <button
                    type="button"
                    class="ob-picker-footer"
                    aria-expanded=move || usage_open.get().to_string()
                    on:mouseenter=move |_| hovered_model.set(None)
                    on:click=move |_| {
                        let next = !usage_open.get_untracked();
                        hovered_model.set(None);
                        usage_open.set(next);
                        if next {
                            load_picker_usage();
                        } else {
                            #[cfg(target_arch = "wasm32")]
                            reset_usage();
                        }
                    }
                >
                    <svg class="ob-picker-micro-icon" width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                        <path d="M2.5 11.5a6 6 0 1 1 11 0" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>
                        <path d="M8 9.5l2.6-3.2" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>
                        <circle cx="8" cy="10.2" r="1.2" fill="currentColor"/>
                    </svg>
                    <span>{move || t!(i18n, models.picker_check_usage)}</span>
                    <IconView icon=Icon::ChevronRight size=IconSize::Inline />
                </button>
                <Show when=move || usage_open.get()>
                    <div class="ob-picker-usage-flyout" role="region" aria-label=move || t_string!(i18n, models.picker_usage_title).to_owned()>
                        <div class="ob-picker-usage-head">
                            <span>{move || t!(i18n, models.picker_usage_title)}</span>
                        </div>
                        {#[cfg(target_arch = "wasm32")]
                        {
                            move || {
                                if usage_loading.get() {
                                    return view! { <p class="ob-picker-empty" role="status">{move || t!(i18n, common.loading)}</p> }.into_any();
                                }
                                if usage_error.get() {
                                    return view! {
                                        <Notice tone=NoticeTone::Caution presentation=NoticePresentation::Inline>
                                            {move || t!(i18n, models.gateway_quota_load_failed)}
                                        </Notice>
                                    }.into_any();
                                }
                                let locale = i18n.get_locale();
                                let now_ms = js_sys::Date::now();
                                match usage_view.get() {
                                    PickerUsageView::None => view! {
                                        <p class="ob-picker-empty">{move || t!(i18n, models.gateway_empty)}</p>
                                    }.into_any(),
                                    PickerUsageView::Gateway(summary) => {
                                        let rows = gateway_summary_rows(locale, &summary, now_ms, true);
                                        render_usage_ring_rows(i18n, rows, true)
                                    }
                                    PickerUsageView::Bridge { label, summary } => view! {
                                        <p class="ob-picker-empty">{label}</p>
                                        {render_bridge_usage_body(i18n, &summary, now_ms)}
                                    }.into_any(),
                                    PickerUsageView::BridgeUnavailable { label } => view! {
                                        <p class="ob-picker-empty">
                                            {move || match label.clone() {
                                                Some(name) => format!("{name}: {}", td_string!(i18n.get_locale(), models.bridge_usage_unknown)),
                                                None => td_string!(i18n.get_locale(), models.bridge_empty).to_owned(),
                                            }}
                                        </p>
                                    }.into_any(),
                                }
                            }
                        }}
                        {#[cfg(not(target_arch = "wasm32"))]
                        {
                            view! { <p class="ob-picker-empty">{move || t!(i18n, models.gateway_empty)}</p> }
                        }}
                        <div class="ob-picker-usage-foot">
                            <a
                                class="ob-picker-footer"
                                href="/settings/models"
                                on:click=move |_| state.open.set(false)
                            >
                                <span>{move || t!(i18n, models.picker_usage_manage_short)}</span>
                                <IconView icon=Icon::ChevronRight size=IconSize::Inline />
                            </a>
                        </div>
                    </div>
                </Show>
            </Show>
        </div>
    }
    .into_any();

    let trigger_leading = view! {
        {move || match selected_choice.get() {
            Some(choice) => view! {
                <VendorBrandLogo model=choice.model name=choice.name brand=choice.vendor_brand />
            }.into_any(),
            None => view! {
                <IconView icon=Icon::Bot size=IconSize::Inline />
            }.into_any(),
        }}
    }
    .into_any();

    let trigger_suffix = view! {
        {move || {
            let choice = selected_choice.get()?;
            let supported = choice.supported_thinking_efforts.filter(|l| !l.is_empty())?;
            let effort = active_thinking_effort(
                effort_control.and_then(|ctrl| ctrl.get_saved(&choice.model_id)),
                &supported,
            )?;
            Some(view! {
                <span class="ob-picker-trigger-effort">{move || thinking_effort_label(effort, i18n.get_locale())}</span>
            })
        }}
    }
    .into_any();

    view! {
        <div class="ob-skill-picker ob-model-picker">
            <Select
                id=select_id
                open=state.open
                value=picker_value
                disabled=disabled
                on_value_change=choose
            >
                <SelectTrigger
                    aria_label=move || t_string!(i18n, models.choose_for_next).to_owned()
                    leading=trigger_leading
                    suffix=trigger_suffix
                    chevron_down=true
                    placeholder=move || match state.selection_status() {
                        ModelSelectionStatus::AgentDefault => {
                            t_string!(i18n, models.use_agent_default).to_owned()
                        }
                        ModelSelectionStatus::Ready => {
                            selected_choice
                                .get()
                                .map_or_else(
                                    || t_string!(i18n, models.use_agent_default).to_owned(),
                                    |choice| choice.name,
                                )
                        }
                        ModelSelectionStatus::Loading => {
                            t_string!(i18n, common.loading).to_owned()
                        }
                        ModelSelectionStatus::DirectoryFailed
                        | ModelSelectionStatus::Unavailable
                        | ModelSelectionStatus::AgentConflict => {
                            t_string!(i18n, models.selection_unavailable_label).to_owned()
                        }
                    }
                />
                <SelectContent header=picker_header footer=picker_footer side=picker_side>
                    <Show when=move || modality_tab.get() == PickerModalityTab::All>
                        <div class="ob-picker-default-wrap" on:mouseenter=move |_| hovered_model.set(None)>
                            <SelectItem
                                id="run-model-v2-agent-default"
                                value=AGENT_DEFAULT_VALUE
                                label=move || t_string!(i18n, models.use_agent_default).to_owned()
                            >
                                <span class="ob-picker-row">
                                    <span class="ob-picker-row-left">
                                        <IconView icon=Icon::Bot size=IconSize::Inline />
                                        <span class="ob-picker-name">{move || t!(i18n, models.use_agent_default)}</span>
                                    </span>
                                </span>
                            </SelectItem>
                        </div>
                    </Show>
                    <For
                        each=move || filtered_choices.get()
                        // Key on explicit unredacted fields (never Debug, because RunModelSelectionV2::Debug is redacted).
                        key=|choice| (
                            choice.source.as_str(),
                            choice.connection_id.clone(),
                            choice.model_id.clone(),
                            choice.selection.as_ref().map(|selection| (
                                selection.expected_connection_revision(),
                                selection.expected_catalog_revision(),
                            )),
                            choice.name.clone(),
                            choice.model.clone(),
                            choice.image_input,
                            choice.free_pool_eligible,
                            choice.unpriced,
                            choice.candidate_unproven,
                            (
                                choice.supported_thinking_efforts.clone(),
                                choice.default_thinking_effort,
                                choice.vendor_brand,
                            ),
                        )
                        children=move |choice| {
                            let value = choice
                                .selection
                                .as_ref()
                                .map_or_else(|| disabled_choice_value(&choice), selection_key);
                            let dom_id = option_dom_id(item_prefix, &choice);
                            let entry_disabled = choice.selection.is_none();
                            let supports = state.supports_explicit;
                            let label = choice.name.clone();
                            let name = choice.name.clone();
                            let is_custom = choice.source == ModelSelectionIntentSource::Custom;
                            let custom_subid = (is_custom && choice.model != choice.name)
                                .then(|| format!("({})", choice.model));
                            let logo_model = choice.model.clone();
                            let logo_name = choice.name.clone();
                            let logo_brand = choice.vendor_brand;
                            let effort_key = choice.model_id.clone();
                            let supported_efforts = choice
                                .supported_thinking_efforts
                                .clone()
                                .filter(|l| !l.is_empty());
                            let has_effort_menu = !entry_disabled && supported_efforts.is_some();
                            let hover_target = supported_efforts
                                .as_ref()
                                .filter(|_| !entry_disabled)
                                .map(|list| HoveredModel {
                                    value: value.clone(),
                                    effort_key: choice.model_id.clone(),
                                    supported_efforts: list.clone(),
                                });
                            let promo_badge = choice.promo_badge.clone();
                            let billing_multiplier = choice.billing_multiplier.clone();
                            let has_free_pool = choice.free_pool_eligible == Some(true);
                            let modality_pill = choice.image_input;
                            let summary_choice = StoredValue::new(choice);
                            let status_tag = move || {
                                let locale = i18n.get_locale();
                                summary_choice.with_value(|c| {
                                    if c.selection.is_none() {
                                        Some(td_string!(locale, models.disabled).to_owned())
                                    } else if c.candidate_unproven {
                                        Some(td_string!(locale, models.bridge_unproven_candidate_badge).to_owned())
                                    } else {
                                        None
                                    }
                                })
                            };
                            view! {
                                <div
                                    class="ob-picker-item-wrap"
                                    on:mouseenter=move |_| {
                                        if let Some(target) = &hover_target {
                                            usage_open.set(false);
                                            hovered_model.set(Some(target.clone()));
                                        } else {
                                            hovered_model.set(None);
                                        }
                                    }
                                >
                                    <SelectItem
                                        id=dom_id
                                        value=value
                                        label=label
                                        disabled=Signal::derive(move || {
                                            entry_disabled
                                                || !supports.get()
                                                || state.status.get() != CatalogStatus::Ready
                                        })
                                    >
                                        <span
                                            class="ob-picker-row"
                                            title=move || summary_choice.with_value(|c| choice_summary(i18n.get_locale(), c))
                                        >
                                            <span class="ob-picker-row-left">
                                                <VendorBrandLogo model=logo_model name=logo_name brand=logo_brand />
                                                <span class="ob-picker-name">{name}</span>
                                                {custom_subid.map(|sub| view! {
                                                    <span class="ob-picker-subid">{sub}</span>
                                                })}
                                            </span>
                                            <span class="ob-picker-row-right">
                                                {supported_efforts.filter(|_| !entry_disabled).map(|list| {
                                                    let ek = effort_key.clone();
                                                    view! {
                                                        {move || {
                                                            let eff = active_thinking_effort(
                                                                effort_control.and_then(|ctrl| ctrl.get_saved(&ek)),
                                                                &list,
                                                            )?;
                                                            Some(view! {
                                                                <span class="ob-picker-effort-tag">
                                                                    {move || thinking_effort_label(eff, i18n.get_locale())}
                                                                </span>
                                                            })
                                                        }}
                                                    }
                                                })}
                                                {modality_pill.map(|is_vision| view! {
                                                    <span class="ob-picker-type-pill">
                                                        {move || if is_vision {
                                                            td_string!(i18n.get_locale(), models.picker_tab_vision)
                                                        } else {
                                                            td_string!(i18n.get_locale(), models.picker_tab_text)
                                                        }}
                                                    </span>
                                                })}
                                                {promo_badge.map(|badge| view! {
                                                    <span class="ob-picker-promo-pill">{badge}</span>
                                                })}
                                                {has_free_pool.then(|| view! {
                                                    <span class="ob-picker-free-pill">{move || t!(i18n, models.gateway_free_pool_eligible_badge)}</span>
                                                })}
                                                {billing_multiplier.map(|mult| view! {
                                                    <span class="ob-picker-mult">{mult}</span>
                                                })}
                                                {move || status_tag().map(|txt| view! {
                                                    <span class="ob-picker-tag">{txt}</span>
                                                })}
                                                {has_effort_menu.then(|| view! {
                                                    <span class="ob-picker-row-chevron" aria-hidden="true">
                                                        <IconView icon=Icon::ChevronRight size=IconSize::Inline />
                                                    </span>
                                                })}
                                            </span>
                                        </span>
                                    </SelectItem>
                                </div>
                            }
                        }
                    />
                    <Show when=move || state.status.get()==CatalogStatus::Loading>
                        <p class="ob-picker-empty" role="status">{move || t!(i18n, common.loading)}</p>
                    </Show>
                    <Show when=move || state.status.get()==CatalogStatus::Failed>
                        <Notice tone=NoticeTone::Error presentation=NoticePresentation::Inline>{move || t!(i18n, models.load_failed)}</Notice>
                    </Show>
                    <Show when=move || state.status.get()==CatalogStatus::Ready && filtered_choices.with(Vec::is_empty)>
                        <p class="ob-picker-empty">{move || t!(i18n, models.none_available)}</p>
                    </Show>
                </SelectContent>
            </Select>
        </div>
    }
    .into_any()
}

/// Stable, bounded, collision-resistant picker option value covering the complete v2 selection
/// tuple.
///
/// Never reverse-parsed by splitting on delimiters; `choose()` maps the bounded token directly
/// back to the raw `RunModelSelectionV2` DTO in `choices`.
pub(crate) fn selection_key(selection: &RunModelSelectionV2) -> String {
    let conn_rev = selection.expected_connection_revision().to_string();
    let cat_rev = selection.expected_catalog_revision().to_string();
    bounded_dom_token(
        "sel",
        MODEL_SELECTION_KEY_DOMAIN,
        &[
            selection.source().as_str(),
            selection.connection_id(),
            &conn_rev,
            &cat_rev,
            selection.model_id(),
        ],
    )
}

/// Unique bounded fallback option value for a disabled catalog row (never collides across models
/// or connections and stays inside the listbox value limit).
fn disabled_choice_value(choice: &CatalogChoice) -> String {
    bounded_dom_token(
        "disabled",
        MODEL_DISABLED_VALUE_DOMAIN,
        &[
            choice.source.as_str(),
            &choice.connection_id,
            &choice.model_id,
        ],
    )
}

/// Deterministic, bounded ASCII DOM `id` derived from `(source, connection_id, model_id)` so
/// arbitrary-length catalog rows never exceed `listbox` 128-byte DOM ID bounds or collide.
fn option_dom_id(prefix: &str, choice: &CatalogChoice) -> String {
    bounded_dom_token(
        prefix,
        MODEL_OPTION_DOM_ID_DOMAIN,
        &[
            choice.source.as_str(),
            &choice.connection_id,
            &choice.model_id,
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmybot_contracts::sdk_gateway_model_catalog::SdkGatewayModelProtocol;

    fn entry() -> CustomModelCatalogEntry {
        CustomModelCatalogEntry {
            source: openmybot_contracts::model_connections::ModelConnectionSource::Custom,
            connection_id: "01991389-7380-7000-8000-000000000004".to_owned(),
            connection_revision: 3,
            model_id: "custom:01991389-7380-7000-8000-000000000004".to_owned(),
            catalog_revision: 7,
            name: "Local".to_owned(),
            protocol: openmybot_contracts::model_connections::CustomModelProtocol::OpenaiResponses,
            model: "model".to_owned(),
            enabled: true,
            image_input: None,
            supported_thinking_efforts: None,
            default_thinking_effort: None,
            vendor_brand: None,
        }
    }

    fn sdk_entry(
        model: &str,
        name: &str,
        image_input: Option<bool>,
        enabled: bool,
    ) -> SdkGatewayModelCatalogEntry {
        let conn = "01991389-7380-7000-8000-000000000099";
        SdkGatewayModelCatalogEntry {
            source: openmybot_contracts::model_connections::ModelConnectionSource::SdkGateway,
            connection_id: conn.to_owned(),
            connection_revision: 2,
            model_id: format!("sdk_gateway:{conn}:{model}"),
            catalog_revision: 1,
            name: name.to_owned(),
            protocol: SdkGatewayModelProtocol::OpenaiChatCompletions,
            model: model.to_owned(),
            image_input,
            enabled,
            free_pool_eligible: None,
            supported_thinking_efforts: None,
            default_thinking_effort: None,
            vendor_brand: None,
        }
    }

    fn choice(entry: &CustomModelCatalogEntry) -> CatalogChoice {
        choice_from_custom(entry)
    }

    #[test]
    fn a_catalog_entry_assembles_the_exact_v2_selection_and_disabled_rows_cannot() {
        let entry = entry();
        let selection = selection_v2(&entry).expect("enabled catalog entry assembles");
        assert_eq!(selection.source(), ModelSelectionIntentSource::Custom);
        assert_eq!(selection.connection_id(), entry.connection_id);
        assert_eq!(selection.expected_connection_revision(), 3);
        assert_eq!(selection.model_id(), entry.model_id);
        assert_eq!(selection.expected_catalog_revision(), 7);

        let mut disabled = entry;
        disabled.enabled = false;
        assert!(selection_v2(&disabled).is_none());
    }

    #[test]
    fn a_broken_catalog_entry_never_produces_a_selection() {
        let mut broken = entry();
        broken.catalog_revision = 0;
        assert!(selection_v2(&broken).is_none());
        let mut broken = entry();
        broken.connection_revision = 0;
        assert!(selection_v2(&broken).is_none());
    }

    #[test]
    fn picker_option_value_selects_the_frozen_catalog_entry() {
        Owner::new().with(|| {
            let composer = ModelComposerV2::new_for_channel(
                Signal::derive(|| true),
                Signal::derive(|| Some(BotId::new("bot"))),
            );
            let entry = entry();
            let expected = selection_v2(&entry).expect("enabled catalog entry assembles");
            composer.install(vec![choice(&entry)]);
            // Use the production option value and selection handler, rather than assigning
            // `selected` directly and bypassing the menu's value contract.
            composer.choose(&selection_key(&expected));
            let frozen = composer
                .freeze_channel()
                .expect("choosing the menu option freezes")
                .expect("choosing the menu option selects a model");
            assert_eq!(frozen, expected);
            let body = super::super::submit::v2_body(
                &openmybot_contracts::ids::RunId::new("run"),
                &openmybot_contracts::ids::BotId::new("bot"),
                "hello",
                &[],
                &frozen,
                None,
            );
            assert_eq!(body.model_selection, expected);
        });
    }

    #[test]
    fn a_remote_assistant_can_never_freeze_a_local_selection() {
        Owner::new().with(|| {
            let composer = ModelComposerV2::new_for_channel(
                Signal::derive(|| false),
                Signal::derive(|| Some(BotId::new("remote"))),
            );
            assert_eq!(composer.freeze_channel(), Ok(None));
            composer.selected.set(selection_v2(&entry()));
            assert_eq!(composer.freeze_channel(), Err(ApiError::Conflict));
        });
    }

    #[test]
    fn freeze_thinking_effort_sends_only_saved_whitelisted_levels() {
        Owner::new().with(|| {
            let effort_control = ThinkingEffortControl::provide();
            let composer = ModelComposerV2::new_for_channel(
                Signal::derive(|| true),
                Signal::derive(|| Some(BotId::new("bot"))),
            );
            let mut e = entry();
            let sel = selection_v2(&e).expect("enabled catalog entry assembles");
            // None -> returns None even if user saved an effort.
            effort_control.set(e.model_id.clone(), ThinkingEffort::High);
            composer.install(vec![choice(&e)]);
            assert_eq!(composer.freeze_thinking_effort(Some(&sel)), None);
            // Some([]) -> returns None.
            e.supported_thinking_efforts = Some(vec![]);
            composer.install(vec![choice(&e)]);
            assert_eq!(composer.freeze_thinking_effort(Some(&sel)), None);
            // Saved outside whitelist -> returns None.
            e.supported_thinking_efforts = Some(vec![ThinkingEffort::Low, ThinkingEffort::Medium]);
            composer.install(vec![choice(&e)]);
            assert_eq!(composer.freeze_thinking_effort(Some(&sel)), None);
            // Saved inside whitelist -> returns Some(saved).
            effort_control.set(e.model_id.clone(), ThinkingEffort::Medium);
            assert_eq!(
                composer.freeze_thinking_effort(Some(&sel)),
                Some(ThinkingEffort::Medium)
            );
        });
    }

    #[test]
    fn a_builtin_assistant_without_a_choice_uses_agent_default() {
        Owner::new().with(|| {
            let composer = ModelComposerV2::new_for_channel(
                Signal::derive(|| true),
                Signal::derive(|| Some(BotId::new("bot"))),
            );
            assert_eq!(composer.freeze_channel(), Ok(None));
        });
    }

    #[test]
    fn the_choice_is_kept_across_sends_until_the_catalog_stops_offering_it_unchanged() {
        Owner::new().with(|| {
            let composer = ModelComposerV2::new_for_channel(
                Signal::derive(|| true),
                Signal::derive(|| Some(BotId::new("bot"))),
            );
            let entry = entry();
            composer.install(vec![choice(&entry)]);
            composer.choose(&selection_key(&selection_v2(&entry).expect("enabled")));
            let chosen = composer.freeze_channel().expect("chosen");
            assert!(chosen.is_some());
            // Every send freezes the same choice; nothing clears it after a send.
            assert_eq!(composer.freeze_channel(), Ok(chosen.clone()));
            // The same entry read again keeps the choice.
            composer.install(vec![choice(&entry)]);
            assert_eq!(composer.freeze_channel(), Ok(chosen));
            assert!(!composer.repick.get_untracked());
            // A new catalog revision is a different selection: it must be chosen again.
            let mut revised = entry;
            revised.catalog_revision = 8;
            composer.install(vec![choice(&revised)]);
            assert_eq!(composer.freeze_channel(), Err(ApiError::Conflict));
            assert!(composer.repick.get_untracked());
            composer.choose(&selection_key(&selection_v2(&revised).expect("enabled")));
            assert_eq!(composer.freeze_channel(), Ok(selection_v2(&revised)));
            assert!(!composer.repick.get_untracked());
        });
    }

    #[test]
    fn multi_model_same_connection_keys_and_dom_ids_never_collide() {
        Owner::new().with(|| {
            let m1 = sdk_entry("openai:gpt-5", "GPT-5", Some(true), true);
            let m2 = sdk_entry("anthropic:claude-4", "Claude 4", Some(false), true);
            let d1 = sdk_entry("openai:disabled-a", "Disabled A", None, false);
            let d2 = sdk_entry("openai:disabled-b", "Disabled B", None, false);

            let c1 = choice_from_sdk_gateway(&m1);
            let c2 = choice_from_sdk_gateway(&m2);
            let cd1 = choice_from_sdk_gateway(&d1);
            let cd2 = choice_from_sdk_gateway(&d2);

            let s1 = c1.selection.as_ref().expect("m1 enabled");
            let s2 = c2.selection.as_ref().expect("m2 enabled");
            assert_ne!(selection_key(s1), selection_key(s2));
            assert_ne!(disabled_choice_value(&cd1), disabled_choice_value(&cd2));
            assert_ne!(
                option_dom_id("run-model-v2", &c1),
                option_dom_id("run-model-v2", &c2)
            );
            assert_ne!(
                option_dom_id("run-model-v2", &cd1),
                option_dom_id("run-model-v2", &cd2)
            );

            let composer = ModelComposerV2::new_for_channel(
                Signal::derive(|| true),
                Signal::derive(|| Some(BotId::new("bot"))),
            );
            composer.install(vec![c1.clone(), c2.clone(), cd1.clone(), cd2]);
            composer.choose(&selection_key(s2));
            assert_eq!(composer.freeze_channel(), Ok(Some(s2.clone())));
            composer.choose(&selection_key(s1));
            assert_eq!(composer.freeze_channel(), Ok(Some(s1.clone())));
            // Disabled value cannot overwrite or become a selection.
            composer.choose(&disabled_choice_value(&cd1));
            assert_eq!(composer.freeze_channel(), Ok(Some(s1.clone())));
        });
    }

    #[test]
    fn image_input_tri_state_omits_claims_when_none_and_marks_sdk_gateway_unpriced() {
        let supported = choice_from_sdk_gateway(&sdk_entry("m-img", "Img", Some(true), true));
        let text_only = choice_from_sdk_gateway(&sdk_entry("m-txt", "Txt", Some(false), true));
        let unknown = choice_from_sdk_gateway(&sdk_entry("m-unk", "Unk", None, true));

        assert_eq!(
            image_input_label(Locale::en, supported.image_input),
            Some("Image input")
        );
        assert_eq!(
            image_input_label(Locale::en, text_only.image_input),
            Some("Text only")
        );
        assert_eq!(image_input_label(Locale::en, unknown.image_input), None);

        let unknown_en = choice_summary(Locale::en, &unknown);
        assert!(unknown_en.contains("Unpriced"));
        assert!(!unknown_en.contains("$0"));
        assert!(!unknown_en.contains("Image input"));
        assert!(!unknown_en.contains("Text only"));

        let unknown_zh = choice_summary(Locale::zh_CN, &unknown);
        assert!(unknown_zh.contains("未标价"));
        assert!(!unknown_zh.contains("支持图像输入"));
        assert!(!unknown_zh.contains("仅文本"));
    }

    #[test]
    fn free_pool_eligible_shows_neutral_label_only_for_some_true_across_all_locales() {
        let mut eligible = sdk_entry("m-free", "Free", None, true);
        eligible.free_pool_eligible = Some(true);
        let mut ineligible = sdk_entry("m-paid", "Paid", None, true);
        ineligible.free_pool_eligible = Some(false);
        let mut unknown = sdk_entry("m-free-tier-name", "Free Tier", None, true);
        unknown.free_pool_eligible = None;

        let c_true = choice_from_sdk_gateway(&eligible);
        let c_false = choice_from_sdk_gateway(&ineligible);
        let c_none = choice_from_sdk_gateway(&unknown);

        for (locale, expected_badge) in [
            (Locale::en, "Free pool"),
            (Locale::zh_CN, "免费池精选"),
            (Locale::ja, "無料プール対象"),
            (Locale::ko, "무료 풀 대상"),
        ] {
            assert_eq!(
                free_pool_eligible_label(locale, Some(true)),
                Some(expected_badge)
            );
            assert_eq!(free_pool_eligible_label(locale, Some(false)), None);
            assert_eq!(free_pool_eligible_label(locale, None), None);

            let s_true = choice_summary(locale, &c_true);
            let s_false = choice_summary(locale, &c_false);
            let s_none = choice_summary(locale, &c_none);
            assert!(s_true.contains(expected_badge), "{locale:?}: {s_true}");
            assert!(
                s_true.contains(td_string!(locale, models.unpriced_badge)),
                "free_pool_eligible must never replace Unpriced badge: {s_true}"
            );
            assert!(!s_false.contains(expected_badge), "{locale:?}: {s_false}");
            assert!(!s_none.contains(expected_badge), "{locale:?}: {s_none}");
        }
    }

    #[test]
    fn channel_v2_composer_allows_agent_default_and_never_silently_downgrades_on_repick() {
        Owner::new().with(|| {
            let supports = RwSignal::new(true);
            let agent = RwSignal::new(Some(BotId::new("builtin")));
            let composer = ModelComposerV2::new_for_channel(
                Signal::derive(move || supports.get()),
                Signal::derive(move || agent.get()),
            );
            let sdk = sdk_entry("gpt-5", "GPT-5", Some(true), true);
            composer.install(vec![choice_from_sdk_gateway(&sdk)]);

            // Initially Agent default -> Ok(None) (sends legacy v1 body with model_selection: None).
            assert_eq!(
                composer.selection_status(),
                ModelSelectionStatus::AgentDefault
            );
            assert_eq!(composer.freeze_channel(), Ok(None));

            // Select SDK gateway model -> Ok(Some(v2)).
            let expected = selection_v2_sdk_gateway(&sdk).expect("enabled");
            composer.choose(&selection_key(&expected));
            assert_eq!(composer.selection_status(), ModelSelectionStatus::Ready);
            assert_eq!(composer.freeze_channel(), Ok(Some(expected.clone())));

            // Agent drift -> AgentConflict.
            agent.set(Some(BotId::new("other")));
            assert_eq!(
                composer.selection_status(),
                ModelSelectionStatus::AgentConflict
            );
            assert_eq!(composer.freeze_channel(), Err(ApiError::Conflict));
            agent.set(Some(BotId::new("builtin")));
            assert_eq!(composer.selection_status(), ModelSelectionStatus::Ready);

            // Catalog drops/changes chosen entry -> repick blocks send instead of silent downgrade!
            let mut revised = sdk;
            revised.catalog_revision = 2;
            composer.install(vec![choice_from_sdk_gateway(&revised)]);
            assert_eq!(
                composer.selection_status(),
                ModelSelectionStatus::Unavailable
            );
            assert_eq!(composer.freeze_channel(), Err(ApiError::Conflict));

            // Explicit pick of "agent-default" clears repick and permits Agent default again.
            composer.choose(AGENT_DEFAULT_VALUE);
            assert_eq!(
                composer.selection_status(),
                ModelSelectionStatus::AgentDefault
            );
            assert_eq!(composer.freeze_channel(), Ok(None));
        });
    }

    fn bridge_entry(
        model: &str,
        name: &str,
        image_input: Option<bool>,
        retired: bool,
        enabled: bool,
    ) -> AccountBridgeModelCatalogEntry {
        let conn = "01991389-7380-7000-8000-000000000077";
        AccountBridgeModelCatalogEntry {
            source: openmybot_contracts::model_connections::ModelConnectionSource::AccountBridge,
            connection_id: conn.to_owned(),
            connection_revision: 4,
            connector: openmybot_contracts::account_bridge::AccountBridgeConnector::Openai,
            model_id: format!("account_bridge:{conn}:{model}"),
            catalog_revision: 2,
            name: name.to_owned(),
            model: model.to_owned(),
            image_input,
            retired,
            enabled,
            supported_thinking_efforts: None,
            default_thinking_effort: None,
            vendor_brand: None,
        }
    }

    #[test]
    fn account_bridge_catalog_choices_freeze_v2_selection_and_omit_unknown_image_claims() {
        Owner::new().with(|| {
            let active_a = bridge_entry("gpt-5", "GPT-5", None, false, true);
            let active_b = bridge_entry("o3-pro", "o3 Pro", Some(true), false, true);
            let retired = bridge_entry("old-model", "Old Model", None, true, false);
            let disabled = bridge_entry("paused-model", "Paused Model", Some(false), false, false);

            let ca = choice_from_account_bridge(&active_a);
            let cb = choice_from_account_bridge(&active_b);
            let cr = choice_from_account_bridge(&retired);
            let cd = choice_from_account_bridge(&disabled);

            let sa = ca.selection.clone().expect("active_a enabled");
            let sb = cb.selection.clone().expect("active_b enabled");
            assert_eq!(sa.source(), ModelSelectionIntentSource::AccountBridge);
            assert_eq!(sa.expected_connection_revision(), 4);
            assert_eq!(sa.expected_catalog_revision(), 2);
            assert!(cr.selection.is_none());
            assert!(cd.selection.is_none());

            // Multi-model same-connection keys & DOM IDs never collide across enabled or disabled.
            assert_ne!(selection_key(&sa), selection_key(&sb));
            assert_ne!(disabled_choice_value(&cr), disabled_choice_value(&cd));
            assert_ne!(
                option_dom_id("run-model-v2", &ca),
                option_dom_id("run-model-v2", &cb)
            );
            assert_ne!(
                option_dom_id("run-model-v2", &cr),
                option_dom_id("run-model-v2", &cd)
            );

            // Unpriced badge shown; None image_input makes zero positive/negative claim.
            let summary_en = choice_summary(Locale::en, &ca);
            assert!(summary_en.contains("Third-party accounts"), "{summary_en}");
            assert!(summary_en.contains("Unpriced"), "{summary_en}");
            assert!(!summary_en.contains("Image input"), "{summary_en}");
            assert!(!summary_en.contains("Text only"), "{summary_en}");
            let summary_zh = choice_summary(Locale::zh_CN, &ca);
            assert!(summary_zh.contains("第三方账号"), "{summary_zh}");
            assert!(summary_zh.contains("未标价"), "{summary_zh}");
            assert!(!summary_zh.contains("支持图像输入"), "{summary_zh}");
            assert!(!summary_zh.contains("仅文本"), "{summary_zh}");

            let composer = ModelComposerV2::new_for_channel(
                Signal::derive(|| true),
                Signal::derive(|| Some(BotId::new("bot"))),
            );
            composer.install(vec![ca, cb, cr.clone(), cd]);
            composer.choose(&selection_key(&sa));
            assert_eq!(composer.freeze_channel(), Ok(Some(sa.clone())));
            composer.choose(&disabled_choice_value(&cr));
            assert_eq!(composer.freeze_channel(), Ok(Some(sa)));
        });
    }

    #[test]
    fn blocked_account_bridge_never_fetches_while_unproven_candidate_is_badged_across_locales() {
        use crate::runtime_capabilities::allow_catalog_in_picker;
        use openmybot_contracts::runtime_capabilities::{
            RuntimeCapabilityEntry, RuntimeCapabilityId, RuntimeCapabilityReasonCode,
        };

        for reason in [
            RuntimeCapabilityReasonCode::AccountBridgeSourceBlocked,
            RuntimeCapabilityReasonCode::PlatformUnimplemented,
            RuntimeCapabilityReasonCode::IndependentApiMissing,
            RuntimeCapabilityReasonCode::ReleaseDependencyMissing,
            RuntimeCapabilityReasonCode::ModelKeyMissing,
        ] {
            let entry = RuntimeCapabilityEntry::try_new(
                RuntimeCapabilityId::ModelAccountBridge,
                reason.state(),
                reason,
            )
            .expect("valid entry");
            assert!(
                !allow_catalog_in_picker(Some(entry), true),
                "{reason:?} must never fetch catalog in picker"
            );
        }

        let unproven = RuntimeCapabilityEntry::try_new(
            RuntimeCapabilityId::ModelAccountBridge,
            RuntimeCapabilityReasonCode::AccountBridgeSourceUnproven.state(),
            RuntimeCapabilityReasonCode::AccountBridgeSourceUnproven,
        )
        .expect("unproven entry");
        assert!(allow_catalog_in_picker(Some(unproven), true));
        assert!(!allow_catalog_in_picker(Some(unproven), false));

        let candidate = choice_from_account_bridge_with_status(
            &bridge_entry("gpt-5", "GPT-5", None, false, true),
            true,
        );
        for (locale, expected_badge) in [
            (Locale::en, "Unproven candidate"),
            (Locale::zh_CN, "待验候选"),
            (Locale::ja, "未検証候補"),
            (Locale::ko, "미검증 후보"),
        ] {
            let summary = choice_summary(locale, &candidate);
            assert!(summary.contains(expected_badge), "{locale:?}: {summary}");
        }

        let ready = RuntimeCapabilityEntry::try_new(
            RuntimeCapabilityId::ModelAccountBridge,
            RuntimeCapabilityReasonCode::CurrentChecksAvailable.state(),
            RuntimeCapabilityReasonCode::CurrentChecksAvailable,
        )
        .expect("ready entry");
        assert!(allow_catalog_in_picker(Some(ready), true));
        assert!(!allow_catalog_in_picker(Some(ready), false));
    }

    #[test]
    fn bounded_picker_tokens_handle_uuid_512b_and_full_89_bridge_catalog_without_overflow() {
        use std::collections::HashSet;

        use crate::dom_id::tests::{assert_valid_dom_id, assert_valid_listbox_value};

        Owner::new().with(|| {
            // 1. Real 36B UUID SDK Gateway model (`sdk_gateway:<36B uuid>:<36B uuid>` = 85B).
            let uuid_model = "13f7776c-0af9-4083-8958-2d18f584f633";
            let sdk_uuid = sdk_entry(uuid_model, "智谱GLM-5.2", Some(false), true);
            let sdk_uuid_choice = choice_from_sdk_gateway(&sdk_uuid);

            // 2. Contract-max 512-byte model_id (previously panicked listbox value & id caps).
            let conn = "01991389-7380-7000-8000-000000000099";
            let long_model_suffix = "m".repeat(512 - format!("sdk_gateway:{conn}:").len());
            let sdk_max = sdk_entry(&long_model_suffix, "Max 512B Model", Some(true), true);
            assert_eq!(sdk_max.model_id.len(), 512);
            let sdk_max_choice = choice_from_sdk_gateway(&sdk_max);

            // 3. Duplicate display names across distinct sources/connections + disabled row.
            let custom_dup = choice(&entry());
            let sdk_dup = choice_from_sdk_gateway(&sdk_entry(
                "local-dup-model",
                "Local",
                None,
                true,
            ));
            let long_disabled_suffix = "d".repeat(512 - format!("sdk_gateway:{conn}:").len());
            let sdk_disabled_512 = choice_from_sdk_gateway(&sdk_entry(
                &long_disabled_suffix,
                "Disabled Max 512B",
                None,
                false,
            ));

            // 4. Full 89-model Account Bridge catalog (with long realistic model identifiers).
            let mut choices = vec![
                custom_dup,
                sdk_uuid_choice.clone(),
                sdk_max_choice.clone(),
                sdk_dup,
                sdk_disabled_512,
            ];
            for idx in 0..89 {
                let model = format!(
                    "antigravity/claude-opus-4-5-20251101-thinking-variant-{idx:02}-extended-context"
                );
                let row = bridge_entry(
                    &model,
                    &format!("Bridge Model {idx}"),
                    Some(idx % 2 == 0),
                    false,
                    true,
                );
                choices.push(choice_from_account_bridge(&row));
            }

            let mut seen_run_ids = HashSet::new();
            let mut seen_bot_ids = HashSet::new();
            let mut seen_values = HashSet::new();
            for choice in &choices {
                let run_dom_id = option_dom_id("run-model-v2", choice);
                let bot_dom_id = option_dom_id("bot-model", choice);
                assert_valid_dom_id(&run_dom_id);
                assert_valid_dom_id(&bot_dom_id);
                assert!(seen_run_ids.insert(run_dom_id));
                assert!(seen_bot_ids.insert(bot_dom_id));

                let value = choice
                    .selection
                    .as_ref()
                    .map_or_else(|| disabled_choice_value(choice), selection_key);
                assert_valid_listbox_value(&value);
                assert_ne!(value, AGENT_DEFAULT_VALUE);
                assert!(seen_values.insert(value));
            }

            // Selecting via bounded hashed key freezes the exact original un-hashed DTO.
            let composer = ModelComposerV2::new_for_channel(
                Signal::derive(|| true),
                Signal::derive(|| Some(BotId::new("bot"))),
            );
            composer.install(choices);

            let expected_uuid = sdk_uuid_choice.selection.clone().expect("enabled uuid");
            composer.choose(&selection_key(&expected_uuid));
            assert_eq!(composer.freeze_channel(), Ok(Some(expected_uuid)));

            let expected_512 = sdk_max_choice.selection.clone().expect("enabled 512B");
            composer.choose(&selection_key(&expected_512));
            let frozen_512 = composer
                .freeze_channel()
                .expect("512B selection freezes")
                .expect("512B selection present");
            assert_eq!(frozen_512, expected_512);
            assert_eq!(frozen_512.model_id().len(), 512);
        });
    }

    #[test]
    fn picker_catalog_flags_unifies_sdk_gateway_with_picker_v2_enabled() {
        use openmybot_contracts::runtime_capabilities::{
            RuntimeCapabilityEntry, RuntimeCapabilityId, RuntimeCapabilityReasonCode,
        };

        let sdk_ready = RuntimeCapabilityEntry::try_new(
            RuntimeCapabilityId::ModelSdkGateway,
            RuntimeCapabilityReasonCode::CurrentChecksAvailable.state(),
            RuntimeCapabilityReasonCode::CurrentChecksAvailable,
        )
        .expect("sdk ready");
        let sdk_unproven = RuntimeCapabilityEntry::try_new(
            RuntimeCapabilityId::ModelSdkGateway,
            RuntimeCapabilityReasonCode::ProviderUnproven.state(),
            RuntimeCapabilityReasonCode::ProviderUnproven,
        )
        .expect("sdk unproven");
        let bridge_unproven = RuntimeCapabilityEntry::try_new(
            RuntimeCapabilityId::ModelAccountBridge,
            RuntimeCapabilityReasonCode::AccountBridgeSourceUnproven.state(),
            RuntimeCapabilityReasonCode::AccountBridgeSourceUnproven,
        )
        .expect("bridge unproven");

        // When picker_v2_enabled is true (including via AccountBridgeSourceUnproven fallback),
        // SDK Gateway follows the same picker_v2_enabled gate.
        assert_eq!(
            picker_catalog_flags(true, Some(sdk_ready), Some(bridge_unproven)),
            (true, true, true)
        );
        assert_eq!(
            picker_catalog_flags(true, Some(sdk_unproven), Some(bridge_unproven)),
            (true, true, true)
        );
        assert_eq!(
            picker_catalog_flags(false, Some(sdk_ready), Some(bridge_unproven)),
            (false, false, true)
        );
    }

    #[test]
    fn v2_hydration_loading_freeze_guard_and_rebind_semantics() {
        Owner::new().with(|| {
            let entry = entry();
            let expected = selection_v2(&entry).expect("enabled");
            let supports = RwSignal::new(true);
            let agent = RwSignal::new(Some(BotId::new("builtin-a")));
            let composer = ModelComposerV2::new_for_channel(
                Signal::derive(move || supports.get()),
                Signal::derive(move || agent.get()),
            );

            // Pending hydration blocks built-in sends while Loading, but not remote-only channels.
            composer.pending_hydration.set(true);
            assert_eq!(composer.selection_status(), ModelSelectionStatus::Loading);
            assert_eq!(composer.freeze_channel(), Err(ApiError::Conflict));
            composer.status.set(CatalogStatus::Failed);
            assert_eq!(
                composer.selection_status(),
                ModelSelectionStatus::DirectoryFailed
            );
            supports.set(false);
            assert_eq!(
                composer.selection_status(),
                ModelSelectionStatus::AgentDefault
            );
            assert_eq!(composer.freeze_channel(), Ok(None));

            // Exact V2 preference hydrates to live entry revision.
            supports.set(true);
            composer.install(vec![choice(&entry)]);
            composer.hydrate_from_preference(Some(PreferredModel::V2 {
                source: expected.source(),
                connection_id: expected.connection_id().to_owned(),
                model_id: expected.model_id().to_owned(),
            }));
            assert_eq!(composer.freeze_channel(), Ok(Some(expected.clone())));

            // freeze_channel() refuses while catalog is Loading (prevents stale send on refresh).
            composer.status.set(CatalogStatus::Loading);
            assert_eq!(composer.freeze_channel(), Err(ApiError::Conflict));
            composer.status.set(CatalogStatus::Ready);

            // Smooth rebind on explicit local built-in switch works even from a transient remote
            // state; unconfirmed drift still fails.
            agent.set(Some(BotId::new("builtin-b")));
            assert_eq!(composer.freeze_channel(), Err(ApiError::Conflict));
            supports.set(false);
            composer.rebind_local_agent(Some(BotId::new("builtin-b")));
            assert_eq!(composer.freeze_channel(), Err(ApiError::Conflict));
            supports.set(true);
            assert_eq!(composer.freeze_channel(), Ok(Some(expected)));

            // Missing V2 preference sets repick = true rather than falling back to AgentDefault.
            let missing = ModelComposerV2::new_for_channel(
                Signal::derive(|| true),
                Signal::derive(|| Some(BotId::new("builtin-a"))),
            );
            missing.pending_hydration.set(true);
            missing.install(vec![choice(&entry)]);
            missing.hydrate_from_preference(Some(PreferredModel::V2 {
                source: ModelSelectionIntentSource::SdkGateway,
                connection_id: "01234567-89ab-4def-8123-456789abcdef".to_owned(),
                model_id: "sdk_gateway:01234567-89ab-4def-8123-456789abcdef:missing".to_owned(),
            }));
            assert!(missing.repick.get_untracked());
            assert_eq!(
                missing.selection_status(),
                ModelSelectionStatus::Unavailable
            );
            assert_eq!(missing.freeze_channel(), Err(ApiError::Conflict));

            // V1 Custom preference also hydrates cleanly against v2 catalog.
            let v1_match = ModelComposerV2::new_for_channel(
                Signal::derive(|| true),
                Signal::derive(|| Some(BotId::new("builtin-a"))),
            );
            v1_match.pending_hydration.set(true);
            v1_match.install(vec![choice(&entry)]);
            v1_match.hydrate_from_preference(Some(PreferredModel::V1 {
                connection_id: entry.connection_id.clone(),
            }));
            assert_eq!(v1_match.freeze_channel(), Ok(selection_v2(&entry)));
        });
    }

    #[test]
    fn choice_from_custom_preserves_tri_state_image_input() {
        for image_input in [Some(true), Some(false), None] {
            let mut e = entry();
            e.image_input = image_input;
            assert_eq!(choice_from_custom(&e).image_input, image_input);
        }
    }
}
