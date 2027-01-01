//! Shared custom-model inventory and explicit per-composer selection.

use leptos::prelude::*;
use openmybot_contracts::ids::BotId;
use openmybot_contracts::model_connections::{
    ModelConnection, ModelConnectionSource, RunModelSelection,
};

use super::model_preference::{ThinkingEffort, ThinkingEffortControl, thinking_effort_label};
use super::status::SlotNotice;
use crate::api::ApiError;
#[cfg(target_arch = "wasm32")]
use crate::api::model_connections;
use crate::features::settings::models::ModelActions;
use crate::i18n::{Locale, t, t_string, use_i18n};
use crate::icons::Icon;
use crate::primitives::{
    IconSize, IconView, Notice, NoticePresentation, NoticeTone, Select, SelectContent, SelectItem,
    SelectTrigger, VendorBrandLogo,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DirectoryStatus {
    Idle,
    Loading,
    Ready,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ModelSelectionStatus {
    AgentDefault,
    Ready,
    Loading,
    DirectoryFailed,
    Unavailable,
    AgentConflict,
}

#[derive(Clone, Copy)]
pub(crate) struct ModelDirectory {
    pub(crate) rows: RwSignal<Vec<ModelConnection>>,
    pub(crate) status: RwSignal<DirectoryStatus>,
    request_epoch: RwSignal<u64>,
}

impl ModelDirectory {
    pub(crate) fn new(actions: ModelActions) -> Self {
        let directory = Self {
            rows: RwSignal::new(Vec::new()),
            status: RwSignal::new(DirectoryStatus::Idle),
            request_epoch: RwSignal::new(0),
        };
        Effect::new(move |_| {
            if actions.revision.get() > 0 {
                directory.reload();
            }
        });
        directory
    }

    pub(crate) fn reload(self) {
        let Some(epoch) = self.request_epoch.get_untracked().checked_add(1) else {
            self.status.set(DirectoryStatus::Failed);
            return;
        };
        self.request_epoch.set(epoch);
        self.status.set(DirectoryStatus::Loading);
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local(async move {
            let result = model_connections::list_all().await;
            self.complete(epoch, result);
        });
        #[cfg(not(target_arch = "wasm32"))]
        self.complete(epoch, Err(ApiError::Unavailable));
    }

    fn complete(self, epoch: u64, result: Result<Vec<ModelConnection>, ApiError>) -> bool {
        if self.request_epoch.try_get_untracked() != Some(epoch) {
            return false;
        }
        match result {
            Ok(rows) => {
                _ = self.rows.try_set(rows);
                _ = self.status.try_set(DirectoryStatus::Ready);
            }
            Err(_) => {
                _ = self.status.try_set(DirectoryStatus::Failed);
            }
        }
        true
    }

    pub(crate) fn current(
        self,
        selection: &RunModelSelection,
    ) -> Result<ModelConnection, ApiError> {
        validate_ready_selection(
            self.status.get_untracked(),
            &self.rows.get_untracked(),
            selection,
        )
    }
}

fn validate_ready_selection(
    status: DirectoryStatus,
    rows: &[ModelConnection],
    selection: &RunModelSelection,
) -> Result<ModelConnection, ApiError> {
    if !selection.is_valid() {
        return Err(ApiError::InvalidResponse);
    }
    if status != DirectoryStatus::Ready {
        return Err(ApiError::Conflict);
    }
    rows.iter()
        .find(|row| {
            row.id == selection.connection_id
                && row.revision == selection.expected_revision
                && row.enabled
                && row.has_credential
        })
        .cloned()
        .ok_or(ApiError::Conflict)
}

#[allow(clippy::too_many_arguments)]
fn classify_selection_with_hydration(
    directory_status: DirectoryStatus,
    rows: &[ModelConnection],
    selection: Option<&RunModelSelection>,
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
            if directory_status == DirectoryStatus::Failed {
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
    match directory_status {
        DirectoryStatus::Idle | DirectoryStatus::Loading => ModelSelectionStatus::Loading,
        DirectoryStatus::Failed => ModelSelectionStatus::DirectoryFailed,
        DirectoryStatus::Ready => {
            if selection.is_valid()
                && rows.iter().any(|row| {
                    row.id == selection.connection_id
                        && row.revision == selection.expected_revision
                        && row.enabled
                        && row.has_credential
                })
            {
                ModelSelectionStatus::Ready
            } else {
                ModelSelectionStatus::Unavailable
            }
        }
    }
}

fn can_choose_explicit(status: DirectoryStatus, supports_explicit: bool) -> bool {
    status == DirectoryStatus::Ready && supports_explicit
}

#[derive(Clone, Copy)]
pub(crate) struct ModelComposer {
    pub(crate) selected: RwSignal<Option<RunModelSelection>>,
    /// True when a persisted preference could not be matched to a live usable connection.
    pub(crate) repick: RwSignal<bool>,
    /// True while a stored preference is waiting for capabilities + directory hydration.
    pub(crate) pending_hydration: RwSignal<bool>,
    /// True once initial hydration or barrier/handoff restore has completed.
    pub(crate) hydrated: RwSignal<bool>,
    pub(crate) open: RwSignal<bool>,
    pub(crate) supports_explicit: Signal<bool>,
    agent: Signal<Option<BotId>>,
    selected_agent: RwSignal<Option<BotId>>,
    directory: ModelDirectory,
}

impl ModelComposer {
    pub(crate) fn new(supports_explicit: Signal<bool>, agent: Signal<Option<BotId>>) -> Self {
        let has_stored = use_context::<super::model_preference::ModelPreferenceControl>()
            .is_some_and(super::model_preference::ModelPreferenceControl::has_stored_preference);
        Self {
            selected: RwSignal::new(None),
            repick: RwSignal::new(false),
            pending_hydration: RwSignal::new(has_stored),
            hydrated: RwSignal::new(false),
            open: RwSignal::new(false),
            supports_explicit,
            agent,
            selected_agent: RwSignal::new(None),
            directory: expect_context::<ModelDirectory>(),
        }
    }

    pub(crate) fn freeze(self) -> Result<Option<RunModelSelection>, ApiError> {
        let selection = self.selected.get_untracked();
        let supports_explicit = self.supports_explicit.get_untracked();
        if selection.is_some() && !supports_explicit {
            return Err(ApiError::Conflict);
        }
        if supports_explicit
            && (self.repick.get_untracked() || self.pending_hydration.get_untracked())
        {
            return Err(ApiError::Conflict);
        }
        if selection.is_some() && self.selected_agent.get_untracked() != self.agent.get_untracked()
        {
            return Err(ApiError::Conflict);
        }
        if let Some(value) = &selection {
            self.directory.current(value)?;
        }
        Ok(selection)
    }

    pub(crate) fn freeze_thinking_effort(
        self,
        selection: Option<&RunModelSelection>,
    ) -> Option<ThinkingEffort> {
        let sel = selection?;
        let effort_control = use_context::<ThinkingEffortControl>()?;
        self.directory.rows.with_untracked(|rows| {
            let row = rows.iter().find(|r| r.id == sel.connection_id)?;
            let list = row
                .supported_thinking_efforts
                .as_deref()
                .filter(|l| !l.is_empty())?;
            let key = effort_key_for_row(row.source, &row.id, &row.model);
            effort_control
                .get_saved_untracked(&key)
                .filter(|effort| list.contains(effort))
        })
    }

    pub(crate) fn selection_status(self) -> ModelSelectionStatus {
        let selection = self.selected.get();
        let repick = self.repick.get();
        let pending_hydration = self.pending_hydration.get();
        let directory_status = self.directory.status.get();
        let supports_explicit = self.supports_explicit.get();
        let selected_agent = self.selected_agent.get();
        let current_agent = self.agent.get();
        self.directory.rows.with(|rows| {
            classify_selection_with_hydration(
                directory_status,
                rows,
                selection.as_ref(),
                repick,
                pending_hydration,
                supports_explicit,
                selected_agent.as_ref(),
                current_agent.as_ref(),
            )
        })
    }

    fn selection_status_untracked(self) -> ModelSelectionStatus {
        let selection = self.selected.get_untracked();
        let repick = self.repick.get_untracked();
        let pending_hydration = self.pending_hydration.get_untracked();
        let directory_status = self.directory.status.get_untracked();
        let supports_explicit = self.supports_explicit.get_untracked();
        let selected_agent = self.selected_agent.get_untracked();
        let current_agent = self.agent.get_untracked();
        self.directory.rows.with_untracked(|rows| {
            classify_selection_with_hydration(
                directory_status,
                rows,
                selection.as_ref(),
                repick,
                pending_hydration,
                supports_explicit,
                selected_agent.as_ref(),
                current_agent.as_ref(),
            )
        })
    }

    pub(crate) fn restore_selection(
        self,
        selection: Option<RunModelSelection>,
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
    /// assistant (leaves underlying `freeze()`/`classify_selection_with_hydration()` drift guards intact).
    pub(crate) fn rebind_local_agent(self, new_agent: Option<BotId>) {
        if self.selected.get_untracked().is_some() {
            self.selected_agent.set(new_agent);
        }
    }

    /// Hydrate once from a principal-scoped stored preference against a `Ready` v1 directory.
    /// Any non-matching, disabled, credential-less, or non-Custom entry triggers `repick = true`
    /// rather than silently falling back to `AgentDefault`.
    pub(crate) fn hydrate_from_preference(
        self,
        pref: Option<super::model_preference::PreferredModel>,
    ) {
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
        let target_connection_id = match pref {
            super::model_preference::PreferredModel::V1 { connection_id } => Some(connection_id),
            super::model_preference::PreferredModel::V2 {
                source:
                    openmybot_contracts::versioned_model_selection::ModelSelectionIntentSource::Custom,
                connection_id,
                ..
            } => Some(connection_id),
            super::model_preference::PreferredModel::V2 { .. } => None,
        };
        let matched = target_connection_id.and_then(|conn_id| {
            self.directory.rows.with_untracked(|rows| {
                rows.iter()
                    .find(|row| row.id == conn_id && row.enabled && row.has_credential)
                    .map(|row| RunModelSelection {
                        connection_id: row.id.clone(),
                        expected_revision: row.revision,
                    })
            })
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

    pub(crate) fn clear(self) {
        self.selected.set(None);
        self.selected_agent.set(None);
        self.repick.set(false);
        self.pending_hydration.set(false);
        self.open.set(false);
    }

    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(crate) fn directory_reload(self) {
        self.directory.reload();
    }

    /// What the composer's status slot says about the model choice (UI spec v5.2 §7.1, §7.3).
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
        if self.directory.status.get() == DirectoryStatus::Ready
            && !self
                .directory
                .rows
                .with(|rows| rows.iter().any(|row| row.enabled && row.has_credential))
        {
            notices.push(
                SlotNotice::new(
                    NoticeTone::Status,
                    t_string!(i18n, models.custom_setup_note),
                )
                .with_link(
                    "/settings/models",
                    t_string!(i18n, models.custom_setup_action),
                ),
            );
        }
        notices
    }
}

#[component]
pub(crate) fn ModelPicker(state: ModelComposer, disabled: Signal<bool>) -> impl IntoView {
    let i18n = use_i18n();
    if state.directory.status.get_untracked() == DirectoryStatus::Idle {
        state.directory.reload();
    }
    let caps = use_context::<crate::runtime_capabilities::RuntimeCapabilitiesDirectory>();
    let pref_control = use_context::<super::model_preference::ModelPreferenceControl>();
    // Hydrate once only after capabilities have settled, the principal is resolved, and this
    // v1 directory is `Ready` (failed loads leave `hydrated == false` so retries can hydrate).
    Effect::new(move |_| {
        let caps_settled = caps.is_none_or(|c| {
            !matches!(
                c.status.get(),
                crate::runtime_capabilities::RuntimeCapabilitiesStatus::Idle
                    | crate::runtime_capabilities::RuntimeCapabilitiesStatus::Loading
            )
        });
        let principal_ready = pref_control
            .is_some_and(super::model_preference::ModelPreferenceControl::principal_ready);
        let principal_error = pref_control
            .is_some_and(super::model_preference::ModelPreferenceControl::principal_error);
        if state.hydrated.get()
            || state.selected.get().is_some()
            || state.repick.get()
            || !caps_settled
            || !state.supports_explicit.get()
            || state.directory.status.get() != DirectoryStatus::Ready
        {
            return;
        }
        if let Some(pref_control) = pref_control {
            if caps.is_some_and(
                crate::runtime_capabilities::RuntimeCapabilitiesDirectory::picker_v2_enabled,
            ) {
                return;
            }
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
    let rows = Signal::derive(move || state.directory.rows.get());
    let selection_status = Signal::derive(move || state.selection_status());
    let picker_value = RwSignal::new(displayed_selection_key(
        state.selection_status_untracked(),
        state.selected.get_untracked().as_ref(),
    ));
    Effect::new(move |_| {
        let status = selection_status.get();
        let selection = state.selected.get();
        if disabled.get()
            || (selection.is_some()
                && !matches!(
                    status,
                    ModelSelectionStatus::Ready | ModelSelectionStatus::Loading
                ))
        {
            state.open.set(false);
        }
        picker_value.set(displayed_selection_key(status, selection.as_ref()));
    });
    let choose = UnsyncCallback::new(move |value: Option<String>| {
        if disabled.get_untracked() {
            return;
        }
        let Some(value) = value else {
            return;
        };
        if value == "agent-default" {
            picker_value.set(Some("agent-default".to_owned()));
            state.clear();
            state.mark_hydrated();
            if let Some(pref_control) = pref_control {
                pref_control.clear_stored();
            }
            return;
        }
        if !can_choose_explicit(
            state.directory.status.get_untracked(),
            state.supports_explicit.get_untracked(),
        ) {
            picker_value.set(displayed_selection_key(
                state.selection_status_untracked(),
                state.selected.get_untracked().as_ref(),
            ));
            return;
        }
        let selected = state
            .directory
            .rows
            .get_untracked()
            .into_iter()
            .find_map(|row| {
                let selection = RunModelSelection {
                    connection_id: row.id.clone(),
                    expected_revision: row.revision,
                };
                (row.enabled
                    && row.has_credential
                    && selection_key(Some(&selection)).as_deref() == Some(value.as_str()))
                .then_some(selection)
            });
        if let Some(selected) = selected {
            if let Some(pref_control) = pref_control {
                pref_control.save_v1(&selected.connection_id);
            }
            state.selected.set(Some(selected));
            state.selected_agent.set(state.agent.get_untracked());
            state.repick.set(false);
            state.mark_hydrated();
        } else {
            picker_value.set(displayed_selection_key(
                state.selection_status_untracked(),
                state.selected.get_untracked().as_ref(),
            ));
        }
    });
    // D7: 1:1 Stitch v2-model-picker parity on v1 picker too.
    #[derive(Clone, PartialEq, Eq)]
    struct HoveredV1 {
        value: String,
        effort_key: String,
        supported_efforts: Vec<ThinkingEffort>,
    }
    let effort_control = use_context::<ThinkingEffortControl>();
    let modality_tab = RwSignal::new(0_u8); // 0=All, 1=Vision, 2=Text
    let hovered_model = RwSignal::new(None::<HoveredV1>);
    Effect::new(move |_| {
        if !state.open.get() {
            hovered_model.set(None);
        }
    });
    let selected_row = Memo::new(move |_| {
        if selection_status.get() != ModelSelectionStatus::Ready {
            return None;
        }
        let selected_id = state.selected.get()?.connection_id;
        state
            .directory
            .rows
            .with(|list| list.iter().find(|r| r.id == selected_id).cloned())
    });
    let filtered_rows = Memo::new(move |_| {
        let mod_filter = modality_tab.get();
        rows.get()
            .into_iter()
            .filter(|row| match mod_filter {
                1 => row.image_input == Some(true),
                2 => row.image_input == Some(false),
                _ => true,
            })
            .collect::<Vec<_>>()
    });
    let on_refresh = UnsyncCallback::new(move |()| state.directory_reload());
    let on_modality = UnsyncCallback::new(move |next: u8| modality_tab.set(next));
    let on_manage_models = UnsyncCallback::new(move |()| state.open.set(false));
    let picker_header = view! {
        <div class="ob-picker-header-stack">
            {super::model_preference::render_picker_header_bar(i18n, on_refresh)}
            {super::model_preference::render_picker_modality_bar(i18n, modality_tab.into(), on_modality)}
        </div>
    }
    .into_any();
    let picker_side = view! {
        <Show when=move || hovered_model.get().is_some()>
            {move || {
                let target = hovered_model.get()?;
                if target.supported_efforts.is_empty() {
                    return None;
                }
                let current_effort = super::model_preference::active_thinking_effort(
                    effort_control.and_then(|ctrl| ctrl.get_saved(&target.effort_key)),
                    &target.supported_efforts,
                );
                let effort_key = target.effort_key.clone();
                let pick_val = target.value.clone();
                let on_select = UnsyncCallback::new(move |level: ThinkingEffort| {
                    if let Some(ctrl) = effort_control {
                        ctrl.set(effort_key.clone(), level);
                    }
                    choose.run(Some(pick_val.clone()));
                    hovered_model.set(None);
                    state.open.set(false);
                });
                Some(super::model_preference::render_thinking_effort_flyout(
                    i18n,
                    target.supported_efforts,
                    current_effort,
                    on_select,
                ))
            }}
        </Show>
    }
    .into_any();
    let picker_footer = view! {
        <div class="ob-picker-footer-wrap">
            {super::model_preference::render_picker_footer_link(i18n, on_manage_models)}
        </div>
    }
    .into_any();
    let trigger_leading = view! {
        {move || match selected_row.get() {
            Some(row) => view! { <VendorBrandLogo model=row.model name=row.name brand=row.vendor_brand /> }.into_any(),
            None => view! { <IconView icon=Icon::Bot size=IconSize::Inline /> }.into_any(),
        }}
    }
    .into_any();
    let trigger_suffix = view! {
        {move || {
            let row = selected_row.get()?;
            let supported = row.supported_thinking_efforts.filter(|l| !l.is_empty())?;
            let key = effort_key_for_row(row.source, &row.id, &row.model);
            let effort = super::model_preference::active_thinking_effort(
                effort_control.and_then(|ctrl| ctrl.get_saved(&key)),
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
                id="run-model-picker"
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
                    placeholder=move || {
                        match selection_status.get() {
                            ModelSelectionStatus::AgentDefault =>
                                t_string!(i18n, models.use_agent_default).to_owned(),
                            ModelSelectionStatus::Ready => {
                                selected_row
                                    .get()
                                    .map_or_else(
                                        || t_string!(i18n, models.use_agent_default).to_owned(),
                                        |row| row.name,
                                    )
                            }
                            ModelSelectionStatus::Loading =>
                                t_string!(i18n, common.loading).to_owned(),
                            ModelSelectionStatus::DirectoryFailed
                            | ModelSelectionStatus::Unavailable
                            | ModelSelectionStatus::AgentConflict =>
                                t_string!(i18n, models.selection_unavailable_label).to_owned(),
                        }
                    }
                />
                <SelectContent header=picker_header footer=picker_footer side=picker_side>
                    <Show when=move || modality_tab.get() == 0>
                        <div class="ob-picker-default-wrap" on:mouseenter=move |_| hovered_model.set(None)>
                            <SelectItem
                                id="run-model-agent-default"
                                value="agent-default"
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
                    <For each=move || filtered_rows.get() key=|row| (row.id.clone(), row.revision) children=move |row| {
                        let selection = RunModelSelection {
                            connection_id: row.id.clone(),
                            expected_revision: row.revision,
                        };
                        let value = selection_key(Some(&selection)).expect("selection key");
                        let option_id = format!("run-model-{}-{}", row.id, row.revision);
                        let logo_model = row.model.clone();
                        let logo_name = row.name.clone();
                        let logo_brand = row.vendor_brand;
                        let sub_model = (row.model != row.name).then(|| format!("({})", row.model));
                        let effort_key = effort_key_for_row(row.source, &row.id, &row.model);
                        let supported_efforts = row
                            .supported_thinking_efforts
                            .clone()
                            .filter(|l| !l.is_empty());
                        let enabled = row.enabled;
                        let has_credential = row.has_credential;
                        let usable = enabled && has_credential;
                        let has_effort_menu = usable && supported_efforts.is_some();
                        let hover_target = supported_efforts
                            .as_ref()
                            .filter(|_| usable)
                            .map(|list| HoveredV1 {
                                value: value.clone(),
                                effort_key: effort_key.clone(),
                                supported_efforts: list.clone(),
                            });
                        let protocol_label = match row.protocol {
                            openmybot_contracts::model_connections::CustomModelProtocol::AnthropicMessages => "Anthropic",
                            _ => "OpenAI",
                        };
                        let presentation = StoredValue::new((row.source, row.model, row.name.clone()));
                        let status_tag = move || {
                            if !enabled {
                                Some(t_string!(i18n, models.disabled).to_owned())
                            } else if !has_credential {
                                Some(t_string!(i18n, models.key_missing).to_owned())
                            } else {
                                None
                            }
                        };
                        let label = move || presentation.with_value(|(_, _, name)| name.clone());
                        let tooltip = move || presentation.with_value(|(source, model, _)| {
                            let source_label = match source {
                                ModelConnectionSource::Custom => t_string!(i18n, models.custom_source).to_owned(),
                                ModelConnectionSource::SdkGateway => t_string!(i18n, models.sdk_gateway_source).to_owned(),
                                ModelConnectionSource::AccountBridge => t_string!(i18n, models.account_bridge_source).to_owned(),
                            };
                            let availability = if !enabled {
                                t_string!(i18n, models.disabled).to_owned()
                            } else if !has_credential {
                                t_string!(i18n, models.key_missing).to_owned()
                            } else {
                                t_string!(i18n, models.key_stored).to_owned()
                            };
                            format!("{model} · {source_label} · {availability}")
                        });
                        view! {
                            <div
                                class="ob-picker-item-wrap"
                                on:mouseenter=move |_| {
                                    if let Some(target) = &hover_target {
                                        hovered_model.set(Some(target.clone()));
                                    } else {
                                        hovered_model.set(None);
                                    }
                                }
                            >
                                <SelectItem
                                    id=option_id
                                    value=value
                                    label=label
                                    disabled=Signal::derive(move || {
                                        !row.enabled || !row.has_credential || !can_choose_explicit(
                                            state.directory.status.get(),
                                            state.supports_explicit.get(),
                                        )
                                    })
                                >
                                    <span class="ob-picker-row" title=tooltip>
                                        <span class="ob-picker-row-left">
                                            <VendorBrandLogo model=logo_model name=logo_name brand=logo_brand />
                                            <span class="ob-picker-name">{row.name}</span>
                                            {sub_model.map(|s| view! { <span class="ob-picker-subid">{s}</span> })}
                                        </span>
                                        <span class="ob-picker-row-right">
                                            {supported_efforts.filter(|_| usable).map(|list| {
                                                let ek = effort_key.clone();
                                                view! {
                                                    {move || {
                                                        let eff = super::model_preference::active_thinking_effort(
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
                                            {usable.then(|| view! {
                                                <span class="ob-picker-type-pill">{protocol_label}</span>
                                            })}
                                            {move || status_tag().map(|tag| view! {
                                                <span class="ob-picker-tag">{tag}</span>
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
                    }/>
                    <Show when=move || state.directory.status.get()==DirectoryStatus::Loading><p class="ob-picker-empty" role="status">{move || t!(i18n, common.loading)}</p></Show>
                    <Show when=move || state.directory.status.get()==DirectoryStatus::Failed><Notice tone=NoticeTone::Error presentation=NoticePresentation::Inline>{move || t!(i18n, models.load_failed)}</Notice></Show>
                    <Show when=move || state.directory.status.get()==DirectoryStatus::Ready && filtered_rows.with(Vec::is_empty)><p class="ob-picker-empty">{move || t!(i18n, models.none_available)}</p></Show>
                </SelectContent>
            </Select>
        </div>
    }
    .into_any()
}

fn effort_key_for_row(source: ModelConnectionSource, id: &str, model: &str) -> String {
    match source {
        ModelConnectionSource::Custom => format!("custom:{id}"),
        ModelConnectionSource::SdkGateway => format!("sdk_gateway:{id}:{model}"),
        ModelConnectionSource::AccountBridge => format!("account_bridge:{id}:{model}"),
    }
}

fn selection_key(selection: Option<&RunModelSelection>) -> Option<String> {
    selection.map(|value| format!("{}:{}", value.connection_id, value.expected_revision))
}

fn displayed_selection_key(
    status: ModelSelectionStatus,
    selection: Option<&RunModelSelection>,
) -> Option<String> {
    match status {
        ModelSelectionStatus::AgentDefault => Some("agent-default".to_owned()),
        ModelSelectionStatus::Ready => selection_key(selection),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmybot_contracts::model_connections::{CustomModelProtocol, ModelConnectionSource};

    fn row() -> ModelConnection {
        ModelConnection {
            id: "01991389-7380-7000-8000-000000000001".into(),
            source: ModelConnectionSource::Custom,
            name: "Test".into(),
            protocol: CustomModelProtocol::OpenaiResponses,
            endpoint: "https://example.test/v1/responses".into(),
            model: "model".into(),
            enabled: true,
            revision: 7,
            has_credential: true,
            created_at: time::OffsetDateTime::UNIX_EPOCH,
            updated_at: time::OffsetDateTime::UNIX_EPOCH,
            last_probe: None,
            image_input: None,
            supported_thinking_efforts: None,
            default_thinking_effort: None,
            vendor_brand: None,
        }
    }

    fn directory() -> ModelDirectory {
        ModelDirectory {
            rows: RwSignal::new(Vec::new()),
            status: RwSignal::new(DirectoryStatus::Idle),
            request_epoch: RwSignal::new(0),
        }
    }

    #[test]
    fn only_a_ready_exact_usable_revision_can_start_a_new_run() {
        let row = row();
        let selection = RunModelSelection {
            connection_id: row.id.clone(),
            expected_revision: row.revision,
        };
        assert_eq!(
            validate_ready_selection(
                DirectoryStatus::Ready,
                std::slice::from_ref(&row),
                &selection
            ),
            Ok(row.clone())
        );
        for status in [
            DirectoryStatus::Idle,
            DirectoryStatus::Loading,
            DirectoryStatus::Failed,
        ] {
            assert_eq!(
                validate_ready_selection(status, std::slice::from_ref(&row), &selection),
                Err(ApiError::Conflict)
            );
        }

        let mut stale = selection.clone();
        stale.expected_revision += 1;
        assert_eq!(
            validate_ready_selection(DirectoryStatus::Ready, std::slice::from_ref(&row), &stale),
            Err(ApiError::Conflict)
        );
        let mut unavailable = row;
        unavailable.enabled = false;
        assert_eq!(
            validate_ready_selection(DirectoryStatus::Ready, &[unavailable], &selection),
            Err(ApiError::Conflict)
        );
    }

    #[test]
    fn composer_rejects_agent_drift_and_remote_agents_without_clearing_the_selection() {
        Owner::new().with(|| {
            let directory = directory();
            let row = row();
            directory.rows.set(vec![row.clone()]);
            directory.status.set(DirectoryStatus::Ready);
            provide_context(directory);

            let supports = RwSignal::new(true);
            let agent = RwSignal::new(Some(BotId::new("builtin")));
            let composer = ModelComposer::new(
                Signal::derive(move || supports.get()),
                Signal::derive(move || agent.get()),
            );
            let selection = RunModelSelection {
                connection_id: row.id,
                expected_revision: row.revision,
            };
            composer.restore_selection(Some(selection.clone()), agent.get_untracked());
            assert_eq!(composer.freeze(), Ok(Some(selection.clone())));

            agent.set(Some(BotId::new("other-builtin")));
            assert_eq!(composer.freeze(), Err(ApiError::Conflict));
            assert_eq!(composer.selected.get_untracked(), Some(selection.clone()));

            agent.set(Some(BotId::new("builtin")));
            supports.set(false);
            assert_eq!(composer.freeze(), Err(ApiError::Conflict));
            assert_eq!(composer.selected.get_untracked(), Some(selection));
        });
    }

    #[test]
    fn display_status_reacts_to_revision_agent_and_directory_without_rebinding_selection() {
        Owner::new().with(|| {
            let directory = directory();
            let original_row = row();
            directory.rows.set(vec![original_row.clone()]);
            directory.status.set(DirectoryStatus::Ready);
            provide_context(directory);

            let supports = RwSignal::new(true);
            let agent = RwSignal::new(Some(BotId::new("builtin")));
            let composer = ModelComposer::new(
                Signal::derive(move || supports.get()),
                Signal::derive(move || agent.get()),
            );
            let original = RunModelSelection {
                connection_id: original_row.id.clone(),
                expected_revision: original_row.revision,
            };
            composer.restore_selection(Some(original.clone()), agent.get_untracked());
            let display_value = Signal::derive(move || {
                displayed_selection_key(
                    composer.selection_status(),
                    composer.selected.get().as_ref(),
                )
            });

            assert_eq!(composer.selection_status(), ModelSelectionStatus::Ready);
            assert_eq!(
                display_value.get_untracked(),
                selection_key(Some(&original))
            );
            assert!(can_choose_explicit(DirectoryStatus::Ready, true));

            directory.status.set(DirectoryStatus::Loading);
            assert_eq!(composer.selection_status(), ModelSelectionStatus::Loading);
            assert_eq!(display_value.get_untracked(), None);
            assert!(!can_choose_explicit(DirectoryStatus::Loading, true));
            assert_eq!(composer.selected.get_untracked(), Some(original.clone()));

            directory.status.set(DirectoryStatus::Failed);
            assert_eq!(
                composer.selection_status(),
                ModelSelectionStatus::DirectoryFailed
            );
            assert_eq!(display_value.get_untracked(), None);
            assert!(!can_choose_explicit(DirectoryStatus::Failed, true));
            assert_eq!(composer.selected.get_untracked(), Some(original.clone()));

            let mut refreshed_row = original_row;
            refreshed_row.revision += 1;
            directory.rows.set(vec![refreshed_row.clone()]);
            directory.status.set(DirectoryStatus::Ready);
            assert_eq!(
                composer.selection_status(),
                ModelSelectionStatus::Unavailable
            );
            assert_eq!(display_value.get_untracked(), None);
            assert_eq!(composer.selected.get_untracked(), Some(original));

            agent.set(Some(BotId::new("other-builtin")));
            assert_eq!(
                composer.selection_status(),
                ModelSelectionStatus::AgentConflict
            );
            assert_eq!(display_value.get_untracked(), None);

            let refreshed = RunModelSelection {
                connection_id: refreshed_row.id,
                expected_revision: refreshed_row.revision,
            };
            composer.restore_selection(Some(refreshed.clone()), agent.get_untracked());
            assert_eq!(composer.selection_status(), ModelSelectionStatus::Ready);
            assert_eq!(
                display_value.get_untracked(),
                selection_key(Some(&refreshed))
            );

            supports.set(false);
            assert_eq!(
                composer.selection_status(),
                ModelSelectionStatus::AgentConflict
            );
            assert_eq!(display_value.get_untracked(), None);
            assert_eq!(composer.selected.get_untracked(), Some(refreshed));
            assert!(!can_choose_explicit(DirectoryStatus::Ready, false));

            composer.restore_selection(None, Some(BotId::new("ignored")));
            assert_eq!(
                composer.selection_status(),
                ModelSelectionStatus::AgentDefault
            );
            assert_eq!(composer.selected_agent.get_untracked(), None);
            assert_eq!(
                display_value.get_untracked(),
                Some("agent-default".to_owned())
            );
        });
    }

    #[test]
    fn stale_directory_completion_cannot_replace_the_current_request() {
        Owner::new().with(|| {
            let directory = directory();
            let old = row();
            let mut fresh = row();
            fresh.revision += 1;
            directory.rows.set(vec![old.clone()]);
            directory.status.set(DirectoryStatus::Loading);
            directory.request_epoch.set(2);

            assert!(!directory.complete(1, Ok(vec![fresh.clone()])));
            assert_eq!(directory.status.get_untracked(), DirectoryStatus::Loading);
            assert_eq!(directory.rows.get_untracked(), vec![old]);

            assert!(directory.complete(2, Ok(vec![fresh.clone()])));
            assert_eq!(directory.status.get_untracked(), DirectoryStatus::Ready);
            assert_eq!(directory.rows.get_untracked(), vec![fresh.clone()]);
            assert!(!directory.complete(1, Err(ApiError::Network)));
            assert_eq!(directory.status.get_untracked(), DirectoryStatus::Ready);
            assert_eq!(directory.rows.get_untracked(), vec![fresh]);
        });
    }

    #[test]
    fn v1_hydration_repick_and_remote_channel_semantics() {
        use super::super::model_preference::PreferredModel;
        use openmybot_contracts::versioned_model_selection::ModelSelectionIntentSource;

        Owner::new().with(|| {
            let directory = directory();
            let live = row();
            directory.rows.set(vec![live.clone()]);
            directory.status.set(DirectoryStatus::Ready);
            provide_context(directory);

            let supports = RwSignal::new(true);
            let agent = RwSignal::new(Some(BotId::new("builtin-a")));
            let composer = ModelComposer::new(
                Signal::derive(move || supports.get()),
                Signal::derive(move || agent.get()),
            );

            // Pending hydration blocks built-in sends and exposes Loading (or DirectoryFailed).
            composer.pending_hydration.set(true);
            assert_eq!(composer.selection_status(), ModelSelectionStatus::Loading);
            assert_eq!(composer.freeze(), Err(ApiError::Conflict));
            directory.status.set(DirectoryStatus::Failed);
            assert_eq!(
                composer.selection_status(),
                ModelSelectionStatus::DirectoryFailed
            );
            // Remote-only channels never stay Loading or get blocked by pending hydration.
            supports.set(false);
            assert_eq!(
                composer.selection_status(),
                ModelSelectionStatus::AgentDefault
            );
            assert_eq!(composer.freeze(), Ok(None));

            supports.set(true);
            directory.status.set(DirectoryStatus::Ready);
            composer.hydrate_from_preference(Some(PreferredModel::V1 {
                connection_id: live.id.clone(),
            }));
            let expected = RunModelSelection {
                connection_id: live.id.clone(),
                expected_revision: live.revision,
            };
            assert_eq!(composer.freeze(), Ok(Some(expected.clone())));
            assert!(!composer.pending_hydration.get_untracked());
            assert!(composer.hydrated.get_untracked());

            // Explicit local built-in switch smoothly rebinds even from a transient remote state;
            // unconfirmed drift still fails.
            agent.set(Some(BotId::new("builtin-b")));
            assert_eq!(composer.freeze(), Err(ApiError::Conflict));
            supports.set(false);
            composer.rebind_local_agent(Some(BotId::new("builtin-b")));
            assert_eq!(composer.freeze(), Err(ApiError::Conflict));
            supports.set(true);
            assert_eq!(composer.freeze(), Ok(Some(expected)));

            // Missing, disabled, credential-less, or non-Custom V2 preferences force repick.
            for (rows, pref) in [
                (
                    vec![live.clone()],
                    PreferredModel::V1 {
                        connection_id: "missing-id".to_owned(),
                    },
                ),
                (
                    {
                        let mut disabled = live.clone();
                        disabled.enabled = false;
                        vec![disabled]
                    },
                    PreferredModel::V1 {
                        connection_id: live.id.clone(),
                    },
                ),
                (
                    {
                        let mut keyless = live.clone();
                        keyless.has_credential = false;
                        vec![keyless]
                    },
                    PreferredModel::V1 {
                        connection_id: live.id.clone(),
                    },
                ),
                (
                    vec![live],
                    PreferredModel::V2 {
                        source: ModelSelectionIntentSource::SdkGateway,
                        connection_id: "sdk-1".to_owned(),
                        model_id: "sdk_gateway:sdk-1:gpt-5".to_owned(),
                    },
                ),
            ] {
                directory.rows.set(rows);
                let missing = ModelComposer::new(
                    Signal::derive(|| true),
                    Signal::derive(|| Some(BotId::new("builtin-a"))),
                );
                missing.pending_hydration.set(true);
                missing.hydrate_from_preference(Some(pref));
                assert!(missing.repick.get_untracked());
                assert!(!missing.pending_hydration.get_untracked());
                assert_eq!(
                    missing.selection_status(),
                    ModelSelectionStatus::Unavailable
                );
                assert_eq!(missing.freeze(), Err(ApiError::Conflict));
            }

            // None clears pending_hydration back to AgentDefault.
            let empty = ModelComposer::new(
                Signal::derive(|| true),
                Signal::derive(|| Some(BotId::new("builtin-a"))),
            );
            empty.pending_hydration.set(true);
            empty.hydrate_from_preference(None);
            assert!(!empty.pending_hydration.get_untracked());
            assert!(empty.hydrated.get_untracked());
            assert_eq!(empty.freeze(), Ok(None));
        });
    }
}
