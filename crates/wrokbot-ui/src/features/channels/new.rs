//! Real `/channel/new` first-message journey without a fake full-chat runtime.

use leptos::prelude::*;
use leptos_router::hooks::{use_navigate, use_query_map};
use openmybot_contracts::agent::AgentProfile;
use openmybot_contracts::command::ChannelDetail;
use openmybot_contracts::ids::{BotId, RunId};
use openmybot_contracts::model_connections::RunModelSelection;
use openmybot_contracts::text::trim_ecmascript;
use openmybot_contracts::versioned_model_selection::RunModelSelectionV2;

#[cfg(any(target_arch = "wasm32", test))]
use crate::api::ApiError;
use crate::api::channel_new_href;
#[cfg(target_arch = "wasm32")]
use crate::api::channel_route_href;
#[cfg(target_arch = "wasm32")]
use crate::api::{
    begin_thread_run_v2, begin_thread_run_with_skills_and_model, create_channel, load_agent,
    load_thread_conversation, mint_run_id,
};
use crate::features::agents::{AgentDirectory, use_agent_directory};
use crate::features::bot_threads::model::ModelComposerV2;
use crate::features::layout::{PageShell, PageWidth};
use crate::i18n::{t, t_string, use_i18n};
use crate::primitives::{NoticeTone, Textarea, use_sidebar};
use crate::runtime_capabilities::RuntimeCapabilitiesDirectory;

use super::RecipientField;
use super::composer::controls::{ComposerAction, ComposerControls, ComposerModel, choice_notices};
#[cfg(target_arch = "wasm32")]
use super::composer::model_intents::{CreateIntent, RunIntent, RunRecovery, is_definite_rejection};
use super::composer::model_intents::{RunSubmissionActions, SubmissionSource};
use super::composer::models::{ModelComposer, ModelSelectionStatus};
use super::composer::presentation::{AssistantIdentity, ComposerFrame, DraftSuggestions};
use super::composer::skills::SkillComposer;
use super::composer::status::{SlotNotice, StatusSlot};
use crate::shell::layout::set_shell_title;

/// One recipient/message/run identity retained across a recoverable first-message retry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StartAttempt {
    pub(crate) source: SubmissionSource,
    pub(crate) agent_id: BotId,
    pub(crate) message: String,
    pub(crate) run_id: RunId,
    pub(crate) channel: Option<ChannelDetail>,
    pub(crate) selected_skill_slugs: Vec<String>,
    pub(crate) model_selection: Option<RunModelSelection>,
    pub(crate) model_selection_v2: Option<RunModelSelectionV2>,
    pub(crate) thinking_effort: Option<openmybot_contracts::thinking_effort::ThinkingEffort>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SubmissionNotice {
    ModelAgentConflict,
    #[cfg(any(target_arch = "wasm32", test))]
    AutoRouteRemoteConflict,
    #[cfg(any(target_arch = "wasm32", test))]
    DefaultModelMissing,
    ModelSelectionUnavailable,
    #[cfg(any(target_arch = "wasm32", test))]
    Conflict,
    #[cfg(any(target_arch = "wasm32", test))]
    UnpricedBudget,
    Rejected,
    #[cfg(target_arch = "wasm32")]
    NavigationFailed,
    #[cfg(target_arch = "wasm32")]
    RoutingFailed,
}

pub(crate) const fn model_notice(status: ModelSelectionStatus) -> Option<SubmissionNotice> {
    match status {
        ModelSelectionStatus::AgentDefault | ModelSelectionStatus::Ready => None,
        ModelSelectionStatus::AgentConflict => Some(SubmissionNotice::ModelAgentConflict),
        ModelSelectionStatus::Loading
        | ModelSelectionStatus::DirectoryFailed
        | ModelSelectionStatus::Unavailable => Some(SubmissionNotice::ModelSelectionUnavailable),
    }
}

fn resolve_submission_notice_kind(
    notice: SubmissionNotice,
    model_status: ModelSelectionStatus,
) -> Option<SubmissionNotice> {
    match notice {
        SubmissionNotice::ModelAgentConflict
            if model_notice(model_status) != Some(SubmissionNotice::ModelAgentConflict) =>
        {
            None
        }
        SubmissionNotice::ModelSelectionUnavailable
            if model_notice(model_status) != Some(SubmissionNotice::ModelSelectionUnavailable) =>
        {
            None
        }
        other => Some(other),
    }
}

/// The status-slot notice of the last refused submission. A model refusal shows only while the
/// model choice still has that problem, while auto-route remote conflict and missing default
/// model notices remain unconditionally visible.
pub(crate) fn submission_slot_notice(
    i18n: leptos_i18n::I18nContext<crate::i18n::Locale>,
    notice: Option<SubmissionNotice>,
    model_status: ModelSelectionStatus,
    _show_channels: UnsyncCallback<()>,
) -> Option<SlotNotice> {
    let text = match resolve_submission_notice_kind(notice?, model_status)? {
        SubmissionNotice::ModelAgentConflict => t_string!(i18n, channels.model_agent_conflict),
        SubmissionNotice::ModelSelectionUnavailable => {
            t_string!(i18n, channels.model_selection_unavailable)
        }
        #[cfg(any(target_arch = "wasm32", test))]
        SubmissionNotice::AutoRouteRemoteConflict => {
            t_string!(i18n, channels.auto_route_remote_conflict)
        }
        #[cfg(any(target_arch = "wasm32", test))]
        SubmissionNotice::DefaultModelMissing => {
            t_string!(i18n, channels.default_model_missing)
        }
        #[cfg(any(target_arch = "wasm32", test))]
        SubmissionNotice::Conflict => t_string!(i18n, channels.submit_conflict),
        #[cfg(any(target_arch = "wasm32", test))]
        SubmissionNotice::UnpricedBudget => t_string!(i18n, channels.submit_unpriced_budget),
        SubmissionNotice::Rejected => t_string!(i18n, channels.submit_rejected),
        #[cfg(target_arch = "wasm32")]
        SubmissionNotice::NavigationFailed => {
            return Some(
                SlotNotice::new(
                    NoticeTone::Error,
                    t_string!(i18n, channels.navigation_failed),
                )
                .with_button(t_string!(i18n, channels.show_list), _show_channels),
            );
        }
        #[cfg(target_arch = "wasm32")]
        SubmissionNotice::RoutingFailed => t_string!(i18n, home.routing_failed),
    };
    Some(SlotNotice::new(NoticeTone::Error, text))
}

/// The status-slot notice of a channel creation whose reply was lost; its action opens the
/// sidebar's channel list, where the channel appears if it was created (UI spec v5.2 §7.4).
pub(crate) fn create_uncertain_notice(
    i18n: leptos_i18n::I18nContext<crate::i18n::Locale>,
    show_channels: UnsyncCallback<()>,
) -> SlotNotice {
    SlotNotice::new(
        NoticeTone::Error,
        t_string!(i18n, channels.create_uncertain),
    )
    .with_button(t_string!(i18n, channels.show_list), show_channels)
}

#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn definite_notice(error: Option<ApiError>) -> SubmissionNotice {
    match error {
        Some(ApiError::Conflict) => SubmissionNotice::Conflict,
        Some(ApiError::RunCostBudgetUnpriced) => SubmissionNotice::UnpricedBudget,
        _ => SubmissionNotice::Rejected,
    }
}

#[cfg(target_arch = "wasm32")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StartFailureKind {
    CreateDefinite,
    CreateUncertain,
    BeginDefinite,
    BeginUnknown,
    Blocked,
}

#[cfg(target_arch = "wasm32")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StartFailure {
    pub(crate) attempt: StartAttempt,
    pub(crate) kind: StartFailureKind,
    pub(crate) error: Option<ApiError>,
}

#[cfg(any(target_arch = "wasm32", test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StartedChannel {
    pub(crate) attempt: StartAttempt,
    pub(crate) channel: ChannelDetail,
    pub(crate) ack: Option<openmybot_contracts::command::ThreadRunStarted>,
    pub(crate) handoff: Option<super::artifacts::ChannelHandoffToken>,
}

#[cfg(any(target_arch = "wasm32", test))]
impl StartedChannel {
    fn observed(attempt: StartAttempt, channel: ChannelDetail) -> Self {
        Self {
            attempt,
            channel,
            ack: None,
            handoff: None,
        }
    }

    fn acknowledged(
        attempt: StartAttempt,
        channel: ChannelDetail,
        ack: openmybot_contracts::command::ThreadRunStarted,
        handoff: Option<super::artifacts::ChannelHandoffToken>,
    ) -> Self {
        Self {
            attempt,
            channel,
            ack: Some(ack),
            handoff,
        }
    }
}

/// Execute the single shared create → BeginRun ordering.
#[cfg(target_arch = "wasm32")]
pub(crate) async fn execute_start_attempt(
    mut attempt: StartAttempt,
    retry_unknown: bool,
) -> Result<StartedChannel, Box<StartFailure>> {
    let submissions = expect_context::<RunSubmissionActions>();
    let mut origin = None;
    let channel = match attempt.channel.clone() {
        Some(channel) => channel,
        None => {
            let create_intent = CreateIntent {
                source: attempt.source,
                run_id: attempt.run_id.clone(),
                agent_id: attempt.agent_id.clone(),
                message: attempt.message.clone(),
                selected_skill_slugs: attempt.selected_skill_slugs.clone(),
                model_selection: attempt.model_selection.clone(),
                model_selection_v2: attempt.model_selection_v2.clone(),
                thinking_effort: attempt.thinking_effort,
            };
            let Some(ticket) = submissions.start_create(&create_intent) else {
                return Err(Box::new(StartFailure {
                    attempt,
                    kind: StartFailureKind::Blocked,
                    error: None,
                }));
            };
            if attempt.source == SubmissionSource::ChannelNew {
                origin = expect_context::<super::artifacts::ArtifactActions>()
                    .start_channel_origin(
                        &attempt.run_id,
                        &attempt.agent_id,
                        &attempt.message,
                        &attempt.selected_skill_slugs,
                        &attempt.model_selection,
                        &attempt.model_selection_v2,
                        attempt.thinking_effort,
                    );
            }
            match create_channel(&attempt.agent_id).await {
                Ok(channel) => {
                    ticket.accepted();
                    attempt.channel = Some(channel.clone());
                    channel
                }
                Err(error) => {
                    ticket.failed(error);
                    return Err(Box::new(StartFailure {
                        attempt,
                        kind: if is_definite_rejection(error) {
                            StartFailureKind::CreateDefinite
                        } else {
                            StartFailureKind::CreateUncertain
                        },
                        error: Some(error),
                    }));
                }
            }
        }
    };
    let Some(thread_id) = channel.thread_id.as_ref() else {
        return Err(Box::new(StartFailure {
            attempt,
            kind: StartFailureKind::BeginDefinite,
            error: None,
        }));
    };
    let anchor = openmybot_contracts::command::ThreadRunAnchor::Channel {
        channel_id: channel.id.clone(),
    };
    let intent = RunIntent {
        thread_id: Some(thread_id.clone()),
        run_id: attempt.run_id.clone(),
        agent_id: attempt.agent_id.clone(),
        anchor: anchor.clone(),
        message: attempt.message.clone(),
        selected_skill_slugs: attempt.selected_skill_slugs.clone(),
        model_selection: attempt.model_selection.clone(),
        model_selection_v2: attempt.model_selection_v2.clone(),
        thinking_effort: attempt.thinking_effort,
    };
    let recovery = RunRecovery {
        source: attempt.source,
        intent,
        channel: Some(channel.clone()),
    };
    if let Some(original) = submissions.run_unknown_for_source(attempt.source) {
        if original != recovery || !retry_unknown {
            return Err(Box::new(StartFailure {
                attempt,
                kind: StartFailureKind::Blocked,
                error: None,
            }));
        }
        // Read the original authorized thread before an explicit exact retry. History text is
        // not an acknowledgement; this DTO only lets us observe the exact active run id.
        let snapshot = match load_thread_conversation(thread_id).await {
            Ok(snapshot) => snapshot,
            Err(error) => {
                return Err(Box::new(StartFailure {
                    attempt,
                    kind: StartFailureKind::BeginUnknown,
                    error: Some(error),
                }));
            }
        };
        if snapshot.active_run_id.as_ref() == Some(&attempt.run_id) {
            if submissions.acknowledge_observed(
                thread_id,
                &anchor,
                &attempt.agent_id,
                &attempt.run_id,
            ) {
                return Ok(StartedChannel::observed(attempt, channel));
            }
            return Err(Box::new(StartFailure {
                attempt,
                kind: StartFailureKind::Blocked,
                error: None,
            }));
        }
        if snapshot.active_run_id.is_some() {
            return Err(Box::new(StartFailure {
                attempt,
                kind: StartFailureKind::BeginUnknown,
                error: Some(ApiError::Conflict),
            }));
        }
        // No active run is not proof of non-commit. Only the same retained idempotent intent
        // may now be retried by this explicit user action; the barrier remains until its ack.
    }
    let Some(ticket) = submissions.start_run(&recovery, retry_unknown) else {
        return Err(Box::new(StartFailure {
            attempt,
            kind: StartFailureKind::Blocked,
            error: None,
        }));
    };
    // Inspect only already-completed provenance. The original Begin never waits on /me.
    if let Some(origin) = origin.as_mut() {
        origin.capture(&recovery.intent);
    }
    let result = match attempt.model_selection_v2.as_ref() {
        Some(selection_v2) => {
            begin_thread_run_v2(
                thread_id,
                &attempt.agent_id,
                &attempt.run_id,
                anchor,
                &attempt.message,
                &attempt.selected_skill_slugs,
                selection_v2,
                attempt.thinking_effort,
            )
            .await
        }
        None => {
            begin_thread_run_with_skills_and_model(
                thread_id,
                &attempt.agent_id,
                &attempt.run_id,
                anchor,
                &attempt.message,
                &attempt.selected_skill_slugs,
                attempt.model_selection.as_ref(),
                attempt.thinking_effort,
            )
            .await
        }
    };
    let handoff = origin
        .as_mut()
        .and_then(|origin| origin.reply(&recovery.intent, result.as_ref().map_err(|_| ())));
    let ack = match result {
        Ok(ack) => {
            ticket.accepted();
            ack
        }
        Err(error) => {
            ticket.failed(error);
            return Err(Box::new(StartFailure {
                attempt,
                kind: if is_definite_rejection(error) {
                    StartFailureKind::BeginDefinite
                } else {
                    StartFailureKind::BeginUnknown
                },
                error: Some(error),
            }));
        }
    };
    Ok(StartedChannel::acknowledged(attempt, channel, ack, handoff))
}

/// Select one visible coworker, then atomically create a channel and begin its native first run.
#[component]
pub fn ChannelNewPage() -> impl IntoView {
    let i18n = use_i18n();
    let query = use_query_map();
    let navigate = use_navigate();
    let directory = use_agent_directory();
    set_shell_title(move || vec![t_string!(i18n, shell.new_channel).to_owned()]);
    // A requested assistant the visible directory does not list (for example a hidden one).
    let unlisted = RwSignal::new(None::<AgentProfile>);
    let agents = Signal::derive(move || {
        let mut rows = directory.agents.get();
        if let Some(profile) = unlisted.get()
            && !rows.iter().any(|agent| agent.id == profile.id)
        {
            rows.push(profile);
            rows.sort_by(|left, right| left.id.cmp(&right.id));
        }
        rows
    });
    let selected = RwSignal::new(None::<String>);
    let selected_profile = RwSignal::new(None::<AgentProfile>);
    let loading = RwSignal::new(true);
    let load_error = RwSignal::new(false);
    let recipient_restore_missing = RwSignal::new(false);
    let draft = RwSignal::new(String::new());
    let frozen_model_agent = RwSignal::new(None::<BotId>);
    let skill_composer = SkillComposer::new(
        draft,
        Signal::derive(move || selected_profile.get().map(|p| p.id)),
        "channel-new-message",
    );
    let supports_explicit = Signal::derive(move || {
        let agent_id = frozen_model_agent
            .get()
            .or_else(|| selected_profile.get().map(|profile| profile.id));
        let Some(agent_id) = agent_id else {
            return false;
        };
        selected_profile
            .get()
            .filter(|profile| profile.id == agent_id)
            .or_else(|| {
                agents
                    .get()
                    .into_iter()
                    .find(|profile| profile.id == agent_id)
            })
            .is_some_and(|profile| profile.endpoint.is_none())
    });
    let model_agent = Signal::derive(move || {
        frozen_model_agent
            .get()
            .or_else(|| selected_profile.get().map(|profile| profile.id))
    });
    let model_composer = ModelComposer::new(supports_explicit, model_agent);
    let model_composer_v2 = ModelComposerV2::new_for_channel(supports_explicit, model_agent);
    let caps = use_context::<RuntimeCapabilitiesDirectory>();
    let submitting = RwSignal::new(false);
    let notice = RwSignal::new(None::<SubmissionNotice>);
    let uncertain_create = RwSignal::new(false);
    let begin_unknown = RwSignal::new(false);
    let submission_blocked = RwSignal::new(false);
    let resumable = RwSignal::new(None::<StartAttempt>);
    let submissions = expect_context::<RunSubmissionActions>();
    let use_v2 = Signal::derive(move || {
        if let Some(attempt) = resumable.get() {
            return attempt.model_selection_v2.is_some();
        }
        if let Some(intent) = submissions.create_unknown(SubmissionSource::ChannelNew) {
            return intent.model_selection_v2.is_some();
        }
        caps.is_some_and(RuntimeCapabilitiesDirectory::picker_v2_enabled)
    });

    Effect::new(move |_| {
        if let Some(intent) = submissions.create_unknown(SubmissionSource::ChannelNew) {
            uncertain_create.set(true);
            frozen_model_agent.set(Some(intent.agent_id.clone()));
            draft.set(intent.message);
            skill_composer.selected.set(intent.selected_skill_slugs);
            if intent.model_selection_v2.is_some() {
                model_composer.clear();
                model_composer.mark_hydrated();
                model_composer_v2
                    .restore_selection(intent.model_selection_v2, Some(intent.agent_id));
            } else {
                model_composer_v2.clear();
                model_composer_v2.mark_hydrated();
                model_composer.restore_selection(intent.model_selection, Some(intent.agent_id));
            }
        }
        if resumable.get_untracked().is_none()
            && let Some(recovery) = submissions.run_unknown_for_source(SubmissionSource::ChannelNew)
            && let Some(channel) = recovery.channel
        {
            let intent = recovery.intent;
            frozen_model_agent.set(Some(intent.agent_id.clone()));
            draft.set(intent.message.clone());
            skill_composer
                .selected
                .set(intent.selected_skill_slugs.clone());
            if intent.model_selection_v2.is_some() {
                model_composer.clear();
                model_composer.mark_hydrated();
                model_composer_v2.restore_selection(
                    intent.model_selection_v2.clone(),
                    Some(intent.agent_id.clone()),
                );
            } else {
                model_composer_v2.clear();
                model_composer_v2.mark_hydrated();
                model_composer.restore_selection(
                    intent.model_selection.clone(),
                    Some(intent.agent_id.clone()),
                );
            }
            resumable.set(Some(StartAttempt {
                source: SubmissionSource::ChannelNew,
                agent_id: intent.agent_id,
                message: intent.message,
                run_id: intent.run_id,
                channel: Some(channel),
                selected_skill_slugs: intent.selected_skill_slugs,
                model_selection: intent.model_selection,
                model_selection_v2: intent.model_selection_v2,
                thinking_effort: intent.thinking_effort,
            }));
            begin_unknown.set(true);
            notice.set(None);
        }
    });
    Effect::new(move |_| {
        if submitting.get() {
            return;
        }
        let owns_barrier = submissions
            .create_unknown(SubmissionSource::ChannelNew)
            .is_some()
            || submissions
                .run_unknown_for_source(SubmissionSource::ChannelNew)
                .is_some();
        submission_blocked.set(!owns_barrier && submissions.has_barrier());
    });

    install_recipient_loader(
        query,
        directory,
        unlisted,
        selected,
        selected_profile,
        loading,
        load_error,
    );
    Effect::new(move |_| {
        if selected.get().is_some() || loading.get() {
            return;
        }
        let frozen_agent = resumable.get().map(|attempt| attempt.agent_id).or_else(|| {
            submissions
                .create_unknown(SubmissionSource::ChannelNew)
                .map(|intent| intent.agent_id)
        });
        let Some(frozen_agent) = frozen_agent else {
            recipient_restore_missing.set(false);
            return;
        };
        if agents
            .get()
            .iter()
            .any(|profile| profile.id == frozen_agent)
        {
            recipient_restore_missing.set(false);
            selected.set(Some(frozen_agent.as_str().to_owned()));
        } else {
            recipient_restore_missing.set(true);
        }
    });

    let select_navigate = navigate.clone();
    let select = UnsyncCallback::new(move |agent_id: Option<String>| {
        let Some(agent_id) = agent_id else {
            return;
        };
        let builtin_target = directory.agents.with_untracked(|agents| {
            agents
                .iter()
                .find(|profile| profile.id.as_str() == agent_id && profile.endpoint.is_none())
                .map(|profile| profile.id.clone())
        });
        if let Some(target_id) = builtin_target {
            model_composer.rebind_local_agent(Some(target_id.clone()));
            model_composer_v2.rebind_local_agent(Some(target_id));
        }
        if let Ok(href) = channel_new_href(&agent_id) {
            select_navigate(&href, Default::default());
        }
    });
    let inputs_locked = Signal::derive(move || {
        submitting.get()
            || resumable.get().is_some()
            || uncertain_create.get()
            || submission_blocked.get()
    });
    let send_disabled = Signal::derive(move || {
        submitting.get()
            || uncertain_create.get()
            || submission_blocked.get()
            || (resumable.get().is_none()
                && (selected_profile.get().is_none()
                    || trim_ecmascript(&draft.get()).is_empty()
                    || skill_composer.invalid.get()))
    });
    #[cfg(target_arch = "wasm32")]
    let send_navigate = navigate;
    #[cfg(target_arch = "wasm32")]
    let model_pref = use_context::<super::composer::model_preference::ModelPreferenceControl>();
    #[cfg(target_arch = "wasm32")]
    let observed_runs = use_context::<super::run_observation::ObservedRunDirectory>();
    #[cfg(not(target_arch = "wasm32"))]
    let _ = navigate;
    let send = UnsyncCallback::new(move |()| {
        if send_disabled.get_untracked() {
            return;
        }
        let prior_attempt = resumable.get_untracked();
        if prior_attempt.is_none() {
            frozen_model_agent.set(None);
        }
        let fresh = if prior_attempt.is_none() {
            let Some(profile) = selected_profile.get_untracked() else {
                return;
            };
            let message = draft.get_untracked();
            if trim_ecmascript(&message).is_empty() {
                return;
            }
            let (model_selection, model_selection_v2, thinking_effort) = if use_v2.get_untracked() {
                if let Some(model_notice) = model_notice(model_composer_v2.selection_status()) {
                    notice.set(Some(model_notice));
                    return;
                }
                match model_composer_v2.freeze_channel() {
                    Ok(selection_v2) => {
                        let effort =
                            model_composer_v2.freeze_thinking_effort(selection_v2.as_ref());
                        (None, selection_v2, effort)
                    }
                    Err(_) => {
                        notice.set(Some(SubmissionNotice::ModelSelectionUnavailable));
                        return;
                    }
                }
            } else {
                if let Some(model_notice) = model_notice(model_composer.selection_status()) {
                    notice.set(Some(model_notice));
                    return;
                }
                match model_composer.freeze() {
                    Ok(selection) => {
                        let effort = model_composer.freeze_thinking_effort(selection.as_ref());
                        (selection, None, effort)
                    }
                    Err(_) => {
                        notice.set(Some(SubmissionNotice::ModelSelectionUnavailable));
                        return;
                    }
                }
            };
            #[cfg(target_arch = "wasm32")]
            if let Some(caps) = caps
                && super::composer::model_preference::requires_explicit_model_because_default_missing(
                    crate::api::desktop_transport::is_tauri_host(),
                    caps.status.get_untracked(),
                    caps.entry_untracked(
                        openmybot_contracts::runtime_capabilities::RuntimeCapabilityId::AgentTools,
                    ),
                    profile.endpoint.is_none(),
                    model_selection.is_some() || model_selection_v2.is_some(),
                )
            {
                notice.set(Some(SubmissionNotice::DefaultModelMissing));
                return;
            }
            Some((
                profile,
                message,
                skill_composer.selected.get_untracked(),
                model_selection,
                model_selection_v2,
                thinking_effort,
            ))
        } else {
            None
        };
        submitting.set(true);
        notice.set(None);
        begin_unknown.set(false);
        submission_blocked.set(false);
        #[cfg(target_arch = "wasm32")]
        let navigate_after_send = send_navigate.clone();
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let retry_unknown = prior_attempt.is_some();
            let attempt = prior_attempt.unwrap_or_else(|| {
                let (
                    profile,
                    message,
                    selected_skill_slugs,
                    model_selection,
                    model_selection_v2,
                    thinking_effort,
                ) = fresh.expect("fresh attempt");
                StartAttempt {
                    source: SubmissionSource::ChannelNew,
                    agent_id: profile.id,
                    message,
                    run_id: mint_run_id(),
                    channel: None,
                    selected_skill_slugs,
                    model_selection,
                    model_selection_v2,
                    thinking_effort,
                }
            });
            match execute_start_attempt(attempt, retry_unknown).await {
                Ok(started) => {
                    resumable.set(Some(started.attempt.clone()));
                    match channel_route_href(started.channel.id.as_str()) {
                        Ok(href) => {
                            if let Some(pref) = model_pref {
                                pref.set_channel_handoff(
                                    super::composer::model_preference::ChannelStartHandoff {
                                        channel_id: started.channel.id.as_str().to_owned(),
                                        thread_id: started.channel.thread_id.clone(),
                                        run_id: started.attempt.run_id.clone(),
                                        agent_id: started.attempt.agent_id.clone(),
                                        model_selection: started.attempt.model_selection.clone(),
                                        model_selection_v2: started
                                            .attempt
                                            .model_selection_v2
                                            .clone(),
                                    },
                                );
                            }
                            if let (Some(runs), Some(tid)) =
                                (observed_runs, started.channel.thread_id.clone())
                            {
                                runs.record(
                                    tid,
                                    super::run_observation::RunObservation::running(
                                        started.attempt.run_id.clone(),
                                        String::new(),
                                    ),
                                );
                            }
                            if let (Some(token), Some(_ack)) =
                                (started.handoff, started.ack.as_ref())
                            {
                                expect_context::<super::artifacts::ArtifactActions>()
                                    .commit_channel_handoff(token, &href);
                            }
                            navigate_after_send(&href, Default::default());
                        }
                        Err(_) => {
                            if let Some(token) = started.handoff {
                                expect_context::<super::artifacts::ArtifactActions>()
                                    .cancel_channel_handoff(token);
                            }
                            notice.set(Some(SubmissionNotice::NavigationFailed));
                        }
                    }
                }
                Err(failure) => {
                    let StartFailure {
                        attempt,
                        kind,
                        error,
                    } = *failure;
                    match kind {
                        StartFailureKind::CreateUncertain => {
                            uncertain_create.set(true);
                            notice.set(None);
                        }
                        StartFailureKind::CreateDefinite | StartFailureKind::BeginDefinite => {
                            resumable.set(None);
                            frozen_model_agent.set(None);
                            let rejected = definite_notice(error);
                            if rejected == SubmissionNotice::Conflict {
                                model_composer.directory_reload();
                                model_composer_v2.reload();
                            }
                            notice.set(Some(rejected));
                        }
                        StartFailureKind::BeginUnknown => {
                            resumable.set(Some(attempt));
                            begin_unknown.set(true);
                            notice.set(None);
                        }
                        StartFailureKind::Blocked => submission_blocked.set(true),
                    }
                }
            }
            submitting.set(false);
        });
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (prior_attempt, fresh);
            submitting.set(false);
            notice.set(Some(SubmissionNotice::Rejected));
        }
    });

    let show_channels = {
        let sidebar = use_sidebar();
        UnsyncCallback::new(move |_| sidebar.show_history())
    };
    let model = ComposerModel::Channel {
        v1: model_composer,
        v2: model_composer_v2,
        use_v2,
    };
    let active_model_status = Signal::derive(move || {
        if use_v2.get() {
            model_composer_v2.selection_status()
        } else {
            model_composer.selection_status()
        }
    });
    let notices = Signal::derive(move || {
        let mut notices = Vec::new();
        if uncertain_create.get() {
            notices.push(create_uncertain_notice(i18n, show_channels));
        }
        if begin_unknown.get() {
            notices.push(SlotNotice::new(
                NoticeTone::Error,
                t_string!(i18n, channels.begin_unknown),
            ));
        }
        if submission_blocked.get() {
            notices.push(
                SlotNotice::new(
                    NoticeTone::Error,
                    t_string!(i18n, channels.submission_blocked),
                )
                .linked(
                    submissions
                        .barrier()
                        .and_then(|barrier| barrier.href())
                        .unwrap_or_else(|| "/".to_owned()),
                ),
            );
        }
        notices.extend(submission_slot_notice(
            i18n,
            notice.get(),
            active_model_status.get(),
            show_channels,
        ));
        if load_error.get() || recipient_restore_missing.get() {
            notices.push(SlotNotice::new(
                NoticeTone::Error,
                t_string!(i18n, channels.recipient_load_error),
            ));
        }
        notices.extend(choice_notices(
            i18n,
            model,
            skill_composer,
            inputs_locked.get(),
        ));
        notices
    });
    let send_action = ComposerAction {
        disabled: send_disabled,
        loading: submitting.into(),
        label: Signal::derive(move || {
            if begin_unknown.get() {
                t_string!(i18n, channels.retry_original).to_owned()
            } else {
                t_string!(i18n, channels.composer_send).to_owned()
            }
        }),
        run: send,
    };

    view! {
        <PageShell width=PageWidth::Chat>
            <div class="ob-channel-new">
                <AssistantIdentity profile=Signal::derive(move || selected_profile.get()) title=move || t_string!(i18n, channels.recipient_placeholder).to_owned() description=move || t_string!(i18n, channels.new_intro).to_owned()/>
                <Show when=move || loading.get()>
                    <div class="ob-loading" role="status">{move || t!(i18n, common.loading)}</div>
                </Show>
                <div class="ob-home-footer">
                <StatusSlot notices/>
                <ComposerFrame busy=Signal::derive(move || submitting.get())>
                    <Textarea
                        value=draft
                        id="channel-new-message"
                        aria_label=move || t_string!(i18n, channels.composer_placeholder).to_owned()
                        placeholder=move || t_string!(i18n, channels.composer_placeholder).to_owned()
                        disabled=inputs_locked
                        combobox_controls="channel-skill-results"
                        combobox_open=skill_composer.open
                        active_descendant=skill_composer.active_descendant
                        on_keydown=UnsyncCallback::new(move |event| skill_composer.keyboard(event))
                        on_submit=send
                    />
                    <ComposerControls model skills=skill_composer disabled=inputs_locked send=send_action>
                        <div class="ob-channel-new-recipient">
                            <RecipientField
                                agents=Signal::derive(move || {
                                    let restoring = resumable.get().is_some() || uncertain_create.get();
                                    if restoring && (loading.get() || load_error.get() || recipient_restore_missing.get()) {
                                        Vec::new()
                                    } else {
                                        agents.get()
                                    }
                                })
                                selected
                                aria_label=move || t_string!(i18n, channels.recipient_label).to_owned()
                                placeholder=move || t_string!(i18n, channels.recipient_placeholder).to_owned()
                                empty_label=move || t_string!(i18n, channels.recipient_empty).to_owned()
                                disabled=inputs_locked
                                on_select=select
                            />
                            <Show when=move || resumable.get().is_some() || uncertain_create.get()>
                                <p class="ob-chat-note" role="note">
                                    <strong>{move || t!(i18n, channels.recipient_label)}</strong>
                                    {move || {
                                        if loading.get() {
                                            return t_string!(i18n, common.loading).to_owned();
                                        }
                                        let frozen_agent = resumable.get().map(|attempt| attempt.agent_id).or_else(|| submissions.create_unknown(SubmissionSource::ChannelNew).map(|intent| intent.agent_id));
                                        frozen_agent.and_then(|id| agents.get().into_iter().find(|profile| profile.id == id).map(|profile| profile.name)).unwrap_or_else(|| t_string!(i18n, common.unknown).to_owned())
                                    }}
                                </p>
                            </Show>
                        </div>
                    </ComposerControls>
                </ComposerFrame>
                <DraftSuggestions on_choose=UnsyncCallback::new(move |text| { if !inputs_locked.get_untracked() { draft.set(text); } }) disabled=inputs_locked/>
                </div>
            </div>
        </PageShell>
    }
}

/// Resolve the requested recipient from the shell directory; only an assistant it does not list
/// is read on its own.
fn install_recipient_loader(
    query: Memo<leptos_router::params::ParamsMap>,
    directory: AgentDirectory,
    unlisted: RwSignal<Option<AgentProfile>>,
    selected: RwSignal<Option<String>>,
    selected_profile: RwSignal<Option<AgentProfile>>,
    loading: RwSignal<bool>,
    load_error: RwSignal<bool>,
) {
    #[cfg(target_arch = "wasm32")]
    Effect::new(move |_| {
        let requested = query.get().get("agent");
        let directory_loading = directory.loading.get();
        selected.set(requested.clone());
        selected_profile.set(None);
        load_error.set(false);
        loading.set(true);
        if directory_loading {
            return;
        }
        let Some(agent_id) = requested else {
            load_error.set(directory.failed.get_untracked());
            loading.set(false);
            return;
        };
        let listed = directory.agents.with_untracked(|agents| {
            agents
                .iter()
                .find(|agent| agent.id.as_str() == agent_id)
                .cloned()
        });
        if let Some(profile) = listed {
            selected_profile.set(Some(profile));
            loading.set(false);
            return;
        }
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            match load_agent(&agent_id).await {
                Ok(profile) => {
                    unlisted.set(Some(profile.clone()));
                    selected_profile.set(Some(profile));
                }
                Err(_) => load_error.set(true),
            }
            loading.set(false);
        });
    });
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (
        query,
        directory,
        unlisted,
        selected,
        selected_profile,
        loading,
        load_error,
    );
}

#[cfg(test)]
mod tests {
    use openmybot_contracts::ids::{ChannelId, ThreadId};

    use super::*;

    #[test]
    fn display_classification_never_labels_known_rejections_as_unknown() {
        assert_eq!(
            definite_notice(Some(ApiError::Conflict)),
            SubmissionNotice::Conflict
        );
        assert_eq!(
            definite_notice(Some(ApiError::RunCostBudgetUnpriced)),
            SubmissionNotice::UnpricedBudget
        );
        for error in [
            None,
            Some(ApiError::Unauthorized),
            Some(ApiError::Forbidden),
            Some(ApiError::NotFound),
            Some(ApiError::BadRequest),
        ] {
            assert_eq!(definite_notice(error), SubmissionNotice::Rejected);
        }
        assert_eq!(
            model_notice(ModelSelectionStatus::AgentConflict),
            Some(SubmissionNotice::ModelAgentConflict)
        );
        for status in [
            ModelSelectionStatus::Loading,
            ModelSelectionStatus::DirectoryFailed,
            ModelSelectionStatus::Unavailable,
        ] {
            assert_eq!(
                model_notice(status),
                Some(SubmissionNotice::ModelSelectionUnavailable)
            );
        }
        assert_eq!(model_notice(ModelSelectionStatus::AgentDefault), None);
        assert_eq!(model_notice(ModelSelectionStatus::Ready), None);
    }

    #[test]
    fn retry_identity_is_unchanged_when_the_channel_becomes_known() {
        let original = StartAttempt {
            source: SubmissionSource::ChannelNew,
            selected_skill_slugs: vec!["review".to_owned()],
            model_selection: Some(RunModelSelection {
                connection_id: "01991389-7380-7000-8000-000000000001".into(),
                expected_revision: 1,
            }),
            model_selection_v2: None,
            thinking_effort: None,
            agent_id: BotId::new("agent-1"),
            message: "hello".to_owned(),
            run_id: RunId::new("run-1"),
            channel: None,
        };
        let mut resumed = original.clone();
        resumed.channel = Some(ChannelDetail {
            id: ChannelId::new("channel-1"),
            name: "Agent One".to_owned(),
            agent_ids: vec![BotId::new("agent-1")],
            thread_id: Some(ThreadId::new("thread-1")),
            active: true,
        });
        assert_eq!(resumed.agent_id, original.agent_id);
        assert_eq!(resumed.message, original.message);
        assert_eq!(resumed.run_id, original.run_id);
        assert_eq!(resumed.model_selection, original.model_selection);
    }

    #[test]
    fn channel_new_handoff_ack_missing_and_observed_active_are_not_receipts() {
        let channel = ChannelDetail {
            id: ChannelId::new("channel-1"),
            name: "Native channel".into(),
            agent_ids: vec![BotId::new("bot")],
            thread_id: Some(ThreadId::new("019a7778-abcd-8abc-8abc-0123456789ab")),
            active: true,
        };
        let attempt = StartAttempt {
            source: SubmissionSource::ChannelNew,
            agent_id: BotId::new("bot"),
            message: " 你好\n".into(),
            run_id: RunId::new("opaque run"),
            channel: Some(channel.clone()),
            selected_skill_slugs: Vec::new(),
            model_selection: None,
            model_selection_v2: None,
            thinking_effort: None,
        };
        let observed = StartedChannel::observed(attempt.clone(), channel.clone());
        assert!(observed.ack.is_none());
        assert!(observed.handoff.is_none());
        let packet = serde_json::json!({
            "threadId": channel.thread_id.as_ref().unwrap().as_str(),
            "runId": "opaque run", "messageSequence": 0,
            "eventSequence": 0, "replayed": false
        });
        let ack: openmybot_contracts::command::ThreadRunStarted =
            serde_json::from_value(packet.clone()).unwrap();
        let started = StartedChannel::acknowledged(attempt.clone(), channel, ack, None);
        assert_eq!(started.ack.as_ref().unwrap().message_sequence, 0);
        assert_eq!(started.ack.as_ref().unwrap().event_sequence, 0);
        assert_eq!(started.attempt, attempt);
        assert!(started.handoff.is_none());
        for field in ["messageSequence", "eventSequence"] {
            let mut missing = packet.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(
                serde_json::from_value::<openmybot_contracts::command::ThreadRunStarted>(missing)
                    .is_err()
            );
            let mut null = packet.clone();
            null[field] = serde_json::Value::Null;
            assert!(
                serde_json::from_value::<openmybot_contracts::command::ThreadRunStarted>(null)
                    .is_err()
            );
        }
    }

    #[test]
    fn submission_slot_notice_keeps_auto_route_conflict_and_default_missing_unfiltered() {
        assert_eq!(
            resolve_submission_notice_kind(
                SubmissionNotice::ModelAgentConflict,
                ModelSelectionStatus::Ready
            ),
            None
        );
        assert_eq!(
            resolve_submission_notice_kind(
                SubmissionNotice::ModelAgentConflict,
                ModelSelectionStatus::AgentConflict
            ),
            Some(SubmissionNotice::ModelAgentConflict)
        );
        assert_eq!(
            resolve_submission_notice_kind(
                SubmissionNotice::ModelSelectionUnavailable,
                ModelSelectionStatus::AgentDefault
            ),
            None
        );
        assert_eq!(
            resolve_submission_notice_kind(
                SubmissionNotice::AutoRouteRemoteConflict,
                ModelSelectionStatus::Ready
            ),
            Some(SubmissionNotice::AutoRouteRemoteConflict)
        );
        assert_eq!(
            resolve_submission_notice_kind(
                SubmissionNotice::DefaultModelMissing,
                ModelSelectionStatus::AgentDefault
            ),
            Some(SubmissionNotice::DefaultModelMissing)
        );
    }
}
