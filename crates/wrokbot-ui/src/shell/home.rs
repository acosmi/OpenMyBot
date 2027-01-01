//! Root Home Composer: structured mention, confirmed routing, and durable first message.

use leptos::prelude::*;
use leptos_router::hooks::use_navigate;
use openmybot_contracts::agent::AgentProfile;
#[cfg(test)]
use openmybot_contracts::agent::AgentVisibility;
#[cfg(any(target_arch = "wasm32", test))]
use openmybot_contracts::command::ThreadConversationSnapshot;
use openmybot_contracts::command::ThreadRunAnchor;
use openmybot_contracts::ids::{BotId, RunId, ThreadId};
use openmybot_contracts::model_connections::RunModelSelection;
use openmybot_contracts::text::trim_ecmascript;
use openmybot_contracts::versioned_model_selection::RunModelSelectionV2;

#[cfg(any(target_arch = "wasm32", test))]
use crate::api::ApiError;
use crate::api::bot_chat_href;
#[cfg(target_arch = "wasm32")]
use crate::api::{
    begin_thread_run_with_skills_and_model, load_thread_conversation, mint_run_id, mint_thread_id,
    route_channel_message, submit_thread_input,
};
use crate::dom_id::bounded_dom_token;
use crate::features::agents::{AgentDirectory, use_agent_directory};
use crate::features::bot_threads::model::ModelComposerV2;
#[cfg(target_arch = "wasm32")]
use crate::features::bot_threads::submit::{
    AcceptedInput, DirectSubmissionOutcome, submit_direct_input, v2_body,
};
#[cfg(target_arch = "wasm32")]
use crate::features::bot_threads::use_bot_work;
use crate::features::channels::composer::controls::{
    ComposerAction, ComposerControls, ComposerModel, choice_notices,
};
#[cfg(target_arch = "wasm32")]
use crate::features::channels::composer::model_intents::{
    RunIntent, RunRecovery, is_definite_rejection,
};
use crate::features::channels::composer::model_intents::{RunSubmissionActions, SubmissionSource};
use crate::features::channels::composer::models::ModelComposer;
use crate::features::channels::composer::presentation::{
    AssistantIdentity, ComposerFrame, DraftSuggestions,
};
use crate::features::channels::composer::skills::SkillComposer;
use crate::features::channels::composer::status::{SlotNotice, StatusSlot};
#[cfg(target_arch = "wasm32")]
use crate::features::channels::conversation::read_back_direct_input;
#[cfg(target_arch = "wasm32")]
use crate::features::channels::new::definite_notice;
use crate::features::channels::new::{SubmissionNotice, model_notice, submission_slot_notice};
use crate::features::layout::{PageShell, PageWidth};
use crate::i18n::{t, t_string, use_i18n};
use crate::primitives::{
    Avatar, AvatarSize, NoticeTone, Select, SelectContent, SelectItem, SelectTrigger, Textarea,
    bot_mascot_src, use_sidebar,
};
use crate::runtime_capabilities::{HomeModelReadiness, RuntimeCapabilitiesDirectory};
use crate::shell::layout::set_shell_title;

/// One direct-Bot first-message attempt frozen on `/` across an unknown-receipt retry.
#[derive(Clone, Debug, PartialEq, Eq)]
struct HomeDirectAttempt {
    thread_id: ThreadId,
    run_id: RunId,
    agent_id: BotId,
    message: String,
    selected_skill_slugs: Vec<String>,
    model_selection: Option<RunModelSelection>,
    model_selection_v2: Option<RunModelSelectionV2>,
    thinking_effort: Option<openmybot_contracts::thinking_effort::ThinkingEffort>,
}

#[cfg(any(target_arch = "wasm32", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HomeRetryReadFact {
    Original,
    Absent,
    Other,
}

#[cfg(any(target_arch = "wasm32", test))]
fn home_retry_read_fact(
    snapshot: &ThreadConversationSnapshot,
    run_id: &RunId,
) -> HomeRetryReadFact {
    match snapshot.active_run_id.as_ref() {
        Some(active) if active == run_id => HomeRetryReadFact::Original,
        Some(_) => HomeRetryReadFact::Other,
        None => HomeRetryReadFact::Absent,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MentionSelection {
    agent_id: BotId,
    display_text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ActiveMention {
    start: usize,
    query: String,
}

/// First-message Home route with confirmed automatic routing and explicit `@` choice.
#[component]
pub fn HomePage() -> impl IntoView {
    let i18n = use_i18n();
    let navigate = use_navigate();
    let directory = use_agent_directory();
    set_shell_title(move || vec![t_string!(i18n, shell.nav_chat).to_owned()]);
    let AgentDirectory {
        agents,
        loading,
        failed: load_error,
        ..
    } = directory;
    let draft = RwSignal::new(String::new());
    let agent_picker_open = RwSignal::new(false);
    let selected_mention = RwSignal::new(None::<MentionSelection>);
    let frozen_model_agent = RwSignal::new(None::<BotId>);
    let skill_composer = SkillComposer::new(
        draft,
        Signal::derive(move || selected_mention.get().map(|s| s.agent_id)),
        "home-message",
    );
    let supports_explicit = Signal::derive(move || {
        let agent_id = frozen_model_agent
            .get()
            .or_else(|| selected_mention.get().map(|selection| selection.agent_id));
        match agent_id {
            Some(agent_id) => supports_explicit_model(&agents.get(), &agent_id),
            None => agents
                .get()
                .iter()
                .any(|agent| valid_home_agent(agent) && agent.endpoint.is_none()),
        }
    });
    let model_agent = Signal::derive(move || {
        frozen_model_agent
            .get()
            .or_else(|| selected_mention.get().map(|selection| selection.agent_id))
    });
    let model_composer = ModelComposer::new(supports_explicit, model_agent);
    let model_composer_v2 = ModelComposerV2::new_for_channel(supports_explicit, model_agent);
    let caps = use_context::<RuntimeCapabilitiesDirectory>();
    let submitting = RwSignal::new(false);
    let notice = RwSignal::new(None::<SubmissionNotice>);
    let begin_unknown = RwSignal::new(false);
    let submission_blocked = RwSignal::new(false);
    let resumable = RwSignal::new(None::<HomeDirectAttempt>);
    let submissions = expect_context::<RunSubmissionActions>();
    let use_v2 = Signal::derive(move || {
        if let Some(attempt) = resumable.get() {
            if attempt.model_selection_v2.is_some() {
                return true;
            }
            if attempt.model_selection.is_some() {
                return false;
            }
        }
        caps.is_some_and(RuntimeCapabilitiesDirectory::picker_v2_enabled)
    });

    Effect::new(move |_| {
        if resumable.get_untracked().is_none()
            && let Some(recovery) = submissions.run_unknown_for_source(SubmissionSource::Home)
            && recovery.channel.is_none()
            && recovery.intent.anchor == ThreadRunAnchor::DirectBot
            && let Some(thread_id) = recovery.intent.thread_id.clone()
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
            if let Some(agent) = agents
                .get()
                .into_iter()
                .find(|agent| agent.id == intent.agent_id)
            {
                selected_mention.set(Some(MentionSelection {
                    agent_id: agent.id,
                    display_text: agent.name,
                }));
            }
            resumable.set(Some(HomeDirectAttempt {
                thread_id,
                run_id: intent.run_id,
                agent_id: intent.agent_id,
                message: intent.message,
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
            .run_unknown_for_source(SubmissionSource::Home)
            .is_some();
        submission_blocked.set(!owns_barrier && submissions.has_barrier());
    });

    let has_agents = Memo::new(move |_| agents.get().iter().any(valid_home_agent));
    let active =
        Memo::new(move |_| unselected_mention(&draft.get(), selected_mention.get().as_ref()));
    let suggestions = Memo::new(move |_| {
        active.get().map_or_else(Vec::new, |active| {
            mention_candidates(&agents.get(), &active.query)
        })
    });
    Effect::new(move |_| {
        let text = draft.get();
        if selected_mention
            .get_untracked()
            .as_ref()
            .is_some_and(|selection| !selection_is_present(&text, selection))
        {
            selected_mention.set(None);
            if frozen_model_agent.get_untracked().is_none()
                && agents.with_untracked(|list| {
                    list.iter()
                        .any(|agent| valid_home_agent(agent) && agent.endpoint.is_none())
                })
            {
                model_composer.rebind_local_agent(None);
                model_composer_v2.rebind_local_agent(None);
            }
        }
    });

    let inputs_locked = Signal::derive(move || {
        submitting.get() || resumable.get().is_some() || submission_blocked.get()
    });
    let choose_mention = UnsyncCallback::new(move |agent: AgentProfile| {
        if inputs_locked.get_untracked() {
            return;
        }
        let current = draft.get_untracked();
        let previous = selected_mention.get_untracked();
        if let Some(updated) = insert_mention(&current, previous.as_ref(), &agent) {
            let new_agent_id = agent.id.clone();
            let is_builtin = agent.endpoint.is_none();
            draft.set(updated);
            selected_mention.set(Some(MentionSelection {
                agent_id: agent.id,
                display_text: agent.name,
            }));
            if is_builtin {
                model_composer.rebind_local_agent(Some(new_agent_id.clone()));
                model_composer_v2.rebind_local_agent(Some(new_agent_id));
            }
        }
    });

    let assistant_picker_value = RwSignal::new(None::<String>);
    Effect::new(move |_| {
        assistant_picker_value.set(
            selected_mention
                .get()
                .map(|selected| home_assistant_option_value(selected.agent_id.as_str())),
        );
        if inputs_locked.get() {
            agent_picker_open.set(false);
        }
    });
    let choose_assistant = UnsyncCallback::new(move |value: Option<String>| {
        if inputs_locked.get_untracked() {
            return;
        }
        if let Some(agent) = resolve_home_assistant(&agents.get_untracked(), value.as_deref()) {
            let text = draft.get_untracked();
            if active_mention(&text).is_none() {
                draft.set(format!("{text} @"));
            }
            choose_mention.run(agent);
        }
    });
    let send_disabled = Signal::derive(move || {
        submitting.get()
            || submission_blocked.get()
            || (resumable.get().is_none()
                && (!has_agents.get()
                    || !home_has_task(&draft.get(), selected_mention.get().as_ref())
                    || skill_composer.invalid.get()))
    });
    let mention_open = Signal::derive(move || active.get().is_some() && !inputs_locked.get());

    #[cfg(target_arch = "wasm32")]
    let send_navigate = navigate;
    #[cfg(target_arch = "wasm32")]
    let bot_work = use_bot_work();
    #[cfg(target_arch = "wasm32")]
    let observed_runs =
        use_context::<crate::features::channels::run_observation::ObservedRunDirectory>();
    #[cfg(not(target_arch = "wasm32"))]
    let _ = navigate;
    let send = UnsyncCallback::new(move |_| {
        if send_disabled.get_untracked() {
            return;
        }
        let prior_attempt = resumable.get_untracked();
        if prior_attempt.is_none() {
            frozen_model_agent.set(None);
        }
        let fresh = if prior_attempt.is_none() {
            if !has_agents.get_untracked() {
                return;
            }
            let message = draft.get_untracked();
            if !home_has_task(&message, selected_mention.get_untracked().as_ref()) {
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
            let explicit = selected_agent_id(&message, selected_mention.get_untracked().as_ref());
            Some((
                message,
                skill_composer.selected.get_untracked(),
                model_selection,
                model_selection_v2,
                thinking_effort,
                explicit,
                agents.get_untracked(),
            ))
        } else {
            None
        };
        submitting.set(true);
        notice.set(None);
        begin_unknown.set(false);
        submission_blocked.set(false);
        #[cfg(target_arch = "wasm32")]
        {
            let navigate_after_send = send_navigate.clone();
            leptos::task::spawn_local_scoped_with_cancellation(async move {
                let retry_unknown = prior_attempt.is_some();
                let attempt = match prior_attempt {
                    Some(attempt) => attempt,
                    None => {
                        let (
                            message,
                            selected_skill_slugs,
                            model_selection,
                            model_selection_v2,
                            thinking_effort,
                            explicit,
                            roster,
                        ) = fresh.expect("fresh attempt");
                        let recipient =
                            resolve_home_recipient(&message, explicit.as_ref(), &roster).await;
                        let agent_id = match recipient {
                            Ok(id) => id,
                            Err(_) => {
                                notice.set(Some(SubmissionNotice::RoutingFailed));
                                submitting.set(false);
                                return;
                            }
                        };
                        let target_is_builtin = supports_explicit_model(&roster, &agent_id);
                        if (model_selection.is_some() || model_selection_v2.is_some())
                            && !target_is_builtin
                        {
                            notice.set(Some(SubmissionNotice::AutoRouteRemoteConflict));
                            submitting.set(false);
                            return;
                        }
                        if let Some(caps) = caps
                            && crate::features::channels::composer::model_preference::requires_explicit_model_because_default_missing(
                                crate::api::desktop_transport::is_tauri_host(),
                                caps.status.get_untracked(),
                                caps.entry_untracked(
                                    openmybot_contracts::runtime_capabilities::RuntimeCapabilityId::AgentTools,
                                ),
                                target_is_builtin,
                                model_selection.is_some() || model_selection_v2.is_some(),
                            )
                        {
                            notice.set(Some(SubmissionNotice::DefaultModelMissing));
                            submitting.set(false);
                            return;
                        }
                        let thread_id = match mint_thread_id().await {
                            Ok(id) => id,
                            Err(_) => {
                                notice.set(Some(SubmissionNotice::Rejected));
                                submitting.set(false);
                                return;
                            }
                        };
                        let attempt = HomeDirectAttempt {
                            thread_id,
                            run_id: mint_run_id(),
                            agent_id,
                            message,
                            selected_skill_slugs,
                            model_selection,
                            model_selection_v2,
                            thinking_effort,
                        };
                        // Route selection, thread id, and run identity are now fixed. Retries
                        // never reroute or mint a second thread.
                        resumable.set(Some(attempt.clone()));
                        attempt
                    }
                };
                let recovery = RunRecovery {
                    source: SubmissionSource::Home,
                    intent: RunIntent {
                        thread_id: Some(attempt.thread_id.clone()),
                        run_id: attempt.run_id.clone(),
                        agent_id: attempt.agent_id.clone(),
                        anchor: ThreadRunAnchor::DirectBot,
                        message: attempt.message.clone(),
                        selected_skill_slugs: attempt.selected_skill_slugs.clone(),
                        model_selection: attempt.model_selection.clone(),
                        model_selection_v2: attempt.model_selection_v2.clone(),
                        thinking_effort: attempt.thinking_effort,
                    },
                    channel: None,
                };
                let complete_start = |accepted: HomeDirectAttempt| {
                    if let Some(runs) = observed_runs {
                        runs.record(
                            accepted.thread_id.clone(),
                            crate::features::channels::run_observation::RunObservation::running(
                                accepted.run_id.clone(),
                                String::new(),
                            ),
                        );
                    }
                    bot_work.open_after_start(&accepted.agent_id, &accepted.thread_id);
                    let href = bot_chat_href(accepted.agent_id.as_str());
                    resumable.set(Some(accepted));
                    submitting.set(false);
                    match href {
                        Ok(href) => navigate_after_send(&href, Default::default()),
                        Err(_) => notice.set(Some(SubmissionNotice::NavigationFailed)),
                    }
                };
                if let Some(selection_v2) = attempt.model_selection_v2.as_ref() {
                    let body = v2_body(
                        &attempt.run_id,
                        &attempt.agent_id,
                        &attempt.message,
                        &attempt.selected_skill_slugs,
                        selection_v2,
                        attempt.thinking_effort,
                    );
                    let outcome = submit_direct_input(
                        submissions,
                        &recovery,
                        retry_unknown,
                        async {
                            submit_thread_input(&attempt.thread_id, &body)
                                .await
                                .map(|reply| AcceptedInput::from_outcome(&reply))
                        },
                        read_back_direct_input(&attempt.thread_id, &attempt.run_id),
                    )
                    .await;
                    match outcome {
                        DirectSubmissionOutcome::Accepted(_) => complete_start(attempt),
                        DirectSubmissionOutcome::Failed(error) => {
                            if is_definite_rejection(error) {
                                resumable.set(None);
                                frozen_model_agent.set(None);
                                let rejected = definite_notice(Some(error));
                                if rejected == SubmissionNotice::Conflict {
                                    model_composer.directory_reload();
                                    model_composer_v2.reload();
                                }
                                notice.set(Some(rejected));
                            } else {
                                resumable.set(Some(attempt));
                                begin_unknown.set(true);
                                notice.set(None);
                            }
                            submitting.set(false);
                        }
                        DirectSubmissionOutcome::Blocked => {
                            if !retry_unknown {
                                resumable.set(None);
                            }
                            submission_blocked.set(true);
                            submitting.set(false);
                        }
                    }
                    return;
                }
                if retry_unknown {
                    if submissions
                        .run_unknown_for_source(SubmissionSource::Home)
                        .as_ref()
                        != Some(&recovery)
                    {
                        submission_blocked.set(true);
                        submitting.set(false);
                        return;
                    }
                    match load_thread_conversation(&attempt.thread_id).await {
                        Ok(snapshot) => match home_retry_read_fact(&snapshot, &attempt.run_id) {
                            HomeRetryReadFact::Original => {
                                if submissions.acknowledge_observed(
                                    &attempt.thread_id,
                                    &ThreadRunAnchor::DirectBot,
                                    &attempt.agent_id,
                                    &attempt.run_id,
                                ) {
                                    complete_start(attempt);
                                } else {
                                    submission_blocked.set(true);
                                    submitting.set(false);
                                }
                                return;
                            }
                            HomeRetryReadFact::Other => {
                                resumable.set(Some(attempt));
                                begin_unknown.set(true);
                                notice.set(Some(SubmissionNotice::Conflict));
                                submitting.set(false);
                                return;
                            }
                            // Unmaterialized threads return an empty 200 snapshot; fall through to
                            // idempotent `run_id` replay on `BeginThreadRun(DirectBot)`.
                            HomeRetryReadFact::Absent => {}
                        },
                        Err(_) => {
                            resumable.set(Some(attempt));
                            begin_unknown.set(true);
                            notice.set(None);
                            submitting.set(false);
                            return;
                        }
                    }
                }
                let Some(ticket) = submissions.start_run(&recovery, retry_unknown) else {
                    if !retry_unknown {
                        resumable.set(None);
                    }
                    submission_blocked.set(true);
                    submitting.set(false);
                    return;
                };
                let result = begin_thread_run_with_skills_and_model(
                    &attempt.thread_id,
                    &attempt.agent_id,
                    &attempt.run_id,
                    ThreadRunAnchor::DirectBot,
                    &attempt.message,
                    &attempt.selected_skill_slugs,
                    attempt.model_selection.as_ref(),
                    attempt.thinking_effort,
                )
                .await;
                match result {
                    Ok(_) => {
                        ticket.accepted();
                        complete_start(attempt);
                    }
                    Err(error) => {
                        ticket.failed(error);
                        if is_definite_rejection(error) {
                            resumable.set(None);
                            frozen_model_agent.set(None);
                            let rejected = definite_notice(Some(error));
                            if rejected == SubmissionNotice::Conflict {
                                model_composer.directory_reload();
                                model_composer_v2.reload();
                            }
                            notice.set(Some(rejected));
                        } else {
                            resumable.set(Some(attempt));
                            begin_unknown.set(true);
                            notice.set(None);
                        }
                        submitting.set(false);
                    }
                }
            });
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (prior_attempt, fresh);
            submitting.set(false);
            notice.set(Some(SubmissionNotice::Rejected));
        }
    });
    let submit_or_choose = UnsyncCallback::new(move |_| {
        if active.get_untracked().is_some()
            && let Some(agent) = suggestions.get_untracked().into_iter().next()
        {
            choose_mention.run(agent);
            return;
        }
        send.run(());
    });
    let retry_agents = UnsyncCallback::new(move |_| directory.refresh());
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
        if load_error.get() {
            notices.push(
                SlotNotice::new(NoticeTone::Error, t_string!(i18n, home.agents_load_error))
                    .with_button(t_string!(i18n, common.retry), retry_agents),
            );
        }
        notices.extend(choice_notices(
            i18n,
            model,
            skill_composer,
            inputs_locked.get(),
        ));
        if !loading.get() && !load_error.get() && !has_agents.get() {
            notices.push(
                SlotNotice::new(NoticeTone::Caution, t_string!(i18n, home.no_agents))
                    .blocking()
                    .linked("/agents".to_owned()),
            );
        }
        notices
    });

    let identity = Signal::derive(move || {
        let selected = frozen_model_agent
            .get()
            .or_else(|| selected_mention.get().map(|mention| mention.agent_id));
        selected.and_then(|id| agents.get().into_iter().find(|agent| agent.id == id))
    });
    let suggest = UnsyncCallback::new(move |text: String| {
        if !inputs_locked.get_untracked() {
            let prefix = selected_mention
                .get_untracked()
                .map_or_else(String::new, |selected| {
                    format!("@{} ", selected.display_text)
                });
            draft.set(format!("{prefix}{text}"));
        }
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
            <div class="ob-home">
                <AssistantIdentity profile=identity title=move || t_string!(i18n, home.auto_assistant).to_owned() description=move || t_string!(i18n, home.auto_description).to_owned()/>
                <Show when=move || loading.get()>
                    <div class="ob-loading" role="status">{move || t!(i18n, common.loading)}</div>
                </Show>
                <div class="ob-home-footer">
                <StatusSlot notices/>
                <ComposerFrame busy=Signal::derive(move || submitting.get())>
                    <Textarea
                        value=draft
                        id="home-message"
                        aria_label=move || t_string!(i18n, channels.composer_placeholder).to_owned()
                        placeholder=move || t_string!(i18n, home.placeholder).to_owned()
                        disabled=inputs_locked
                        combobox_controls=Signal::derive(move || if skill_composer.open.get() { "channel-skill-results".to_owned() } else { "home-mention-results".to_owned() })
                        combobox_open=Signal::derive(move || mention_open.get() || skill_composer.open.get())
                        active_descendant=skill_composer.active_descendant
                        on_keydown=UnsyncCallback::new(move |event| skill_composer.keyboard(event))
                        on_submit=submit_or_choose
                    />
                    <Show when=move || mention_open.get()>
                        <div
                            id="home-mention-results"
                            class="ob-home-mention-results"
                            role="listbox"
                            aria-label=move || t_string!(i18n, home.mention_results).to_owned()
                        >
                            <Show
                                when=move || !suggestions.get().is_empty()
                                fallback=move || view! {
                                    <p>{move || t!(i18n, home.mention_empty)}</p>
                                }
                            >
                                <For
                                    each=move || suggestions.get()
                                    key=|agent| agent.id.clone()
                                    children=move |agent| {
                                        let selected_id = agent.id.clone();
                                        let activate_agent = agent.clone();
                                        let avatar_seed = agent.avatar_seed.clone();
                                        let avatar_name = agent.name.clone();
                                        let name = agent.name;
                                        let role = agent.role_description;
                                        view! {
                                            <button
                                                type="button"
                                                role="option"
                                                aria-selected=move || selected_mention.get().as_ref().is_some_and(|selection| {
                                                    selection.agent_id == selected_id
                                                }).to_string()
                                                on:click=move |_| choose_mention.run(activate_agent.clone())
                                            >
                                                <span aria-hidden="true">
                                                    <Avatar
                                                        principal_id=avatar_seed.clone()
                                                        name=avatar_name.clone()
                                                        image_src=bot_mascot_src(&avatar_seed, Some(&avatar_name))
                                                        size=AvatarSize::Small
                                                    />
                                                </span>
                                                <span>
                                                    <strong>{name.clone()}</strong>
                                                    <small>{role.clone()}</small>
                                                </span>
                                            </button>
                                        }
                                    }
                                />
                            </Show>
                        </div>
                    </Show>
                    <ComposerControls model skills=skill_composer disabled=inputs_locked send=send_action>
                        <Select id="home-agent-picker" open=agent_picker_open value=assistant_picker_value disabled=inputs_locked on_value_change=choose_assistant>
                            <SelectTrigger aria_label=move || t_string!(i18n, home.choose_agent).to_owned() placeholder=move || t_string!(i18n, home.choose_agent).to_owned()/>
                            <SelectContent>
                                <For each=move || { agents.get().into_iter().filter(valid_home_agent).collect::<Vec<_>>() } key=|agent| agent.id.clone() children=move |agent| {
                                    let option_id = home_assistant_option_id(agent.id.as_str());
                                    let option_value = home_assistant_option_value(agent.id.as_str());
                                    let label = agent.name.clone();
                                    view! { <SelectItem id=option_id value=option_value label=label disabled=inputs_locked>
                                        <strong>{agent.name}</strong><small>{agent.role_description}</small>
                                        {agent.endpoint.is_some().then(|| view! { <small>{move || t!(i18n, shell.remote_agent)}</small> })}
                                    </SelectItem> }
                                }/>
                                <a class="ob-composer-menu-link" href="/agents">{move || t!(i18n, home.explore_agents)}</a>
                            </SelectContent>
                        </Select>
                    </ComposerControls>
                </ComposerFrame>
                {move || match caps.map_or(HomeModelReadiness::Hidden, RuntimeCapabilitiesDirectory::home_readiness) {
                    HomeModelReadiness::Hidden | HomeModelReadiness::Ready => ().into_any(),
                    HomeModelReadiness::Unconfigured => view! {
                        <div class="ob-home-status-row">
                            <a class="ob-status-pill" data-state="unconfigured" href="/settings/models">
                                <span class="ob-status-dot" aria-hidden="true" />
                                <span>{move || t!(i18n, home.status_unconfigured)}</span>
                            </a>
                        </div>
                    }.into_any(),
                }}
                <DraftSuggestions on_choose=suggest disabled=inputs_locked/>
                </div>
            </div>
        </PageShell>
    }
}

#[cfg(target_arch = "wasm32")]
async fn resolve_home_recipient(
    message: &str,
    explicit: Option<&BotId>,
    roster: &[AgentProfile],
) -> Result<BotId, ApiError> {
    if let Some(explicit) = explicit {
        // The person already chose. The request exists only to record that fact; fixed-upstream
        // behavior does not let an audit transport failure overturn their recipient choice.
        _ = route_channel_message(message, Some(explicit)).await;
        return confirmed_home_recipient(roster, explicit.clone());
    }
    match route_channel_message(message, None).await {
        Ok(decision) => confirmed_home_recipient(roster, decision.agent_id),
        Err(error) => Err(error),
    }
}

#[cfg(any(target_arch = "wasm32", test))]
fn confirmed_home_recipient(roster: &[AgentProfile], id: BotId) -> Result<BotId, ApiError> {
    roster
        .iter()
        .any(|agent| agent.id == id && valid_home_agent(agent))
        .then_some(id)
        .ok_or(ApiError::InvalidResponse)
}

fn supports_explicit_model(agents: &[AgentProfile], agent_id: &BotId) -> bool {
    agents
        .iter()
        .find(|agent| &agent.id == agent_id)
        .is_some_and(|agent| agent.endpoint.is_none())
}

fn valid_home_agent(agent: &AgentProfile) -> bool {
    !agent.name.is_empty()
        && agent.name.len() <= 512
        && !agent.name.chars().any(char::is_control)
        && bot_chat_href(agent.id.as_str()).is_ok()
}

#[cfg(test)]
fn explore_agents(agents: &[AgentProfile]) -> Vec<AgentProfile> {
    agents
        .iter()
        .filter(|agent| {
            valid_home_agent(agent) && !agent.mine && agent.visibility == AgentVisibility::Public
        })
        .cloned()
        .collect()
}

#[cfg(test)]
fn fallback_agent(agents: &[AgentProfile]) -> Option<AgentProfile> {
    explore_agents(agents)
        .into_iter()
        .next()
        .or_else(|| agents.iter().find(|agent| valid_home_agent(agent)).cloned())
}

fn active_mention(value: &str) -> Option<ActiveMention> {
    let start = value.rfind('@')?;
    if value[..start]
        .chars()
        .next_back()
        .is_some_and(|character| !character.is_whitespace())
    {
        return None;
    }
    let query = &value[start + 1..];
    if query.contains('\n')
        || query.contains('\r')
        || query.chars().last().is_some_and(char::is_whitespace)
        || query.len() > 512
    {
        return None;
    }
    Some(ActiveMention {
        start,
        query: query.to_owned(),
    })
}

fn unselected_mention(value: &str, selected: Option<&MentionSelection>) -> Option<ActiveMention> {
    let active = active_mention(value)?;
    if let Some(selection) = selected {
        let marker = selection_marker(selection);
        if let Some(remainder) = value[active.start..].strip_prefix(&marker)
            && (remainder.is_empty() || remainder.chars().next().is_some_and(char::is_whitespace))
        {
            return None;
        }
    }
    Some(active)
}

fn mention_candidates(agents: &[AgentProfile], query: &str) -> Vec<AgentProfile> {
    let query = query.to_lowercase();
    agents
        .iter()
        .filter(|agent| {
            valid_home_agent(agent)
                && (query.is_empty()
                    || agent.name.to_lowercase().contains(&query)
                    || agent.id.as_str().to_lowercase().contains(&query))
        })
        .cloned()
        .collect()
}

fn selection_marker(selection: &MentionSelection) -> String {
    format!("@{}", selection.display_text)
}

fn selection_is_present(value: &str, selection: &MentionSelection) -> bool {
    value.contains(&selection_marker(selection))
}

/// The selected assistant marker is routing context, not a task description.
/// Skill candidates have already been removed by the shared composer; the original draft stays intact.
fn home_has_task(value: &str, selected: Option<&MentionSelection>) -> bool {
    let text = trim_ecmascript(value);
    if text.is_empty() {
        return false;
    }
    let Some(selected) = selected.filter(|selected| selection_is_present(value, selected)) else {
        return true;
    };
    text != trim_ecmascript(&selection_marker(selected))
}

fn selected_agent_id(value: &str, selection: Option<&MentionSelection>) -> Option<BotId> {
    selection
        .filter(|selection| selection_is_present(value, selection))
        .map(|selection| selection.agent_id.clone())
}

fn insert_mention(
    value: &str,
    previous: Option<&MentionSelection>,
    agent: &AgentProfile,
) -> Option<String> {
    if !valid_home_agent(agent) {
        return None;
    }
    let mut updated = value.to_owned();
    if let Some(previous) = previous {
        let marker = selection_marker(previous);
        if let Some(position) = updated.find(&marker) {
            updated.replace_range(position..position + marker.len(), "");
        }
    }
    let active = active_mention(&updated)?;
    updated.replace_range(active.start.., &format!("@{} ", agent.name));
    Some(updated)
}

fn home_assistant_option_id(agent_id: &str) -> String {
    bounded_dom_token(
        "home-assistant",
        "wrokbot.home.assistant_dom_id.v1",
        &[agent_id],
    )
}

fn home_assistant_option_value(agent_id: &str) -> String {
    bounded_dom_token(
        "home-assistant-val",
        "wrokbot.home.assistant_value.v1",
        &[agent_id],
    )
}

fn resolve_home_assistant(agents: &[AgentProfile], token: Option<&str>) -> Option<AgentProfile> {
    let token = token?;
    agents
        .iter()
        .find(|agent| {
            home_assistant_option_value(agent.id.as_str()) == token && valid_home_agent(agent)
        })
        .cloned()
}

#[cfg(test)]
mod tests {
    use openmybot_contracts::ids::BotId;

    use super::*;

    fn agent(id: &str, name: &str, mine: bool, visibility: AgentVisibility) -> AgentProfile {
        AgentProfile {
            id: BotId::new(id),
            name: name.to_owned(),
            title: "Title".to_owned(),
            role_description: format!("{name} role"),
            avatar_seed: id.to_owned(),
            visibility,
            endpoint: None,
            has_auth: false,
            has_callback_token: false,
            hidden: false,
            system_owned: false,
            can_manage: mine,
            mine,
        }
    }

    #[test]
    fn explicit_models_require_a_known_builtin_agent() {
        let builtin = agent("builtin", "Built in", true, AgentVisibility::Public);
        let mut remote = agent("remote", "Remote", false, AgentVisibility::Public);
        remote.endpoint = Some("https://example.test/agui".into());
        let roster = [builtin.clone(), remote.clone()];
        assert!(supports_explicit_model(&roster, &builtin.id));
        assert!(!supports_explicit_model(&roster, &remote.id));
        assert!(!supports_explicit_model(&roster, &BotId::new("missing")));
    }

    #[test]
    fn routing_result_never_substitutes_the_first_visible_agent() {
        let first = agent("first", "First", true, AgentVisibility::Public);
        let chosen = agent("chosen", "Chosen", false, AgentVisibility::Public);
        let roster = [first.clone(), chosen.clone()];
        assert!(matches!(
            confirmed_home_recipient(&roster, BotId::new("missing")),
            Err(ApiError::InvalidResponse)
        ));
        assert_eq!(
            confirmed_home_recipient(&roster, chosen.id.clone()).unwrap(),
            chosen.id
        );
        assert!(matches!(
            confirmed_home_recipient(&[], first.id),
            Err(ApiError::InvalidResponse)
        ));
    }

    #[test]
    fn a_selected_mention_does_not_reopen_when_typing_a_task_or_skill() {
        let selected = MentionSelection {
            agent_id: BotId::new("bot"),
            display_text: "Wrok Bot".into(),
        };
        assert!(unselected_mention("@Wrok Bot /review", Some(&selected)).is_none());
        assert!(unselected_mention("@Wrok Bot keep this task", Some(&selected)).is_none());
        assert_eq!(
            unselected_mention("@Wrok Bot ask @Ada", Some(&selected))
                .unwrap()
                .query,
            "Ada"
        );
    }

    #[test]
    fn home_chosen_assistant_and_skills_without_task_are_rejected() {
        let guide = agent("guide", "Operations Guide", true, AgentVisibility::Public);
        let raw = insert_mention(" @", None, &guide).unwrap();
        let selected = MentionSelection {
            agent_id: guide.id,
            display_text: guide.name,
        };
        let picked = crate::features::channels::composer::skills::selected_draft(
            raw.clone(),
            vec!["review".into(), "check".into()],
        );
        assert_eq!(raw, " @Operations Guide ");
        assert!(!home_has_task(&picked.text, Some(&selected)));
        assert_eq!(picked.text, raw);
        assert_eq!(picked.command_ids, ["review", "check"]);
    }

    #[test]
    fn home_blank_task_detection_uses_ecmascript_whitespace() {
        let selected = MentionSelection {
            agent_id: BotId::new("guide"),
            display_text: "Operations Guide".into(),
        };
        for raw in [
            "",
            " \t\r\n\u{3000}\u{00a0}\u{feff}",
            " @Operations Guide ",
            "\u{feff}@Operations Guide\u{00a0}\r\n",
        ] {
            assert!(!home_has_task(raw, Some(&selected)), "{raw:?}");
        }
    }

    #[test]
    fn home_task_detection_keeps_task_text_and_literal_at_content() {
        let selected = MentionSelection {
            agent_id: BotId::new("guide"),
            display_text: "Operations Guide".into(),
        };
        for raw in [
            "@Operations Guide review this material",
            "Review this material @Operations Guide",
            "  @Operations Guide\n保留我的原话  ",
            "user@example.test",
            "https://example.test/@Operations-Guide",
            "\"@Operations Guide\"",
            "@Operations Guidebook",
            "@Another Guide",
        ] {
            assert!(home_has_task(raw, Some(&selected)), "{raw:?}");
        }
        assert!(home_has_task("@Operations Guide", None));
    }

    #[test]
    fn fallback_and_explore_match_the_fixed_upstream_order() {
        let roster = [
            agent("mine", "Mine", true, AgentVisibility::Public),
            agent("private", "Private", false, AgentVisibility::Private),
            agent("explore-one", "Explore One", false, AgentVisibility::Public),
            agent("explore-two", "Explore Two", false, AgentVisibility::Public),
        ];
        assert_eq!(
            explore_agents(&roster)
                .iter()
                .map(|agent| agent.id.as_str())
                .collect::<Vec<_>>(),
            ["explore-one", "explore-two"]
        );
        assert_eq!(fallback_agent(&roster).unwrap().id.as_str(), "explore-one");
        assert_eq!(fallback_agent(&roster[..2]).unwrap().id.as_str(), "mine");
    }

    #[test]
    fn at_trigger_is_structured_and_replacing_it_keeps_only_the_latest_agent() {
        assert_eq!(
            active_mention("Please ask @know"),
            Some(ActiveMention {
                start: 11,
                query: "know".to_owned(),
            })
        );
        assert_eq!(active_mention("mail@example.test"), None);
        assert_eq!(active_mention("@Knowledge Desk "), None);

        let knowledge = agent(
            "knowledge",
            "Knowledge Desk",
            false,
            AgentVisibility::Public,
        );
        let risk = agent("risk", "Risk Analyst", false, AgentVisibility::Public);
        let first = insert_mention("Please ask @know", None, &knowledge).unwrap();
        let selected = MentionSelection {
            agent_id: knowledge.id.clone(),
            display_text: knowledge.name.clone(),
        };
        assert_eq!(first, "Please ask @Knowledge Desk ");
        assert_eq!(
            selected_agent_id(&first, Some(&selected)),
            Some(knowledge.id)
        );

        let second = insert_mention(&format!("{first}then @risk"), Some(&selected), &risk).unwrap();
        assert!(!second.contains("@Knowledge Desk"));
        assert!(second.contains("@Risk Analyst "));
    }

    #[test]
    fn mention_filter_matches_name_or_stable_id_and_rejects_bad_rows() {
        let candidates = [
            agent(
                "knowledge",
                "Knowledge Desk",
                false,
                AgentVisibility::Public,
            ),
            agent(
                "risk-analyst",
                "Risk Analyst",
                false,
                AgentVisibility::Public,
            ),
            agent("bad\nidentity", "Bad", false, AgentVisibility::Public),
        ];
        assert_eq!(
            mention_candidates(&candidates, "risk")
                .iter()
                .map(|agent| agent.id.as_str())
                .collect::<Vec<_>>(),
            ["risk-analyst"]
        );
        assert_eq!(mention_candidates(&candidates, "desk").len(), 1);
        assert_eq!(mention_candidates(&candidates, "").len(), 2);
    }

    #[test]
    fn home_assistant_tokens_are_bounded_and_resolve_raw_bot_id() {
        use crate::dom_id::tests::{assert_valid_dom_id, assert_valid_listbox_value};

        let long_id = format!("org/team:assistant?k=1&v={}", "a".repeat(300));
        let special_id = "assistant:中文 空格/v1";
        let dup_a = agent(&long_id, "Same Name", false, AgentVisibility::Public);
        let dup_b = agent(special_id, "Same Name", false, AgentVisibility::Public);
        let invalid = agent("bad\nid", "Bad", false, AgentVisibility::Public);
        let list = [dup_a.clone(), dup_b.clone(), invalid.clone()];

        let id_a = home_assistant_option_id(dup_a.id.as_str());
        let id_b = home_assistant_option_id(dup_b.id.as_str());
        let val_a = home_assistant_option_value(dup_a.id.as_str());
        let val_b = home_assistant_option_value(dup_b.id.as_str());
        assert_valid_dom_id(&id_a);
        assert_valid_dom_id(&id_b);
        assert_valid_listbox_value(&val_a);
        assert_valid_listbox_value(&val_b);
        assert_ne!(id_a, id_b);
        assert_ne!(val_a, val_b);

        assert_eq!(
            resolve_home_assistant(&list, Some(&val_a)).map(|a| a.id),
            Some(dup_a.id)
        );
        assert_eq!(
            resolve_home_assistant(&list, Some(&val_b)).map(|a| a.id),
            Some(dup_b.id)
        );
        assert!(
            resolve_home_assistant(
                &list,
                Some(&home_assistant_option_value(invalid.id.as_str()))
            )
            .is_none()
        );
        assert!(resolve_home_assistant(&list, None).is_none());
    }

    #[test]
    fn home_retry_read_fact_treats_empty_snapshot_as_absent_for_idempotent_replay() {
        let original = RunId::new("run-home-1");
        let empty = ThreadConversationSnapshot::default();
        assert_eq!(
            home_retry_read_fact(&empty, &original),
            HomeRetryReadFact::Absent
        );
        let same = ThreadConversationSnapshot {
            active_run_id: Some(original.clone()),
            ..Default::default()
        };
        assert_eq!(
            home_retry_read_fact(&same, &original),
            HomeRetryReadFact::Original
        );
        let other = ThreadConversationSnapshot {
            active_run_id: Some(RunId::new("run-other")),
            ..Default::default()
        };
        assert_eq!(
            home_retry_read_fact(&other, &original),
            HomeRetryReadFact::Other
        );
    }
}
