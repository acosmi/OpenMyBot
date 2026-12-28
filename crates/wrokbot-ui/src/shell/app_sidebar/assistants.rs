//! The assistant group: converged Bot tree expanding only the active Bot, user-toggled Bots,
//! and (on Desktop Local multi-assistant fallback with no active `/bot` route) the first listed
//! Bot (`O(1)` fetch, mount-scoped state, never persisted). On Desktop Local with a single listed
//! assistant and no unlisted active assistant, flattens directly to a single-layer task list
//! without the redundant group heading or duplicate `+` triggers (`UI spec v5.3 V53-16`).

use std::collections::HashSet;

use leptos::prelude::*;
use openmybot_contracts::agent::AgentProfile;
use openmybot_contracts::ids::BotId;

use crate::api::desktop_transport::is_tauri_host;
use crate::features::agents::{use_agent_directory, use_new_bot_modal};
use crate::features::bot_threads::{BotWorkList, use_bot_work};
use crate::i18n::{t, t_string, use_i18n};
use crate::icons::Icon;
use crate::primitives::{
    Button, ButtonSize, ButtonVariant, IconSize, IconView, Notice, NoticePresentation, NoticeTone,
    SidebarGroupLabel, SidebarNavList, SidebarRow, bot_mascot_src,
};

fn flat_desktop_agent(
    is_desktop: bool,
    agents: &[AgentProfile],
    has_unlisted: bool,
) -> Option<BotId> {
    (is_desktop && !has_unlisted && agents.len() == 1).then(|| agents[0].id.clone())
}

const fn show_assistant_group_header(is_desktop: bool) -> bool {
    !is_desktop
}

const fn show_row_new_chat_action(is_desktop: bool, shown: bool) -> bool {
    !is_desktop && shown
}

fn default_expanded_assistant_id(
    is_desktop: bool,
    has_active_bot: bool,
    default_dismissed: bool,
    agents: &[AgentProfile],
) -> Option<BotId> {
    (is_desktop && !has_active_bot && !default_dismissed)
        .then(|| agents.first().map(|agent| agent.id.clone()))
        .flatten()
}

fn toggle_assistant_expanded(
    expanded: &mut HashSet<BotId>,
    default_dismissed: &mut bool,
    id: &BotId,
    was_default_expanded: bool,
) {
    if was_default_expanded {
        *default_dismissed = true;
        expanded.remove(id);
    } else if !expanded.remove(id) {
        expanded.insert(id.clone());
    }
}

const fn parent_row_is_current(shown: bool, child_selected: bool) -> bool {
    shown && !child_selected
}

/// Read only the authorized assistant directory, never selecting a fallback recipient.
#[component]
pub(super) fn SidebarAssistants(search: RwSignal<String>) -> impl IntoView {
    let i18n = use_i18n();
    let directory = use_agent_directory();
    let new_bot_modal = use_new_bot_modal();
    let work = use_bot_work();
    let expanded = RwSignal::new(HashSet::<BotId>::new());
    let default_dismissed = RwSignal::new(false);
    let is_desktop = is_tauri_host();
    let default_expanded_id = Memo::new(move |_| {
        directory.agents.with(|agents| {
            default_expanded_assistant_id(
                is_desktop,
                work.agent_id().is_some(),
                default_dismissed.get(),
                agents,
            )
        })
    });
    let unlisted = Memo::new(move |_| {
        work.agent.get().filter(|agent| {
            directory
                .agents
                .with(|agents| agents.iter().all(|listed| listed.id != agent.id))
        })
    });
    let flat_sole = Memo::new(move |_| {
        let has_unlisted = unlisted.with(Option::is_some);
        directory
            .agents
            .with(|agents| flat_desktop_agent(is_desktop, agents, has_unlisted))
    });
    view! {
        <div id="sidebar-assistants" tabindex="-1" class="ob-sidebar-group">
            {show_assistant_group_header(is_desktop).then(|| view! {
                <div class="ob-sidebar-group-heading">
                    <SidebarGroupLabel>{move || t!(i18n, shell.nav_agents)}</SidebarGroupLabel>
                    <button
                        id="sidebar-new-bot"
                        type="button"
                        class="ob-sidebar-row-action"
                        aria-label=move || t_string!(i18n, shell.new_bot).to_owned()
                        title=move || t_string!(i18n, shell.new_bot).to_owned()
                        on:click=move |_| new_bot_modal.open()
                    >
                        <IconView icon=Icon::Plus size=IconSize::Inline />
                    </button>
                </div>
            })}
            <Show when=move || directory.loading.get() && directory.agents.with(Vec::is_empty)>
                <p class="ob-sidebar-loading" role="status">{move || t!(i18n, common.loading)}</p>
            </Show>
            <Show when=move || directory.failed.get()>
                <Notice tone=NoticeTone::Error presentation=NoticePresentation::Inline>
                    <span>{move || t!(i18n, agents.load_error)}</span>
                    <Button variant=ButtonVariant::Ghost size=ButtonSize::Small on_activate=move |_| directory.refresh()>{move || t!(i18n, common.retry)}</Button>
                </Notice>
            </Show>
            <Show when=move || !directory.loading.get() && !directory.failed.get() && directory.agents.with(Vec::is_empty) && unlisted.with(Option::is_none)>
                <p class="ob-sidebar-search-empty">{move || t!(i18n, agents.empty_title)}</p>
            </Show>
            <For
                each=move || flat_sole.get().into_iter()
                key=|id| id.clone()
                children=move |agent_id| {
                    view! {
                        <BotWorkList
                            agent_id
                            filter=Signal::derive(move || search.get())
                            flat=true
                        />
                    }
                }
            />
            <Show when=move || flat_sole.with(Option::is_none) && (!directory.agents.with(Vec::is_empty) || unlisted.with(Option::is_some))>
                <SidebarNavList>
                    <For each=move || directory.agents.get() key=|agent| agent.id.clone() children=move |agent| {
                        view! { <AssistantRow agent expanded default_dismissed default_expanded_id search is_desktop /> }
                    } />
                    // An assistant opened by link that the directory does not list keeps its work list.
                    {move || unlisted.get().map(|agent| view! { <AssistantRow agent expanded default_dismissed default_expanded_id search is_desktop /> })}
                </SidebarNavList>
            </Show>
        </div>
    }
}

/// One assistant row: on Server Web the active Bot carries `+` (`work.start_new()`) and its
/// expanded work list; on Desktop Local multi-assistant fallback redundant `+` controls are
/// suppressed in favor of the sole top `+ New Bot` trigger while non-active Bots keep chevrons.
#[component]
fn AssistantRow(
    agent: AgentProfile,
    expanded: RwSignal<HashSet<BotId>>,
    default_dismissed: RwSignal<bool>,
    default_expanded_id: Memo<Option<BotId>>,
    search: RwSignal<String>,
    is_desktop: bool,
) -> impl IntoView {
    let i18n = use_i18n();
    let work = use_bot_work();
    let href = crate::api::bot_chat_href(agent.id.as_str()).ok();
    let shown_id = agent.id.clone();
    let shown = Memo::new(move |_| work.agent_id().as_ref() == Some(&shown_id));
    let default_id = agent.id.clone();
    let is_default_expanded =
        Memo::new(move |_| default_expanded_id.get().as_ref() == Some(&default_id));
    let expand_id = agent.id.clone();
    let is_expanded = Memo::new(move |_| {
        shown.get() || is_default_expanded.get() || expanded.with(|set| set.contains(&expand_id))
    });
    let child_selected = RwSignal::new(false);
    let current = Memo::new(move |_| parent_row_is_current(shown.get(), child_selected.get()));
    let toggle_id = agent.id.clone();
    let remote = agent.endpoint.is_some();
    let list_agent = agent.id.clone();
    let chevron_label = agent.name.clone();
    let avatar_src = bot_mascot_src(&agent.avatar_seed, Some(&agent.name));
    href.map(move |href| view! {
        <SidebarRow
            href
            avatar=agent.avatar_seed
            avatar_src=avatar_src
            label=agent.name
            current=current
            actions=move || {
                let toggle_id = toggle_id.clone();
                let chevron_label = chevron_label.clone();
                view! {
                    {remote.then(|| view! {
                        <span class="ob-sidebar-row-marker" title=move || t_string!(i18n, shell.remote_agent).to_owned()>
                            <IconView icon=Icon::Globe size=IconSize::Inline />
                            <span class="ob-visually-hidden">{move || t!(i18n, shell.remote_agent)}</span>
                        </span>
                    })}
                    <Show
                        when=move || shown.get()
                        fallback=move || {
                            let toggle_id = toggle_id.clone();
                            let chevron_label = chevron_label.clone();
                            view! {
                                <button
                                    class="ob-sidebar-row-action"
                                    type="button"
                                    aria-label=chevron_label
                                    aria-expanded=move || is_expanded.get().to_string()
                                    on:click=move |_| {
                                        let id = toggle_id.clone();
                                        let was_default = is_default_expanded.get_untracked();
                                        let mut dismissed = default_dismissed.get_untracked();
                                        expanded.update(|set| {
                                            toggle_assistant_expanded(
                                                set,
                                                &mut dismissed,
                                                &id,
                                                was_default,
                                            );
                                        });
                                        default_dismissed.set(dismissed);
                                    }
                                >
                                    <Show
                                        when=move || is_expanded.get()
                                        fallback=move || view! { <IconView icon=Icon::ChevronRight size=IconSize::Inline /> }
                                    >
                                        <IconView icon=Icon::ChevronDown size=IconSize::Inline />
                                    </Show>
                                </button>
                            }
                        }
                    >
                        {show_row_new_chat_action(is_desktop, true).then(|| view! {
                            <button
                                class="ob-sidebar-row-action"
                                type="button"
                                aria-label=move || t_string!(i18n, bot_chat.new_chat).to_owned()
                                title=move || t_string!(i18n, bot_chat.new_chat).to_owned()
                                disabled=move || work.resolving.get() || work.new_pending.get()
                                on:click=move |_| work.start_new()
                            >
                                <IconView icon=Icon::Plus size=IconSize::Inline />
                            </button>
                        })}
                    </Show>
                }
            }
            below=move || {
                let list_agent = list_agent.clone();
                view! {
                    <Show when=move || is_expanded.get()>
                        <BotWorkList
                            agent_id=list_agent.clone()
                            filter=Signal::derive(move || search.get())
                            child_selected=child_selected
                        />
                    </Show>
                }
            }
        />
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmybot_contracts::agent::AgentVisibility;

    fn agent(id: &str) -> AgentProfile {
        AgentProfile {
            id: BotId::new(id),
            name: id.to_owned(),
            title: "Assistant".to_owned(),
            role_description: "Role".to_owned(),
            avatar_seed: id.to_owned(),
            visibility: AgentVisibility::Private,
            endpoint: None,
            has_auth: false,
            has_callback_token: false,
            hidden: false,
            system_owned: false,
            can_manage: true,
            mine: true,
        }
    }

    #[test]
    fn desktop_default_expands_only_first_assistant_when_no_bot_active_and_not_dismissed() {
        let roster = [agent("first"), agent("second")];
        assert_eq!(
            default_expanded_assistant_id(true, false, false, &roster),
            Some(BotId::new("first"))
        );
        assert_eq!(
            default_expanded_assistant_id(false, false, false, &roster),
            None
        );
        assert_eq!(
            default_expanded_assistant_id(true, true, false, &roster),
            None
        );
        assert_eq!(
            default_expanded_assistant_id(true, false, true, &roster),
            None
        );
        assert_eq!(default_expanded_assistant_id(true, false, false, &[]), None);
    }

    #[test]
    fn toggling_default_expanded_assistant_dismisses_and_allows_explicit_reexpand() {
        let first = BotId::new("first");
        let mut expanded = HashSet::new();
        let mut dismissed = false;

        // First click collapses the Desktop default-expanded assistant.
        toggle_assistant_expanded(&mut expanded, &mut dismissed, &first, true);
        assert!(dismissed);
        assert!(!expanded.contains(&first));

        // Second click re-expands explicitly via `expanded`.
        toggle_assistant_expanded(&mut expanded, &mut dismissed, &first, false);
        assert!(dismissed);
        assert!(expanded.contains(&first));

        // Third click collapses again.
        toggle_assistant_expanded(&mut expanded, &mut dismissed, &first, false);
        assert!(!expanded.contains(&first));
    }

    #[test]
    fn parent_row_is_current_only_when_shown_and_no_visible_child_is_selected() {
        assert!(parent_row_is_current(true, false));
        assert!(!parent_row_is_current(true, true));
        assert!(!parent_row_is_current(false, false));
        assert!(!parent_row_is_current(false, true));
    }

    #[test]
    fn flat_desktop_agent_only_flattens_sole_listed_desktop_assistant() {
        let single = [agent("sole")];
        let multi = [agent("first"), agent("second")];
        assert_eq!(
            flat_desktop_agent(true, &single, false),
            Some(BotId::new("sole"))
        );
        assert_eq!(flat_desktop_agent(false, &single, false), None);
        assert_eq!(flat_desktop_agent(true, &single, true), None);
        assert_eq!(flat_desktop_agent(true, &multi, false), None);
        assert_eq!(flat_desktop_agent(true, &[], false), None);
    }

    #[test]
    fn desktop_suppresses_redundant_header_and_row_plus_controls() {
        assert!(!show_assistant_group_header(true));
        assert!(show_assistant_group_header(false));
        assert!(!show_row_new_chat_action(true, true));
        assert!(!show_row_new_chat_action(true, false));
        assert!(show_row_new_chat_action(false, true));
        assert!(!show_row_new_chat_action(false, false));
    }
}
