//! The assistant group:
//! - On Desktop Local (`is_tauri_host()`): pure single-layer two-line rounded Bot cards
//!   (`UI spec v5.3 V53-17`, 1 Bot = 1 conversation window), with zero child `BotWorkList` tree,
//!   zero group heading or duplicate `+` controls, and archived Bots (`list_agents(true)`) placed
//!   strictly in the secondary `#sidebar-search-panel` toggle.
//! - On Server Web (`!is_tauri_host()`): converged Bot tree expanding the active Bot and
//!   user-toggled Bots (`O(1)` fetch, mount-scoped state) with the `"Assistants"` heading and
//!   `#sidebar-new-bot` `+`.

use std::collections::HashSet;

use leptos::prelude::*;
use leptos_router::hooks::use_navigate;
use openmybot_contracts::agent::AgentProfile;
use openmybot_contracts::ids::BotId;

use crate::api::desktop_transport::is_tauri_host;
use crate::api::{agent_profile_href, bot_chat_href};
#[cfg(target_arch = "wasm32")]
use crate::api::{list_agents, set_agent_hidden};
use crate::dom_id::bounded_dom_token;
use crate::features::agents::{use_agent_directory, use_new_bot_modal};
use crate::features::bot_threads::{BotWorkList, use_bot_work};
use crate::features::channels::thread_history_deletion::use_thread_history_deletion;
use crate::i18n::{t, t_string, use_i18n};
use crate::icons::Icon;
use crate::locale_policy::detect_cjk_lang;
use crate::primitives::{
    Button, ButtonSize, ButtonVariant, IconSize, IconView, Menu, MenuAlign, MenuContent, MenuItem,
    MenuTrigger, Notice, NoticePresentation, NoticeTone, SidebarGroupLabel, SidebarNavList,
    SidebarRow, bot_mascot_src,
};

fn toggle_assistant_expanded(expanded: &mut HashSet<BotId>, id: &BotId) {
    if !expanded.remove(id) {
        expanded.insert(id.clone());
    }
}

const fn parent_row_is_current(shown: bool, child_selected: bool) -> bool {
    shown && !child_selected
}

fn desktop_bot_subtitle(agent: &AgentProfile) -> Option<String> {
    let title = agent.title.trim();
    if !title.is_empty() {
        return Some(title.to_owned());
    }
    let role = agent.role_description.trim();
    (!role.is_empty()).then(|| role.to_owned())
}

fn filter_desktop_bots(agents: &[AgentProfile], query: &str) -> Vec<AgentProfile> {
    let needle = query.trim().to_lowercase();
    if needle.is_empty() {
        return agents.to_vec();
    }
    agents
        .iter()
        .filter(|agent| {
            agent.name.to_lowercase().contains(&needle)
                || agent.title.to_lowercase().contains(&needle)
                || agent.role_description.to_lowercase().contains(&needle)
        })
        .cloned()
        .collect()
}

fn desktop_bot_menu_dom_id(agent_id: &str) -> String {
    bounded_dom_token("desktop-bot-menu", "agent", &[agent_id])
}

/// Read only the authorized assistant directory, never selecting a fallback recipient.
#[component]
pub(super) fn SidebarAssistants(
    search: RwSignal<String>,
    show_archived: RwSignal<bool>,
) -> impl IntoView {
    if is_tauri_host() {
        desktop_bot_list(search, show_archived)
    } else {
        server_assistant_tree(search)
    }
}

/// Desktop Local pure single-layer Bot card list (1 Bot = 1 conversation window) with on-demand
/// secondary Archived Bots view controlled from `#sidebar-search-panel`.
#[inline(never)]
fn desktop_bot_list(search: RwSignal<String>, show_archived: RwSignal<bool>) -> AnyView {
    let i18n = use_i18n();
    let directory = use_agent_directory();
    let work = use_bot_work();
    #[cfg(target_arch = "wasm32")]
    let stable_owner = Owner::current();
    let archived_agents = RwSignal::new(Vec::<AgentProfile>::new());
    let archived_loading = RwSignal::new(false);
    let archived_failed = RwSignal::new(false);
    let archived_reload = RwSignal::new(0_u64);
    let action_pending = RwSignal::new(false);
    let action_error = RwSignal::new(false);

    #[cfg(target_arch = "wasm32")]
    Effect::new(move |_| {
        archived_reload.track();
        if !show_archived.get() {
            return;
        }
        archived_loading.set(true);
        archived_failed.set(false);
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            match list_agents(true).await {
                Ok(list) => archived_agents.set(list),
                Err(_) => archived_failed.set(true),
            }
            archived_loading.set(false);
        });
    });

    let rows = Memo::new(move |_| {
        let query = search.get();
        if show_archived.get() {
            archived_agents.with(|list| filter_desktop_bots(list, &query))
        } else {
            let mut combined = directory.agents.get();
            if let Some(unlisted) = work.agent.get()
                && !unlisted.hidden
                && combined.iter().all(|listed| listed.id != unlisted.id)
            {
                combined.push(unlisted);
            }
            filter_desktop_bots(&combined, &query)
        }
    });
    let loading = Signal::derive(move || {
        if show_archived.get() {
            archived_loading.get() && archived_agents.with(Vec::is_empty)
        } else {
            directory.loading.get() && directory.agents.with(Vec::is_empty)
        }
    });
    let failed = Signal::derive(move || {
        if show_archived.get() {
            archived_failed.get()
        } else {
            directory.failed.get()
        }
    });
    let filter_active = Signal::derive(move || !search.with(|q| q.trim().is_empty()));

    let set_hidden = UnsyncCallback::new(move |(agent_id, hidden): (BotId, bool)| {
        if action_pending.get_untracked() {
            return;
        }
        action_pending.set(true);
        action_error.set(false);
        #[cfg(target_arch = "wasm32")]
        {
            let navigate = use_navigate();
            let task = async move {
                let outcome = set_agent_hidden(agent_id.as_str(), hidden).await;
                action_pending.set(false);
                match outcome {
                    Ok(()) => {
                        directory.refresh();
                        archived_reload.update(|n| *n = n.wrapping_add(1));
                        if hidden && work.agent_id().as_ref() == Some(&agent_id) {
                            navigate("/", Default::default());
                        }
                    }
                    Err(_) => action_error.set(true),
                }
            };
            if let Some(owner) = &stable_owner {
                owner.with(|| leptos::task::spawn_local_scoped_with_cancellation(task));
            } else {
                leptos::task::spawn_local(task);
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (agent_id, hidden);
            action_pending.set(false);
            action_error.set(true);
        }
    });

    let retry = move |_| {
        if show_archived.get_untracked() {
            archived_reload.update(|n| *n = n.wrapping_add(1));
        } else {
            directory.refresh();
        }
    };

    view! {
        <div id="sidebar-assistants" tabindex="-1" class="ob-sidebar-group">
            <Show when=move || action_error.get()>
                <Notice tone=NoticeTone::Error presentation=NoticePresentation::Inline>
                    <span>{move || t!(i18n, agents.action_error)}</span>
                </Notice>
            </Show>
            <Show when=move || loading.get()>
                <p class="ob-sidebar-loading" role="status">{move || t!(i18n, common.loading)}</p>
            </Show>
            <Show when=move || failed.get()>
                <Notice tone=NoticeTone::Error presentation=NoticePresentation::Inline>
                    <span>{move || t!(i18n, agents.load_error)}</span>
                    <Button variant=ButtonVariant::Ghost size=ButtonSize::Small on_activate=retry>
                        {move || t!(i18n, common.retry)}
                    </Button>
                </Notice>
            </Show>
            <Show when=move || !loading.get() && !failed.get() && rows.with(Vec::is_empty)>
                <p class="ob-sidebar-search-empty">
                    {move || if filter_active.get() {
                        t_string!(i18n, common.no_results)
                    } else {
                        t_string!(i18n, agents.empty_title)
                    }}
                </p>
            </Show>
            <Show when=move || !rows.with(Vec::is_empty)>
                <ul
                    class="ob-sidebar-list ob-sidebar-bots"
                    aria-label=move || if show_archived.get() {
                        t_string!(i18n, shell.archived_bots).to_owned()
                    } else {
                        t_string!(i18n, shell.nav_agents).to_owned()
                    }
                >
                    <For
                        each=move || rows.get()
                        key=|agent| (agent.id.clone(), agent.hidden, agent.name.clone(), agent.title.clone())
                        children=move |agent| desktop_bot_row(agent, action_pending, set_hidden)
                    />
                </ul>
            </Show>
            <a class="ob-sidebar-manage-link" href="/agents">
                <span>{move || t!(i18n, shell.manage_all_bots)}</span>
                <IconView icon=Icon::ChevronRight size=IconSize::Inline />
            </a>
        </div>
    }
    .into_any()
}

/// One Desktop Local Bot card row: 34px mascot avatar, bold Bot name, single-line muted subtitle,
/// and either hover-overlay `...` menu (active) or direct one-click restore button (archived).
#[inline(never)]
fn desktop_bot_row(
    agent: AgentProfile,
    busy: RwSignal<bool>,
    set_hidden: UnsyncCallback<(BotId, bool)>,
) -> AnyView {
    let i18n = use_i18n();
    let work = use_bot_work();
    let Some(href) = bot_chat_href(agent.id.as_str()).ok() else {
        return ().into_any();
    };
    let archived = agent.hidden;
    let shown_id = agent.id.clone();
    let shown = Memo::new(move |_| !archived && work.agent_id().as_ref() == Some(&shown_id));
    let avatar_src = bot_mascot_src(&agent.avatar_seed, Some(&agent.name));
    let subtitle = desktop_bot_subtitle(&agent);
    let agent_id = agent.id.clone();
    let agent_name = agent.name.clone();
    let lang_sample = format!(
        "{} {}",
        agent.name,
        subtitle.as_deref().unwrap_or_default()
    );
    let row_lang = Memo::new(move |_| detect_cjk_lang(&lang_sample, i18n.get_locale()));
    let remote = agent.endpoint.is_some();

    view! {
        <SidebarRow
            href
            avatar=agent.avatar_seed
            avatar_src=avatar_src
            label=agent.name
            secondary=subtitle
            current=shown
            hover_actions=!archived
            lang=row_lang
            actions=move || {
                if archived {
                    let restore_id = agent_id.clone();
                    view! {
                        <button
                            type="button"
                            class="ob-sidebar-row-action"
                            aria-label=move || t_string!(i18n, shell.restore_bot).to_owned()
                            title=move || t_string!(i18n, shell.restore_bot).to_owned()
                            disabled=move || busy.get()
                            on:click=move |_| set_hidden.run((restore_id.clone(), false))
                        >
                            <IconView icon=Icon::Undo2 size=IconSize::Inline />
                        </button>
                    }
                    .into_any()
                } else {
                    desktop_active_bot_actions(
                        agent_id.clone(),
                        agent_name.clone(),
                        remote,
                        busy,
                        set_hidden,
                    )
                }
            }
        />
    }
    .into_any()
}

#[inline(never)]
fn desktop_active_bot_actions(
    agent_id: BotId,
    agent_name: String,
    remote: bool,
    busy: RwSignal<bool>,
    on_archive: UnsyncCallback<(BotId, bool)>,
) -> AnyView {
    let i18n = use_i18n();
    let work = use_bot_work();
    let deletion = use_thread_history_deletion();
    let navigate = use_navigate();
    let edit_href = StoredValue::new(agent_profile_href(agent_id.as_str()).ok());
    let del_id = agent_id.clone();
    let active_deletable_thread = Signal::derive(move || {
        (work.agent_id().as_ref() == Some(&del_id))
            .then(|| {
                work.thread
                    .get()
                    .filter(|open| !open.fresh)
                    .map(|open| open.id)
            })
            .flatten()
    });
    let menu_open = RwSignal::new(false);
    let menu_id = desktop_bot_menu_dom_id(agent_id.as_str());
    let archive_id = StoredValue::new(agent_id.clone());
    let delete_agent = StoredValue::new(agent_id);
    let delete_label = StoredValue::new(agent_name);

    view! {
        {remote.then(|| view! {
            <span class="ob-sidebar-row-marker" title=move || t_string!(i18n, shell.remote_agent).to_owned()>
                <IconView icon=Icon::Globe size=IconSize::Inline />
                <span class="ob-visually-hidden">{move || t!(i18n, shell.remote_agent)}</span>
            </span>
        })}
        <Menu id=menu_id open=menu_open align=MenuAlign::End>
            <MenuTrigger disabled=busy>
                <IconView icon=Icon::Ellipsis size=IconSize::Inline />
                <span class="ob-visually-hidden">{move || t!(i18n, common.more_actions)}</span>
            </MenuTrigger>
            <MenuContent>
                {edit_href.get_value().map(|profile_href| {
                    let navigate = navigate.clone();
                    view! {
                        <MenuItem
                            disabled=busy
                            on_select=move |_| navigate(&profile_href, Default::default())
                        >
                            {move || t!(i18n, common.edit)}
                        </MenuItem>
                    }
                })}
                <MenuItem
                    disabled=busy
                    on_select=move |_| on_archive.run((archive_id.get_value(), true))
                >
                    {move || t!(i18n, shell.archive_bot)}
                </MenuItem>
                <Show when=move || active_deletable_thread.get().is_some()>
                    <MenuItem
                        disabled=busy
                        on_select=move |_| {
                            if let Some(thread_id) = active_deletable_thread.get_untracked() {
                                deletion.open_direct_bot(
                                    delete_agent.get_value(),
                                    thread_id,
                                    delete_label.get_value(),
                                );
                            }
                        }
                    >
                        {move || t!(i18n, thread_deletion.bot_action)}
                    </MenuItem>
                </Show>
            </MenuContent>
        </Menu>
    }
    .into_any()
}

/// Server Web assistant tree preserving the `"Assistants"` heading, `#sidebar-new-bot` `+`,
/// active-row `+` (`work.start_new()`), and nested `BotWorkList`.
#[inline(never)]
fn server_assistant_tree(search: RwSignal<String>) -> AnyView {
    let i18n = use_i18n();
    let directory = use_agent_directory();
    let new_bot_modal = use_new_bot_modal();
    let work = use_bot_work();
    let expanded = RwSignal::new(HashSet::<BotId>::new());
    let unlisted = Memo::new(move |_| {
        work.agent.get().filter(|agent| {
            directory
                .agents
                .with(|agents| agents.iter().all(|listed| listed.id != agent.id))
        })
    });
    view! {
        <div id="sidebar-assistants" tabindex="-1" class="ob-sidebar-group">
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
            <Show when=move || !directory.agents.with(Vec::is_empty) || unlisted.with(Option::is_some)>
                <SidebarNavList>
                    <For each=move || directory.agents.get() key=|agent| agent.id.clone() children=move |agent| {
                        view! { <AssistantRow agent expanded search /> }
                    } />
                    // An assistant opened by link that the directory does not list keeps its work list.
                    {move || unlisted.get().map(|agent| view! { <AssistantRow agent expanded search /> })}
                </SidebarNavList>
            </Show>
        </div>
    }
    .into_any()
}

/// One Server Web assistant row with active `+` (`work.start_new()`) and expandable `BotWorkList`.
#[component]
fn AssistantRow(
    agent: AgentProfile,
    expanded: RwSignal<HashSet<BotId>>,
    search: RwSignal<String>,
) -> impl IntoView {
    let i18n = use_i18n();
    let work = use_bot_work();
    let href = bot_chat_href(agent.id.as_str()).ok();
    let shown_id = agent.id.clone();
    let shown = Memo::new(move |_| work.agent_id().as_ref() == Some(&shown_id));
    let expand_id = agent.id.clone();
    let is_expanded =
        Memo::new(move |_| shown.get() || expanded.with(|set| set.contains(&expand_id)));
    let child_selected = RwSignal::new(false);
    let current = Memo::new(move |_| parent_row_is_current(shown.get(), child_selected.get()));
    let toggle_id = agent.id.clone();
    let remote = agent.endpoint.is_some();
    let list_agent = agent.id.clone();
    let chevron_label = agent.name.clone();
    let avatar_src = bot_mascot_src(&agent.avatar_seed, Some(&agent.name));
    let lang_name = agent.name.clone();
    let row_lang = Memo::new(move |_| detect_cjk_lang(&lang_name, i18n.get_locale()));
    href.map(move |href| view! {
        <SidebarRow
            href
            avatar=agent.avatar_seed
            avatar_src=avatar_src
            label=agent.name
            current=current
            lang=row_lang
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
                                        expanded.update(|set| toggle_assistant_expanded(set, &id));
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

    fn agent(id: &str, name: &str, title: &str, role: &str) -> AgentProfile {
        AgentProfile {
            id: BotId::new(id),
            name: name.to_owned(),
            title: title.to_owned(),
            role_description: role.to_owned(),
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
    fn toggle_assistant_expanded_inserts_and_removes_idempotently() {
        let first = BotId::new("first");
        let mut expanded = HashSet::new();
        toggle_assistant_expanded(&mut expanded, &first);
        assert!(expanded.contains(&first));
        toggle_assistant_expanded(&mut expanded, &first);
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
    fn desktop_bot_subtitle_prefers_non_empty_title_then_role_description() {
        assert_eq!(
            desktop_bot_subtitle(&agent("a", "Ops", "Daily ops", "Long role")).as_deref(),
            Some("Daily ops")
        );
        assert_eq!(
            desktop_bot_subtitle(&agent("b", "Ops", "   ", "Fallback role")).as_deref(),
            Some("Fallback role")
        );
        assert_eq!(desktop_bot_subtitle(&agent("c", "Ops", " ", "  ")), None);
    }

    #[test]
    fn filter_desktop_bots_matches_name_title_and_role_case_insensitively() {
        let roster = [
            agent("a", "AI议会运营", "新闻发布", "媒体运营"),
            agent("b", "wrokbot运营", "社区沟通", "受众回复"),
            agent("c", "申请", "Grok Builders", "申请提交"),
        ];
        assert_eq!(filter_desktop_bots(&roster, "   ").len(), 3);
        let matched = filter_desktop_bots(&roster, "grok");
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].id, BotId::new("c"));
        let by_role = filter_desktop_bots(&roster, "受众");
        assert_eq!(by_role.len(), 1);
        assert_eq!(by_role[0].id, BotId::new("b"));
    }

    #[test]
    fn desktop_bot_menu_dom_id_stays_bounded_for_long_agent_ids() {
        let long_id = "bot/".repeat(80);
        let dom_id = desktop_bot_menu_dom_id(&long_id);
        assert!(dom_id.len() <= 128);
        assert_ne!(dom_id, desktop_bot_menu_dom_id(&format!("{long_id}x")));
    }
}
