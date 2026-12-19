//! The assistant group: converged Bot tree expanding only the active Bot plus user-toggled Bots
//! (mount-scoped state, never persisted) to avoid 4N concurrent fetches.

use std::collections::HashSet;

use leptos::prelude::*;
use openmybot_contracts::agent::AgentProfile;
use openmybot_contracts::ids::BotId;

use crate::features::agents::{use_agent_directory, use_new_bot_modal};
use crate::features::bot_threads::{BotWorkList, use_bot_work};
use crate::i18n::{t, t_string, use_i18n};
use crate::icons::Icon;
use crate::primitives::{
    Button, ButtonSize, ButtonVariant, IconSize, IconView, Notice, NoticePresentation, NoticeTone,
    SidebarGroup, SidebarGroupLabel, SidebarNavList, SidebarRow, bot_mascot_src,
};

/// Read only the authorized assistant directory, never selecting a fallback recipient.
#[component]
pub(super) fn SidebarAssistants() -> impl IntoView {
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
        <SidebarGroup>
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
            <SidebarNavList>
                <For each=move || directory.agents.get() key=|agent| agent.id.clone() children=move |agent| {
                    view! { <AssistantRow agent expanded /> }
                } />
                // An assistant opened by link that the directory does not list keeps its work list.
                {move || unlisted.get().map(|agent| view! { <AssistantRow agent expanded /> })}
            </SidebarNavList>
        </SidebarGroup>
    }
}

/// One assistant row: the active Bot carries `+` (`work.start_new()`) and its expanded work list;
/// non-active Bots stay compact single lines unless expanded via chevron.
#[component]
fn AssistantRow(agent: AgentProfile, expanded: RwSignal<HashSet<BotId>>) -> impl IntoView {
    let i18n = use_i18n();
    let work = use_bot_work();
    let href = crate::api::bot_chat_href(agent.id.as_str()).ok();
    let shown_id = agent.id.clone();
    let shown = Memo::new(move |_| work.agent_id().as_ref() == Some(&shown_id));
    let expand_id = agent.id.clone();
    let is_expanded =
        Memo::new(move |_| shown.get() || expanded.with(|set| set.contains(&expand_id)));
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
            current=shown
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
                                        expanded.update(|set| {
                                            if !set.remove(&id) {
                                                set.insert(id);
                                            }
                                        });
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
                        <BotWorkList agent_id=list_agent.clone() />
                    </Show>
                }
            }
        />
    })
}
