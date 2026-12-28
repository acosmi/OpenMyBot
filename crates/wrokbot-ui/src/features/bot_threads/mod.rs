//! Direct-assistant work list: the Server's conversation directory and the work actions on it.
//!
//! Every value shown here comes from the Server's own closed DTOs. The browser remembers only
//! which conversation was opened most recently; the Server's list remains the only work identity.

#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) mod attention;
pub(crate) mod model;
pub(crate) mod pending;
mod remembered;
pub(crate) mod submit;
pub(crate) mod work;

use leptos::ev::KeyboardEvent;
use leptos::html;
use leptos::prelude::*;
use leptos_router::hooks::use_navigate;
use openmybot_contracts::command::{
    BotThreadSummary, ThreadForegroundRunState, ThreadStatusFilter,
};
use openmybot_contracts::ids::{BotId, ThreadId};

use crate::api::bot_chat_href;
#[cfg(target_arch = "wasm32")]
use crate::api::{ApiError, complete_thread, list_bot_threads, set_thread_title};
use crate::dom_id::bounded_dom_token;
use crate::i18n::{Locale, t, t_string, td_string, use_i18n};
use crate::icons::Icon;
use crate::primitives::{
    Button, ButtonSize, ButtonVariant, IconSize, IconView, Menu, MenuAlign, MenuContent, MenuItem,
    MenuTrigger, Notice, NoticePresentation, NoticeTone, Timestamp, use_sidebar,
};

use self::attention::AttentionIndex;
pub(crate) use self::work::{BotWork, use_bot_work};

/// Why a work-list action did not complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WorkNotice {
    /// The reply did not confirm the action.
    Failed,
    /// The conversation still holds foreground work or retained inputs.
    NotIdle {
        /// Foreground projection the Server reported.
        foreground: Option<ThreadForegroundRunState>,
        /// Pending and held input count the Server reported.
        pending_inputs: u32,
    },
}

/// Whether the currently visible work-list rows contain the open conversation.
fn visible_rows_include_selected(rows: &[BotThreadSummary], selected: Option<&ThreadId>) -> bool {
    selected.is_some_and(|open| rows.iter().any(|row| &row.thread_id == open))
}

/// The work list of one assistant beneath its sidebar row.
#[component]
pub fn BotWorkList(
    /// The assistant whose conversations are listed.
    agent_id: BotId,
    /// Optional case-insensitive title filter from the sidebar search field.
    #[prop(optional, into)]
    filter: MaybeProp<String>,
    /// Optional signal synchronized with whether any currently visible row matches the open thread.
    #[prop(optional)]
    child_selected: Option<RwSignal<bool>>,
) -> impl IntoView {
    let i18n = use_i18n();
    let work = use_bot_work();
    let status = RwSignal::new(ThreadStatusFilter::Active);
    let rows = RwSignal::new(Vec::<BotThreadSummary>::new());
    let next_cursor = RwSignal::new(None::<String>);
    // Set only by "load more": the next read continues after this cursor. Every other read
    // starts again from the first page.
    let continue_after = RwSignal::new(None::<String>);
    let reread = RwSignal::new(0_u64);
    let loading = RwSignal::new(true);
    let failed = RwSignal::new(false);
    let attention = RwSignal::new(AttentionIndex::default());
    let selected_agent = agent_id.clone();
    let selected = Signal::derive(move || {
        (work.agent_id().as_ref() == Some(&selected_agent))
            .then(|| work.thread.get().map(|thread| thread.id))
            .flatten()
    });

    // A newer read reruns this Effect, which cancels the previous task: a late page never lands.
    #[cfg(target_arch = "wasm32")]
    {
        let fetch_agent = agent_id.clone();
        Effect::new(move |_| {
            work.changes.track();
            reread.track();
            let status = status.get();
            let after = continue_after.get_untracked();
            continue_after.set(None);
            let agent_id = fetch_agent.clone();
            loading.set(true);
            failed.set(false);
            leptos::task::spawn_local_scoped_with_cancellation(async move {
                let page = list_bot_threads(&agent_id, status, after.as_deref()).await;
                let index = attention::read_attention_index().await;
                match page {
                    Ok(page) if after.is_some() => {
                        // A conversation updated between two pages moves up; it is listed once.
                        rows.update(|rows| {
                            for row in page.threads {
                                if !rows.iter().any(|known| known.thread_id == row.thread_id) {
                                    rows.push(row);
                                }
                            }
                        });
                        next_cursor.set(page.next_cursor);
                        attention.set(index);
                    }
                    Ok(page) => {
                        rows.set(page.threads);
                        next_cursor.set(page.next_cursor);
                        attention.set(index);
                    }
                    Err(_) => failed.set(true),
                }
                loading.set(false);
            });
        });
    }
    // Only the active assistant's list names the open conversation in the top bar.
    let title_agent = agent_id.clone();
    Effect::new(move |_| {
        if work.agent_id().as_ref() != Some(&title_agent) {
            return;
        }
        let open = selected.get();
        let title = rows.with(|rows| {
            rows.iter()
                .find(|row| Some(&row.thread_id) == open.as_ref())
                .map(|row| title_text(i18n.get_locale(), row.title.as_deref()))
        });
        if title.is_some() {
            work.thread_title.set(title);
        }
    });

    let visible_rows = Memo::new(move |_| {
        let query = filter.get().unwrap_or_default();
        let locale = i18n.get_locale();
        rows.with(|rows| filter_rows(rows, locale, &query))
    });
    if let Some(child_selected) = child_selected {
        Effect::new(move |_| {
            let open = selected.get();
            let matched =
                visible_rows.with(|rows| visible_rows_include_selected(rows, open.as_ref()));
            child_selected.set(matched);
        });
        on_cleanup(move || {
            let _ = child_selected.try_set(false);
        });
    }
    let filter_active = Signal::derive(move || !filter.get().unwrap_or_default().trim().is_empty());

    let read_again = UnsyncCallback::new(move |_| {
        reread.update(|value| *value = value.saturating_add(1));
    });
    let load_more = move |_| {
        continue_after.set(next_cursor.get_untracked());
        reread.update(|value| *value = value.saturating_add(1));
    };
    let toggle_archived = move |_| {
        status.update(|status| {
            *status = match status {
                ThreadStatusFilter::Active => ThreadStatusFilter::Archived,
                ThreadStatusFilter::Archived => ThreadStatusFilter::Active,
            }
        });
    };
    let row_agent = StoredValue::new(agent_id);

    view! {
        <ul
            class="ob-sidebar-list ob-sidebar-work"
            aria-label=move || t_string!(i18n, bot_work.list_label).to_owned()
        >
            // Every visible fact is part of the key, so a renamed, completed or newly busy
            // conversation is shown again rather than keeping its earlier copy.
            <For
                each=move || visible_rows.get()
                key=|row| format!("{row:?}")
                children=move |row| view! {
                    <BotWorkRow
                        agent_id=row_agent.get_value()
                        row
                        selected
                        attention
                        on_changed=read_again
                    />
                }
            />
        </ul>
        <Show when=move || loading.get()>
            <p class="ob-sidebar-loading" role="status">{move || t!(i18n, common.loading)}</p>
        </Show>
        <Show when=move || failed.get()>
            <Notice tone=NoticeTone::Error presentation=NoticePresentation::Inline>
                <span>{move || t!(i18n, bot_work.list_error)}</span>
                <Button variant=ButtonVariant::Ghost size=ButtonSize::Small on_activate=move |_| read_again.run(())>
                    {move || t!(i18n, common.retry)}
                </Button>
            </Notice>
        </Show>
        <Show when=move || !loading.get() && !failed.get() && rows.with(Vec::is_empty)>
            <p class="ob-sidebar-search-empty">{move || t!(i18n, bot_work.list_empty)}</p>
        </Show>
        <Show when=move || !loading.get() && !failed.get() && !rows.with(Vec::is_empty) && visible_rows.with(Vec::is_empty)>
            <p class="ob-sidebar-search-empty" role="status">{move || t!(i18n, common.no_results)}</p>
        </Show>
        <div class="ob-sidebar-work-footer">
            <Show when=move || next_cursor.get().is_some() && !filter_active.get()>
                <Button variant=ButtonVariant::Ghost size=ButtonSize::Small on_activate=load_more>
                    {move || t!(i18n, bot_work.load_more)}
                </Button>
            </Show>
            <Button variant=ButtonVariant::Ghost size=ButtonSize::Small on_activate=toggle_archived>
                {move || match status.get() {
                    ThreadStatusFilter::Active => t_string!(i18n, bot_work.show_archived),
                    ThreadStatusFilter::Archived => t_string!(i18n, bot_work.show_active),
                }}
            </Button>
        </div>
    }
}

/// One single-line conversation row with status dot, title, relative time, hover menu, and
/// frameless inline rename.
#[component]
fn BotWorkRow(
    agent_id: BotId,
    row: BotThreadSummary,
    selected: Signal<Option<ThreadId>>,
    attention: RwSignal<AttentionIndex>,
    on_changed: UnsyncCallback<()>,
) -> impl IntoView {
    let i18n = use_i18n();
    let work = use_bot_work();
    #[cfg(target_arch = "wasm32")]
    let row_owner = Owner::current();
    let deletion =
        crate::features::channels::thread_history_deletion::use_thread_history_deletion();
    let sidebar = use_sidebar();
    let navigate = use_navigate();
    let thread = StoredValue::new(row.thread_id.clone());
    let row_title = StoredValue::new(row.title.clone());
    let notice = RwSignal::new(None::<WorkNotice>);
    let renaming = RwSignal::new(false);
    let menu_open = RwSignal::new(false);
    let title = RwSignal::new(row.title.unwrap_or_default());
    let busy = RwSignal::new(false);
    let rename_input_ref = NodeRef::<html::Input>::new();
    let rename_composing = StoredValue::new(false);

    #[cfg(target_arch = "wasm32")]
    Effect::new(move |_| {
        if !renaming.get() {
            return;
        }
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            leptos::task::tick().await;
            if let Some(input) = rename_input_ref.get_untracked() {
                let _ = input.focus();
                input.select();
            }
        });
    });

    let activate_agent = StoredValue::new(agent_id);
    let activate = UnsyncCallback::new(move |_| {
        let thread_id = thread.get_value();
        let target_agent = activate_agent.get_value();
        if work.agent_id().as_ref() == Some(&target_agent) {
            work.open(thread_id);
        } else {
            work.remember_for(&target_agent, &thread_id);
            if let Ok(href) = bot_chat_href(target_agent.as_str()) {
                navigate(&href, Default::default());
            }
        }
        if sidebar.state() == "mobile-open" {
            sidebar.toggle();
        }
    });

    let complete = UnsyncCallback::new(move |_| {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        notice.set(None);
        #[cfg(target_arch = "wasm32")]
        {
            let task = async move {
                let result = complete_thread(&thread.get_value()).await;
                busy.set(false);
                match result {
                    Ok(()) => on_changed.run(()),
                    Err(ApiError::ThreadNotIdle {
                        foreground,
                        pending_inputs,
                    }) => notice.set(Some(WorkNotice::NotIdle {
                        foreground,
                        pending_inputs,
                    })),
                    Err(_) => notice.set(Some(WorkNotice::Failed)),
                }
            };
            if let Some(owner) = &row_owner {
                owner.with(|| leptos::task::spawn_local_scoped_with_cancellation(task));
            } else {
                leptos::task::spawn_local(task);
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = on_changed;
            busy.set(false);
            notice.set(Some(WorkNotice::Failed));
        }
    });
    let rename = UnsyncCallback::new(move |_| {
        let Some(candidate) = rename_title(&title.get_untracked()).map(str::to_owned) else {
            return;
        };
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        notice.set(None);
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let result = set_thread_title(&thread.get_value(), &candidate).await;
            busy.set(false);
            match result {
                Ok(()) => {
                    renaming.set(false);
                    on_changed.run(());
                }
                Err(_) => notice.set(Some(WorkNotice::Failed)),
            }
        });
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = candidate;
            busy.set(false);
            notice.set(Some(WorkNotice::Failed));
        }
    });

    let foreground = row.foreground.as_ref().map(|foreground| foreground.state);
    let foreground_run = row.foreground.map(|foreground| foreground.run_id);
    let attention_count =
        Signal::derive(move || attention.with(|index| index.count_for(foreground_run.as_ref())));
    let pending_inputs = row.pending_inputs;
    let dot_status =
        Signal::derive(move || work_dot_status(foreground, pending_inputs, attention_count.get()));
    let status_announcement = Signal::derive(move || {
        non_idle_status_text(
            i18n.get_locale(),
            foreground,
            pending_inputs,
            attention_count.get(),
        )
    });
    let is_current =
        Signal::derive(move || thread.with_value(|thread| selected.get().as_ref() == Some(thread)));
    let updated_at = row.updated_at;
    let archived = row.status == ThreadStatusFilter::Archived;
    let control_id = StoredValue::new(bot_work_title_dom_id(row.thread_id.as_str()));
    let menu_id = bot_work_menu_dom_id(row.thread_id.as_str());

    view! {
        <li class="ob-sidebar-row">
            <div class="ob-sidebar-row-line group">
                <Show
                    when=move || !renaming.get()
                    fallback=move || view! {
                        <div class="ob-sidebar-row-main">
                            <span class="ob-work-dot" data-status=move || dot_status.get() aria-hidden="true"></span>
                            <input
                                id=control_id.get_value()
                                type="text"
                                class="ob-bot-work-inline-input"
                                aria-label=move || t_string!(i18n, bot_work.rename).to_owned()
                                placeholder=move || t_string!(i18n, bot_work.title_placeholder).to_owned()
                                prop:value=move || title.get()
                                disabled=move || busy.get()
                                node_ref=rename_input_ref
                                on:input=move |event| title.set(event_target_value(&event))
                                on:compositionstart=move |_| rename_composing.set_value(true)
                                on:compositionend=move |_| rename_composing.set_value(false)
                                on:keydown=move |event: KeyboardEvent| {
                                    if rename_composing.get_value() {
                                        return;
                                    }
                                    match event.key().as_str() {
                                        "Enter" => {
                                            event.prevent_default();
                                            rename.run(());
                                        }
                                        "Escape" => {
                                            event.prevent_default();
                                            renaming.set(false);
                                            title.set(row_title.get_value().unwrap_or_default());
                                        }
                                        _ => {}
                                    }
                                }
                            />
                        </div>
                    }
                >
                    <button
                        type="button"
                        class="ob-sidebar-row-main"
                        title=move || row_title.with_value(|title| title_text(i18n.get_locale(), title.as_deref()))
                        aria-current=move || is_current.get().then_some("page")
                        on:click=move |_| activate.run(())
                    >
                        <span class="ob-work-dot" data-status=move || dot_status.get() aria-hidden="true"></span>
                        <span class="ob-sidebar-row-text">
                            <span class="ob-sidebar-row-label">
                                {move || row_title.with_value(|title| title_text(i18n.get_locale(), title.as_deref()))}
                            </span>
                        </span>
                        {move || status_announcement.get().map(|text| view! {
                            <span class="ob-visually-hidden">{text}</span>
                        })}
                        <span class="ob-sidebar-row-time"><Timestamp at=updated_at /></span>
                    </button>
                </Show>
                <span class="ob-sidebar-row-actions opacity-0 transition-opacity group-hover:opacity-100 group-focus-within:opacity-100 focus-within:opacity-100">
                    <Menu id=menu_id.as_str() open=menu_open align=MenuAlign::End>
                        <MenuTrigger disabled=busy>
                            <IconView icon=Icon::Ellipsis size=IconSize::Inline />
                            <span class="ob-visually-hidden">{move || t!(i18n, common.more_actions)}</span>
                        </MenuTrigger>
                        <MenuContent>
                            <MenuItem
                                disabled=busy
                                on_select=move |_| {
                                    title.set(row_title.get_value().unwrap_or_default());
                                    renaming.set(true);
                                }
                            >
                                {move || t!(i18n, bot_work.rename)}
                            </MenuItem>
                            // An archived conversation is already complete.
                            {(!archived).then(|| view! {
                                <MenuItem disabled=busy on_select=complete>
                                    {move || t!(i18n, bot_work.complete)}
                                </MenuItem>
                            })}
                            <MenuItem
                                disabled=busy
                                on_select=move |_| {
                                    let label = row_title.with_value(|title| {
                                        title_text(i18n.get_locale(), title.as_deref())
                                    });
                                    deletion.open_direct_bot(
                                        activate_agent.get_value(),
                                        thread.get_value(),
                                        label,
                                    );
                                }
                            >
                                {move || t!(i18n, thread_deletion.bot_action)}
                            </MenuItem>
                        </MenuContent>
                    </Menu>
                </span>
            </div>
            <Show when=move || notice.get().is_some()>
                <Notice tone=NoticeTone::Error presentation=NoticePresentation::Inline>
                    {move || notice.get().map(|notice| work_notice_text(i18n.get_locale(), notice))}
                </Notice>
            </Show>
        </li>
    }
}

/// Filter loaded work rows by their localized visible title.
fn filter_rows(rows: &[BotThreadSummary], locale: Locale, query: &str) -> Vec<BotThreadSummary> {
    let needle = query.trim().to_lowercase();
    if needle.is_empty() {
        return rows.to_vec();
    }
    rows.iter()
        .filter(|row| {
            title_text(locale, row.title.as_deref())
                .to_lowercase()
                .contains(&needle)
        })
        .cloned()
        .collect()
}

/// Closed status token for `.ob-work-dot[data-status]`.
fn work_dot_status(
    foreground: Option<ThreadForegroundRunState>,
    pending_inputs: u32,
    attention_count: usize,
) -> &'static str {
    if attention_count > 0 || foreground == Some(ThreadForegroundRunState::ReconciliationRequired) {
        "attention"
    } else if foreground.is_some() || pending_inputs > 0 {
        "running"
    } else {
        "idle"
    }
}

/// Accessible non-idle status summary; idle rows emit no redundant state text.
fn non_idle_status_text(
    locale: Locale,
    foreground: Option<ThreadForegroundRunState>,
    pending_inputs: u32,
    attention_count: usize,
) -> Option<String> {
    let mut parts = Vec::new();
    if attention_count > 0 {
        parts.push(td_string!(
            locale,
            bot_work.attention_count,
            count = attention_count
        ));
    }
    if let Some(state) = foreground {
        parts.push(foreground_label(locale, state));
    }
    if pending_inputs > 0 {
        parts.push(td_string!(
            locale,
            bot_work.pending_count,
            count = pending_inputs
        ));
    }
    (!parts.is_empty()).then(|| parts.join(" · "))
}

/// The visible title of a conversation; one that was never renamed has the default title.
fn title_text(locale: Locale, title: Option<&str>) -> String {
    title.map_or_else(
        || td_string!(locale, bot_work.default_title).to_owned(),
        str::to_owned,
    )
}

/// The title a rename sends: the Server trims and checks it again, so the page only refuses to
/// send a blank one.
fn rename_title(input: &str) -> Option<&str> {
    let title = input.trim();
    (!title.is_empty()).then_some(title)
}

/// §7.5 label of one foreground state.
fn foreground_label(locale: Locale, state: ThreadForegroundRunState) -> String {
    match state {
        ThreadForegroundRunState::Queued => td_string!(locale, bot_work.state_queued),
        ThreadForegroundRunState::Running => td_string!(locale, bot_work.state_running),
        ThreadForegroundRunState::Cancelling => td_string!(locale, bot_work.state_cancelling),
        ThreadForegroundRunState::ReconciliationRequired => {
            td_string!(locale, bot_work.state_reconciliation)
        }
    }
    .to_owned()
}

/// Closed text of one work-list notice. A refused completion names exactly what the Server
/// reported: the foreground state when there is one, and the retained input count.
fn work_notice_text(locale: Locale, notice: WorkNotice) -> String {
    match notice {
        WorkNotice::NotIdle {
            foreground: Some(state),
            pending_inputs,
        } => td_string!(
            locale,
            bot_work.not_idle,
            state = foreground_label(locale, state),
            count = pending_inputs
        )
        .to_owned(),
        WorkNotice::NotIdle {
            foreground: None,
            pending_inputs,
        } => td_string!(locale, bot_work.not_idle_pending, count = pending_inputs).to_owned(),
        WorkNotice::Failed => td_string!(locale, bot_work.action_failed).to_owned(),
    }
}

fn bot_work_title_dom_id(thread_id: &str) -> String {
    bounded_dom_token(
        "bot-work-title",
        "wrokbot.bot_work.title_dom_id.v1",
        &[thread_id],
    )
}

fn bot_work_menu_dom_id(thread_id: &str) -> String {
    bounded_dom_token(
        "bot-work-menu",
        "wrokbot.bot_work.menu_dom_id.v1",
        &[thread_id],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_untitled_conversation_shows_the_default_title_and_a_blank_rename_sends_nothing() {
        assert_eq!(title_text(Locale::en, None), "Untitled conversation");
        assert_eq!(title_text(Locale::en, Some("Weekly")), "Weekly");
        assert_eq!(rename_title(" \t "), None);
        assert_eq!(rename_title("  Weekly "), Some("Weekly"));
    }

    #[test]
    fn foreground_states_use_the_closed_status_vocabulary() {
        let label = |state| foreground_label(Locale::en, state);
        assert_eq!(label(ThreadForegroundRunState::Queued), "Accepted");
        assert_eq!(label(ThreadForegroundRunState::Running), "Running");
        assert_eq!(label(ThreadForegroundRunState::Cancelling), "Cancelling");
        assert_eq!(
            label(ThreadForegroundRunState::ReconciliationRequired),
            "Result needs verification"
        );
    }

    #[test]
    fn a_refused_completion_shows_the_reported_foreground_and_count_and_invents_neither() {
        assert_eq!(
            work_notice_text(
                Locale::en,
                WorkNotice::NotIdle {
                    foreground: Some(ThreadForegroundRunState::Running),
                    pending_inputs: 2,
                }
            ),
            "This conversation still has a task in progress (Running) and 2 waiting inputs, \
             so it cannot be completed yet."
        );
        // Without a foreground the text names no state at all, never an idle one.
        let without_foreground = work_notice_text(
            Locale::en,
            WorkNotice::NotIdle {
                foreground: None,
                pending_inputs: 1,
            },
        );
        assert_eq!(
            without_foreground,
            "This conversation still has unfinished work (waiting inputs: 1), \
             so it cannot be completed yet."
        );
        assert!(!without_foreground.contains("Idle"));
    }

    #[test]
    fn work_dot_status_prioritizes_attention_then_running_and_never_emits_idle_copy() {
        assert_eq!(work_dot_status(None, 0, 0), "idle");
        assert_eq!(non_idle_status_text(Locale::en, None, 0, 0), None);
        assert_eq!(
            work_dot_status(Some(ThreadForegroundRunState::Running), 0, 0),
            "running"
        );
        assert_eq!(work_dot_status(None, 2, 0), "running");
        assert_eq!(
            work_dot_status(Some(ThreadForegroundRunState::ReconciliationRequired), 0, 0),
            "attention"
        );
        assert_eq!(
            work_dot_status(Some(ThreadForegroundRunState::Running), 1, 1),
            "attention"
        );
    }

    #[test]
    fn filter_rows_matches_titles_case_insensitively_including_default_title() {
        let rows = vec![
            BotThreadSummary {
                thread_id: ThreadId::new("t-1"),
                title: Some("Quarterly Budget".to_owned()),
                status: ThreadStatusFilter::Active,
                updated_at: time::OffsetDateTime::UNIX_EPOCH,
                foreground: None,
                pending_inputs: 0,
            },
            BotThreadSummary {
                thread_id: ThreadId::new("t-2"),
                title: None,
                status: ThreadStatusFilter::Active,
                updated_at: time::OffsetDateTime::UNIX_EPOCH,
                foreground: None,
                pending_inputs: 0,
            },
        ];
        assert_eq!(filter_rows(&rows, Locale::en, "  ").len(), 2);
        let budget = filter_rows(&rows, Locale::en, "budget");
        assert_eq!(budget.len(), 1);
        assert_eq!(budget[0].thread_id, ThreadId::new("t-1"));
        let untitled = filter_rows(&rows, Locale::en, "UNTITLED");
        assert_eq!(untitled.len(), 1);
        assert_eq!(untitled[0].thread_id, ThreadId::new("t-2"));
    }

    #[test]
    fn bot_work_row_dom_ids_are_bounded_for_long_and_special_thread_ids() {
        use crate::dom_id::tests::assert_valid_dom_id;

        let long_thread = format!("thread/org:{}?q=1 空格", "t".repeat(200));
        let title_id = bot_work_title_dom_id(&long_thread);
        let menu_id = bot_work_menu_dom_id(&long_thread);

        assert_valid_dom_id(&title_id);
        assert_valid_dom_id(&menu_id);
        assert_valid_dom_id(&format!("{menu_id}-trigger"));
        assert_valid_dom_id(&format!("{menu_id}-content"));
        assert_ne!(title_id, menu_id);
        assert_ne!(menu_id, bot_work_menu_dom_id("thread-other"));
    }

    #[test]
    fn visible_rows_include_selected_tracks_filtered_and_missing_threads() {
        let rows = vec![BotThreadSummary {
            thread_id: ThreadId::new("t-1"),
            title: Some("Alpha".to_owned()),
            status: ThreadStatusFilter::Active,
            updated_at: time::OffsetDateTime::UNIX_EPOCH,
            foreground: None,
            pending_inputs: 0,
        }];
        assert!(visible_rows_include_selected(
            &rows,
            Some(&ThreadId::new("t-1"))
        ));
        assert!(!visible_rows_include_selected(
            &rows,
            Some(&ThreadId::new("t-fresh"))
        ));
        assert!(!visible_rows_include_selected(&rows, None));
        assert!(!visible_rows_include_selected(
            &[],
            Some(&ThreadId::new("t-1"))
        ));
    }
}
