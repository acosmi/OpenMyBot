//! Direct-assistant work state shared by the sidebar work list and the `/bot` canvas.
//!
//! The `/bot` page names the assistant (from its URL); this state resolves which conversation the
//! canvas shows, opens the one picked in the sidebar list, mints a new one, and carries the signal
//! that makes the list read its first page again after the open conversation changed its work.

use leptos::prelude::*;
use openmybot_contracts::agent::AgentProfile;
#[cfg(target_arch = "wasm32")]
use openmybot_contracts::command::ThreadStatusFilter;
use openmybot_contracts::ids::{BotId, ThreadId};

#[cfg(target_arch = "wasm32")]
use super::remembered::{
    RememberedThreadDecision, bot_thread_key, plausible_remembered_thread, remembered_entry,
    thread_to_use,
};
#[cfg(target_arch = "wasm32")]
use crate::api::{list_bot_threads, load_thread_status, mint_thread_id};

/// The conversation the canvas shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OpenThread {
    /// Server conversation identity.
    pub(crate) id: ThreadId,
    /// Minted in this mount, so the canvas starts empty instead of reading history.
    pub(crate) fresh: bool,
}

/// Shell-owned direct-assistant work state.
#[derive(Clone, Copy)]
pub(crate) struct BotWork {
    /// The assistant the mounted `/bot` page shows; `None` while no `/bot` page is mounted.
    pub(crate) agent: RwSignal<Option<AgentProfile>>,
    agent_id: Memo<Option<BotId>>,
    /// The conversation the canvas shows.
    pub(crate) thread: RwSignal<Option<OpenThread>>,
    /// Title of the open conversation as the work list reports it.
    pub(crate) thread_title: RwSignal<Option<String>>,
    /// The remembered conversation is being checked or a first one minted.
    pub(crate) resolving: RwSignal<bool>,
    /// The remembered conversation could not be checked, so its history may be incomplete.
    pub(crate) history_unavailable: RwSignal<bool>,
    /// No conversation could be resolved.
    pub(crate) thread_error: RwSignal<bool>,
    /// A new conversation is being minted.
    pub(crate) new_pending: RwSignal<bool>,
    /// Minting a new conversation failed.
    pub(crate) new_error: RwSignal<bool>,
    /// Bumped whenever the open conversation changed its work.
    pub(crate) changes: RwSignal<u64>,
    resolve_generation: RwSignal<u64>,
    /// One-shot handoff from `/` or sidebar row click to open a known conversation synchronously.
    pending_open: StoredValue<Option<(BotId, ThreadId)>>,
}

#[cfg(any(target_arch = "wasm32", test))]
fn take_pending_open(
    pending: &mut Option<(BotId, ThreadId)>,
    agent_id: &BotId,
) -> Option<ThreadId> {
    let (target, thread_id) = pending.take()?;
    (target == *agent_id).then_some(thread_id)
}

impl BotWork {
    /// Install the state and its conversation resolver in the current (shell) owner.
    pub(crate) fn provide() {
        let agent = RwSignal::new(None::<AgentProfile>);
        let work = Self {
            agent,
            agent_id: Memo::new(move |_| {
                agent.with(|agent| agent.as_ref().map(|agent| agent.id.clone()))
            }),
            thread: RwSignal::new(None),
            thread_title: RwSignal::new(None),
            resolving: RwSignal::new(true),
            history_unavailable: RwSignal::new(false),
            thread_error: RwSignal::new(false),
            new_pending: RwSignal::new(false),
            new_error: RwSignal::new(false),
            changes: RwSignal::new(0),
            resolve_generation: RwSignal::new(0),
            pending_open: StoredValue::new(None),
        };
        // A newer resolution reruns this Effect, which cancels the previous task.
        #[cfg(target_arch = "wasm32")]
        Effect::new(move |previous: Option<Option<BotId>>| {
            work.resolve_generation.track();
            let agent_id = work.agent_id.get();
            if previous.as_ref() != Some(&agent_id) {
                work.thread.set(None);
                work.thread_title.set(None);
                work.new_error.set(false);
            }
            let Some(resolving_for) = agent_id.clone() else {
                return agent_id;
            };
            let handed_off = work
                .pending_open
                .try_update_value(|slot| take_pending_open(slot, &resolving_for))
                .flatten();
            if let Some(id) = handed_off {
                work.thread.set(Some(OpenThread { id, fresh: false }));
                work.history_unavailable.set(false);
                work.thread_error.set(false);
                work.resolving.set(false);
                return agent_id;
            }
            work.resolving.set(true);
            work.history_unavailable.set(false);
            work.thread_error.set(false);
            leptos::task::spawn_local_scoped_with_cancellation(async move {
                let remembered = remembered_thread(&resolving_for);
                let (known, check_unavailable) = match remembered.as_ref() {
                    Some(remembered) => match load_thread_status(remembered).await {
                        Ok(known) => (Some(known), false),
                        Err(_) => (None, true),
                    },
                    None => (None, false),
                };
                let decision = thread_to_use(remembered.as_ref(), known);
                let resolved = match (decision, remembered) {
                    (RememberedThreadDecision::Remembered, Some(thread)) => {
                        Ok((thread, false, check_unavailable))
                    }
                    (RememberedThreadDecision::Fresh, _) => {
                        match list_bot_threads(&resolving_for, ThreadStatusFilter::Active, None)
                            .await
                        {
                            Ok(page) => {
                                if let Some(latest) = page.threads.into_iter().next() {
                                    remember_thread(&resolving_for, &latest.thread_id);
                                    Ok((latest.thread_id, false, false))
                                } else {
                                    mint_and_remember(&resolving_for)
                                        .await
                                        .map(|thread| (thread, true, false))
                                }
                            }
                            Err(_) => Err(()),
                        }
                    }
                    _ => Err(()),
                };
                match resolved {
                    Ok((id, fresh, unavailable)) => {
                        work.thread.set(Some(OpenThread { id, fresh }));
                        work.history_unavailable.set(unavailable);
                    }
                    Err(()) => work.thread_error.set(true),
                }
                work.resolving.set(false);
            });
            agent_id
        });
        provide_context(work);
    }

    /// The assistant the canvas shows, tracked.
    pub(crate) fn agent_id(self) -> Option<BotId> {
        self.agent_id.get()
    }

    /// Resolve the conversation again after a failure.
    pub(crate) fn retry(self) {
        self.resolving.set(true);
        self.resolve_generation
            .update(|generation| *generation = generation.wrapping_add(1));
    }

    /// Open the conversation picked in the work list. The browser keeps only the most recently
    /// opened conversation; the Server's list stays the work identity.
    pub(crate) fn open(self, id: ThreadId) {
        self.pending_open.set_value(None);
        #[cfg(target_arch = "wasm32")]
        if let Some(agent_id) = self.agent_id.get_untracked() {
            remember_thread(&agent_id, &id);
        }
        self.thread.set(Some(OpenThread { id, fresh: false }));
        self.history_unavailable.set(false);
        self.thread_error.set(false);
    }

    /// Remember a conversation for an assistant before navigating to its `/bot` route.
    pub(crate) fn remember_for(self, agent_id: &BotId, thread_id: &ThreadId) {
        #[cfg(target_arch = "wasm32")]
        remember_thread(agent_id, thread_id);
        self.pending_open
            .set_value(Some((agent_id.clone(), thread_id.clone())));
    }

    /// Hand off a freshly accepted direct conversation from `/` to `/bot?agent=<id>` without
    /// waiting on `load_thread_status` or depending on `localStorage`.
    pub(crate) fn open_after_start(self, agent_id: &BotId, thread_id: &ThreadId) {
        self.remember_for(agent_id, thread_id);
        self.work_changed();
    }

    /// Mint and open a new conversation with the shown assistant.
    pub(crate) fn start_new(self) {
        self.pending_open.set_value(None);
        let Some(agent_id) = self.agent_id.get_untracked() else {
            return;
        };
        if self.new_pending.get_untracked() {
            return;
        }
        self.new_pending.set(true);
        self.new_error.set(false);
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            match mint_and_remember(&agent_id).await {
                Ok(id) => {
                    self.thread.set(Some(OpenThread { id, fresh: true }));
                    self.thread_title.set(None);
                    self.history_unavailable.set(false);
                    self.thread_error.set(false);
                }
                Err(()) => self.new_error.set(true),
            }
            self.new_pending.set(false);
        });
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = agent_id;
            self.new_pending.set(false);
            self.new_error.set(true);
        }
    }

    /// The open conversation changed its work: mark a fresh thread persisted and bump the list.
    pub(crate) fn work_changed(self) {
        let was_fresh = self
            .thread
            .with_untracked(|slot| slot.as_ref().is_some_and(|open| open.fresh));
        if was_fresh {
            self.thread.update(|slot| {
                if let Some(open) = slot.as_mut() {
                    open.fresh = false;
                }
            });
        }
        self.changes
            .update(|changes| *changes = changes.wrapping_add(1));
    }

    /// Converge direct-assistant local state after `200 Cleared` history deletion.
    ///
    /// Clears `localStorage` strictly for `row_agent_id`, synchronously unmounts an active
    /// conversation targeting `deleted_thread` before minting a fresh replacement, and refreshes
    /// the sidebar work list.
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(crate) fn clear_after_history_deletion(
        self,
        row_agent_id: &BotId,
        deleted_thread: &ThreadId,
    ) {
        #[cfg(target_arch = "wasm32")]
        clear_remembered_if_matches(row_agent_id, deleted_thread);
        if self.pending_open.with_value(|slot| {
            slot.as_ref()
                .is_some_and(|(agent, thread)| agent == row_agent_id && thread == deleted_thread)
        }) {
            self.pending_open.set_value(None);
        }
        let is_open = self
            .thread
            .with_untracked(|open| open.as_ref().is_some_and(|open| open.id == *deleted_thread));
        if is_open {
            self.thread.set(None);
            self.thread_title.set(None);
            self.start_new();
        }
        self.work_changed();
    }
}

/// The shell's direct-assistant work state.
pub(crate) fn use_bot_work() -> BotWork {
    expect_context::<BotWork>()
}

#[cfg(target_arch = "wasm32")]
async fn mint_and_remember(agent_id: &BotId) -> Result<ThreadId, ()> {
    let thread = mint_thread_id().await.map_err(|_| ())?;
    remember_thread(agent_id, &thread);
    Ok(thread)
}

#[cfg(target_arch = "wasm32")]
fn remembered_thread(agent_id: &BotId) -> Option<ThreadId> {
    let storage = web_sys::window()?.local_storage().ok()??;
    let key = bot_thread_key(agent_id.as_str());
    let raw = storage.get_item(&key).ok()??;
    match plausible_remembered_thread(&raw) {
        Some(thread) => Some(thread),
        None => {
            _ = storage.remove_item(&key);
            None
        }
    }
}

#[cfg(target_arch = "wasm32")]
fn remember_thread(agent_id: &BotId, thread: &ThreadId) {
    let Some(storage) = web_sys::window().and_then(|window| window.local_storage().ok().flatten())
    else {
        return;
    };
    let (key, value) = remembered_entry(agent_id.as_str(), thread);
    _ = storage.set_item(&key, &value);
}

#[cfg(target_arch = "wasm32")]
fn clear_remembered_if_matches(agent_id: &BotId, deleted_thread: &ThreadId) {
    let Some(storage) = web_sys::window().and_then(|window| window.local_storage().ok().flatten())
    else {
        return;
    };
    let key = bot_thread_key(agent_id.as_str());
    if storage.get_item(&key).ok().flatten().as_deref() == Some(deleted_thread.as_str()) {
        _ = storage.remove_item(&key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_open_consumes_once_for_matching_agent_and_clears_on_mismatch() {
        let mut slot = Some((BotId::new("bot-a"), ThreadId::new("thread-1")));
        assert_eq!(
            take_pending_open(&mut slot, &BotId::new("bot-a")),
            Some(ThreadId::new("thread-1"))
        );
        assert!(slot.is_none());
        assert_eq!(take_pending_open(&mut slot, &BotId::new("bot-a")), None);

        let mut mismatch = Some((BotId::new("bot-a"), ThreadId::new("thread-2")));
        assert_eq!(take_pending_open(&mut mismatch, &BotId::new("bot-b")), None);
        assert!(mismatch.is_none());
    }

    #[test]
    fn open_after_start_stages_pending_open_and_bumps_changes() {
        Owner::new().with(|| {
            BotWork::provide();
            let work = use_bot_work();
            assert_eq!(work.changes.get_untracked(), 0);
            work.open_after_start(&BotId::new("bot-a"), &ThreadId::new("thread-9"));
            assert_eq!(work.changes.get_untracked(), 1);
            let taken = work
                .pending_open
                .try_update_value(|slot| take_pending_open(slot, &BotId::new("bot-a")))
                .flatten();
            assert_eq!(taken, Some(ThreadId::new("thread-9")));
            assert!(work.pending_open.get_value().is_none());
        });
    }
}
