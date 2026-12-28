//! Shared confirmation dialog and state synchronization for thread history deletion.

use leptos::prelude::*;
#[cfg(any(target_arch = "wasm32", test))]
use openmybot_contracts::command::{ThreadHistoryDeletionReceipt, ThreadHistoryDeletionState};
use openmybot_contracts::ids::{BotId, ChannelId, ThreadId};

#[cfg(any(target_arch = "wasm32", test))]
use crate::api::ApiError;
#[cfg(target_arch = "wasm32")]
use crate::api::delete_thread_history;
#[cfg(target_arch = "wasm32")]
use crate::features::bot_threads::use_bot_work;
#[cfg(target_arch = "wasm32")]
use crate::features::channels::run_observation::ObservedRunDirectory;
use crate::i18n::{t_string, use_i18n};
use crate::primitives::{
    Button, ButtonSize, ButtonVariant, Dialog, DialogBody, DialogContent, DialogFooter, Notice,
    NoticePresentation, NoticeTone,
};

/// Which sidebar surface opened the history-deletion dialog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ThreadDeletionTarget {
    /// Direct assistant thread row carrying its own `(row_agent_id, thread_id)`.
    DirectBot {
        agent_id: BotId,
        thread_id: ThreadId,
        label: String,
    },
    /// Channel row carrying `(channel_id, thread_id)` (channel itself stays intact).
    Channel {
        channel_id: ChannelId,
        thread_id: ThreadId,
        label: String,
    },
}

impl ThreadDeletionTarget {
    #[cfg(any(target_arch = "wasm32", test))]
    fn thread_id(&self) -> &ThreadId {
        match self {
            Self::DirectBot { thread_id, .. } | Self::Channel { thread_id, .. } => thread_id,
        }
    }

    fn label(&self) -> &str {
        match self {
            Self::DirectBot { label, .. } | Self::Channel { label, .. } => label,
        }
    }

    const fn is_channel(&self) -> bool {
        matches!(self, Self::Channel { .. })
    }
}

#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeletionPhase {
    Confirm,
    Submitting,
    Pending,
    ReconciliationRequired,
    Cleared,
    NotFound { after_accepted: bool },
    Conflict,
    Failed,
}

#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
#[derive(Clone, Debug, PartialEq, Eq)]
struct DeletionSession {
    epoch: u64,
    target: ThreadDeletionTarget,
    request_id: String,
    saw_accepted: bool,
    phase: DeletionPhase,
}

#[cfg(any(target_arch = "wasm32", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeletionPostAction {
    None,
    /// Authoritative `200 Cleared`: unmount/clear local state and refresh sidebar list.
    Cleared,
    /// `404` after an earlier `202` in the same session: converge sidebar list without faking Cleared.
    RefreshListOnly,
}

impl DeletionSession {
    fn new(epoch: u64, target: ThreadDeletionTarget, request_id: String) -> Self {
        Self {
            epoch,
            target,
            request_id,
            saw_accepted: false,
            phase: DeletionPhase::Confirm,
        }
    }

    fn can_submit(&self) -> bool {
        matches!(
            self.phase,
            DeletionPhase::Confirm
                | DeletionPhase::Pending
                | DeletionPhase::ReconciliationRequired
                | DeletionPhase::Conflict
                | DeletionPhase::Failed
        )
    }

    const fn show_submit_for_phase(phase: Option<DeletionPhase>) -> bool {
        matches!(
            phase,
            Some(
                DeletionPhase::Confirm
                    | DeletionPhase::Submitting
                    | DeletionPhase::Pending
                    | DeletionPhase::ReconciliationRequired
                    | DeletionPhase::Conflict
                    | DeletionPhase::Failed
            )
        )
    }

    #[cfg(any(target_arch = "wasm32", test))]
    fn apply_result(
        &mut self,
        result: Result<ThreadHistoryDeletionReceipt, ApiError>,
    ) -> DeletionPostAction {
        match result {
            Ok(receipt) if receipt.state == ThreadHistoryDeletionState::Cleared => {
                self.phase = DeletionPhase::Cleared;
                DeletionPostAction::Cleared
            }
            Ok(receipt) if receipt.state == ThreadHistoryDeletionState::Pending => {
                self.saw_accepted = true;
                self.phase = DeletionPhase::Pending;
                DeletionPostAction::None
            }
            Ok(_) => {
                self.phase = DeletionPhase::Failed;
                DeletionPostAction::None
            }
            Err(ApiError::ReconciliationRequired) => {
                self.saw_accepted = true;
                self.phase = DeletionPhase::ReconciliationRequired;
                DeletionPostAction::None
            }
            Err(ApiError::NotFound) => {
                let after_accepted = self.saw_accepted;
                self.phase = DeletionPhase::NotFound { after_accepted };
                if after_accepted {
                    DeletionPostAction::RefreshListOnly
                } else {
                    DeletionPostAction::None
                }
            }
            Err(ApiError::Conflict) => {
                self.phase = DeletionPhase::Conflict;
                DeletionPostAction::None
            }
            Err(_) => {
                self.phase = DeletionPhase::Failed;
                DeletionPostAction::None
            }
        }
    }
}

/// Shell-owned controller shared by direct-assistant rows, channel rows, channel detail pages,
/// and the single `<ThreadHistoryDeletionDialog />`.
#[derive(Clone, Copy)]
pub(crate) struct ThreadHistoryDeletionControl {
    open: RwSignal<bool>,
    session: RwSignal<Option<DeletionSession>>,
    next_epoch: RwSignal<u64>,
    /// Bumped whenever a channel's thread history is cleared or converges after `202 -> 404`.
    pub(crate) channel_list_revision: RwSignal<u64>,
    /// Most recently cleared thread id so mounted `ChannelDetailPage` can unmount and reload.
    pub(crate) last_cleared_thread: RwSignal<Option<ThreadId>>,
}

impl ThreadHistoryDeletionControl {
    /// Provide the controller in the `AppLayout` reactive scope.
    pub(crate) fn provide() {
        provide_context(Self {
            open: RwSignal::new(false),
            session: RwSignal::new(None),
            next_epoch: RwSignal::new(0),
            channel_list_revision: RwSignal::new(0),
            last_cleared_thread: RwSignal::new(None),
        });
    }

    pub(crate) fn open_direct_bot(self, agent_id: BotId, thread_id: ThreadId, label: String) {
        self.open_target(ThreadDeletionTarget::DirectBot {
            agent_id,
            thread_id,
            label,
        });
    }

    pub(crate) fn open_channel(self, channel_id: ChannelId, thread_id: ThreadId, label: String) {
        self.open_target(ThreadDeletionTarget::Channel {
            channel_id,
            thread_id,
            label,
        });
    }

    fn open_target(self, target: ThreadDeletionTarget) {
        let mut epoch = 0_u64;
        self.next_epoch.update(|counter| {
            *counter = counter.wrapping_add(1);
            epoch = *counter;
        });
        let request_id = uuid::Uuid::now_v7().to_string();
        self.session
            .set(Some(DeletionSession::new(epoch, target, request_id)));
        self.open.set(true);
    }

    fn close(self) {
        self.open.set(false);
    }
}

/// Access the shell-owned history-deletion controller.
pub(crate) fn use_thread_history_deletion() -> ThreadHistoryDeletionControl {
    expect_context::<ThreadHistoryDeletionControl>()
}

/// Single shared confirmation dialog mounted in `AppLayout` (before `<LocalConfirmationDialog />`).
#[component]
pub(crate) fn ThreadHistoryDeletionDialog() -> AnyView {
    let i18n = use_i18n();
    let control = use_thread_history_deletion();

    let title = move || {
        let is_channel = control
            .session
            .with(|s| s.as_ref().is_some_and(|s| s.target.is_channel()));
        if is_channel {
            t_string!(i18n, thread_deletion.channel_dialog_title).to_owned()
        } else {
            t_string!(i18n, thread_deletion.bot_dialog_title).to_owned()
        }
    };

    let on_close = UnsyncCallback::new(move |_| {
        control.session.set(None);
    });

    view! {
        <Dialog id="thread-history-deletion-dialog" open=control.open on_close>
            <DialogContent title>
                {thread_history_deletion_body(control)}
            </DialogContent>
        </Dialog>
    }
    .into_any()
}

fn thread_history_deletion_body(control: ThreadHistoryDeletionControl) -> AnyView {
    let i18n = use_i18n();
    #[cfg(target_arch = "wasm32")]
    let dialog_owner = Owner::current();
    #[cfg(target_arch = "wasm32")]
    let bot_work = use_bot_work();
    #[cfg(target_arch = "wasm32")]
    let observed_runs = expect_context::<ObservedRunDirectory>();

    let submit = UnsyncCallback::new(move |_| {
        let Some(current) = control.session.get_untracked() else {
            return;
        };
        if !current.can_submit() {
            return;
        }
        let epoch = current.epoch;
        let target = current.target.clone();
        let request_id = current.request_id.clone();
        control.session.update(|slot| {
            if let Some(session) = slot.as_mut()
                && session.epoch == epoch
            {
                session.phase = DeletionPhase::Submitting;
            }
        });
        #[cfg(target_arch = "wasm32")]
        {
            let thread_id = target.thread_id().clone();
            let task = async move {
                let result = delete_thread_history(thread_id.clone(), request_id).await;
                let mut post_action = DeletionPostAction::None;
                let mut applied = false;
                let _ = control.session.try_update(|slot| {
                    if let Some(session) = slot.as_mut()
                        && session.epoch == epoch
                    {
                        applied = true;
                        post_action = session.apply_result(result);
                    }
                });
                if !applied {
                    return;
                }
                match post_action {
                    DeletionPostAction::Cleared => {
                        observed_runs.forget(&thread_id);
                        match target {
                            ThreadDeletionTarget::DirectBot { agent_id, .. } => {
                                bot_work.clear_after_history_deletion(&agent_id, &thread_id);
                            }
                            ThreadDeletionTarget::Channel { .. } => {
                                control
                                    .channel_list_revision
                                    .update(|rev| *rev = rev.wrapping_add(1));
                                control.last_cleared_thread.set(Some(thread_id));
                            }
                        }
                    }
                    DeletionPostAction::RefreshListOnly => {
                        // Do not fake Cleared; refresh sidebar list so background-completed
                        // rows converge automatically.
                        match target {
                            ThreadDeletionTarget::DirectBot { .. } => bot_work.work_changed(),
                            ThreadDeletionTarget::Channel { .. } => {
                                control
                                    .channel_list_revision
                                    .update(|rev| *rev = rev.wrapping_add(1));
                            }
                        }
                    }
                    DeletionPostAction::None => {}
                }
            };
            // Spawn under the stable dialog owner rather than the button click owner so reactive
            // footer updates cannot dispose and abort the in-flight deletion request.
            if let Some(owner) = &dialog_owner {
                owner.with(|| leptos::task::spawn_local_scoped_with_cancellation(task));
            } else {
                leptos::task::spawn_local(task);
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (epoch, target, request_id);
        }
    });

    let busy = Signal::derive(move || {
        control.session.with(|s| {
            s.as_ref()
                .is_some_and(|s| s.phase == DeletionPhase::Submitting)
        })
    });
    let show_submit = Memo::new(move |_| {
        DeletionSession::show_submit_for_phase(
            control.session.with(|s| s.as_ref().map(|s| s.phase)),
        )
    });

    view! {
        <DialogBody>
            {move || {
                let _ = i18n.get_locale();
                control.session.get().map(|session| {
                    let target_label = session.target.label().to_owned();
                    let channel_note = session
                        .target
                        .is_channel()
                        .then(|| t_string!(i18n, thread_deletion.channel_kept_note));
                    let cleared_scope = t_string!(i18n, thread_deletion.scope_cleared);
                    let retained_scope = t_string!(i18n, thread_deletion.scope_retained);
                    let logical_scope = t_string!(i18n, thread_deletion.scope_logical_only);
                    let notice = phase_notice(i18n, session.phase);
                    view! {
                        <p class="ob-page-intro"><strong>{target_label}</strong></p>
                        {channel_note.map(|text| view! { <p class="ob-page-intro">{text}</p> })}
                        <p class="ob-page-intro">{cleared_scope}</p>
                        <p class="ob-page-intro">{retained_scope}</p>
                        <p class="ob-page-intro">{logical_scope}</p>
                        {notice}
                    }
                    .into_any()
                })
            }}
        </DialogBody>
        <DialogFooter>
            <Button
                variant=ButtonVariant::Chip
                size=ButtonSize::Medium
                disabled=busy
                on_activate=move |_| control.close()
            >
                {move || {
                    let terminal = control.session.with(|s| {
                        s.as_ref().is_some_and(|s| {
                            matches!(
                                s.phase,
                                DeletionPhase::Cleared | DeletionPhase::NotFound { .. }
                            )
                        })
                    });
                    if terminal {
                        t_string!(i18n, common.close).to_owned()
                    } else {
                        t_string!(i18n, common.cancel).to_owned()
                    }
                }}
            </Button>
            <Show when=move || show_submit.get()>
                <Button
                    variant=ButtonVariant::DangerText
                    size=ButtonSize::Medium
                    disabled=busy
                    loading=busy
                    on_activate=submit
                >
                    {move || {
                        let phase = control
                            .session
                            .with(|s| s.as_ref().map(|s| s.phase));
                        match phase {
                            Some(DeletionPhase::Pending) => {
                                t_string!(i18n, thread_deletion.continue_action).to_owned()
                            }
                            Some(
                                DeletionPhase::ReconciliationRequired
                                | DeletionPhase::Conflict
                                | DeletionPhase::Failed,
                            ) => t_string!(i18n, common.retry).to_owned(),
                            _ => t_string!(i18n, thread_deletion.confirm_action).to_owned(),
                        }
                    }}
                </Button>
            </Show>
        </DialogFooter>
    }
    .into_any()
}

#[inline(never)]
fn inline_notice(tone: NoticeTone, text: &'static str) -> AnyView {
    view! {
        <Notice tone presentation=NoticePresentation::Inline>
            <span>{text}</span>
        </Notice>
    }
    .into_any()
}

fn phase_notice(
    i18n: leptos_i18n::I18nContext<crate::i18n::Locale>,
    phase: DeletionPhase,
) -> Option<AnyView> {
    match phase {
        DeletionPhase::Confirm | DeletionPhase::Submitting => None,
        DeletionPhase::Pending => Some(inline_notice(
            NoticeTone::Status,
            t_string!(i18n, thread_deletion.pending_notice),
        )),
        DeletionPhase::ReconciliationRequired => Some(inline_notice(
            NoticeTone::Caution,
            t_string!(i18n, thread_deletion.reconciliation_notice),
        )),
        DeletionPhase::Cleared => Some(inline_notice(
            NoticeTone::Success,
            t_string!(i18n, thread_deletion.cleared_notice),
        )),
        DeletionPhase::NotFound { .. } => Some(inline_notice(
            NoticeTone::Caution,
            t_string!(i18n, thread_deletion.not_found_notice),
        )),
        DeletionPhase::Conflict => Some(inline_notice(
            NoticeTone::Caution,
            t_string!(i18n, thread_deletion.conflict_notice),
        )),
        DeletionPhase::Failed => Some(inline_notice(
            NoticeTone::Error,
            t_string!(i18n, thread_deletion.failed_notice),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_session() -> DeletionSession {
        let request_id = uuid::Uuid::now_v7().to_string();
        DeletionSession::new(
            1,
            ThreadDeletionTarget::DirectBot {
                agent_id: BotId::new("bot-b"),
                thread_id: ThreadId::new("019a0300-0000-7000-8000-000000000010"),
                label: "Draft".to_owned(),
            },
            request_id,
        )
    }

    #[test]
    fn pending_and_reconciliation_keep_same_uuidv7_request_id_until_cleared() {
        let mut session = sample_session();
        let original_req = session.request_id.clone();
        assert_eq!(
            openmybot_contracts::artifacts::canonical_artifact_uuid_v7(&original_req).as_deref(),
            Some(original_req.as_str())
        );

        let action = session.apply_result(Ok(ThreadHistoryDeletionReceipt {
            thread_id: session.target.thread_id().clone(),
            request_id: original_req.clone(),
            state: ThreadHistoryDeletionState::Pending,
        }));
        assert_eq!(action, DeletionPostAction::None);
        assert_eq!(session.phase, DeletionPhase::Pending);
        assert!(session.saw_accepted);
        assert!(session.can_submit());
        assert_eq!(session.request_id, original_req);

        let action = session.apply_result(Err(ApiError::ReconciliationRequired));
        assert_eq!(action, DeletionPostAction::None);
        assert_eq!(session.phase, DeletionPhase::ReconciliationRequired);
        assert!(session.saw_accepted);
        assert!(session.can_submit());
        assert_eq!(session.request_id, original_req);

        let action = session.apply_result(Ok(ThreadHistoryDeletionReceipt {
            thread_id: session.target.thread_id().clone(),
            request_id: original_req.clone(),
            state: ThreadHistoryDeletionState::Cleared,
        }));
        assert_eq!(action, DeletionPostAction::Cleared);
        assert_eq!(session.phase, DeletionPhase::Cleared);
        assert!(!session.can_submit());
    }

    #[test]
    fn not_found_after_202_refreshes_list_without_faking_cleared() {
        let mut fresh = sample_session();
        assert_eq!(
            fresh.apply_result(Err(ApiError::NotFound)),
            DeletionPostAction::None
        );
        assert_eq!(
            fresh.phase,
            DeletionPhase::NotFound {
                after_accepted: false
            }
        );

        let mut after_202 = sample_session();
        let _ = after_202.apply_result(Err(ApiError::ReconciliationRequired));
        assert_eq!(
            after_202.apply_result(Err(ApiError::NotFound)),
            DeletionPostAction::RefreshListOnly
        );
        assert_eq!(
            after_202.phase,
            DeletionPhase::NotFound {
                after_accepted: true
            }
        );
        assert!(!after_202.can_submit());
    }

    #[test]
    fn submit_button_remains_mounted_across_submitting_and_hides_only_on_terminal_phases() {
        for phase in [
            DeletionPhase::Confirm,
            DeletionPhase::Submitting,
            DeletionPhase::Pending,
            DeletionPhase::ReconciliationRequired,
            DeletionPhase::Conflict,
            DeletionPhase::Failed,
        ] {
            assert!(DeletionSession::show_submit_for_phase(Some(phase)));
        }
        assert!(!DeletionSession::show_submit_for_phase(Some(
            DeletionPhase::Cleared
        )));
        assert!(!DeletionSession::show_submit_for_phase(Some(
            DeletionPhase::NotFound {
                after_accepted: false,
            }
        )));
        assert!(!DeletionSession::show_submit_for_phase(Some(
            DeletionPhase::NotFound {
                after_accepted: true,
            }
        )));
        assert!(!DeletionSession::show_submit_for_phase(None));
    }
}
