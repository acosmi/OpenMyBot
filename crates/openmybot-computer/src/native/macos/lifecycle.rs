//! Detached lifecycle worker and sticky unresolved-effect coordination (`spec revision R491`).
//!
//! Kernel revocation methods (`stop`, `notify_human_takeover`, `notify_environment_change`) and
//! drop-guard `release_acting` calls run exclusively on a single detached task owned by this
//! module, never inside kernel callbacks or on tool-execution futures that may be cancelled.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use tokio::sync::{Notify, mpsc};

use crate::native::control::NativeControlError;
use crate::native::runtime::{NativeEnvironmentChange, NativeSessionHandle};

/// One lifecycle or cleanup command dispatched to the detached worker task.
pub(crate) enum LifecycleCommand {
    /// Invoke `base_handle.stop()` on the detached task.
    Stop { base_handle: NativeSessionHandle },
    /// Invoke `base_handle.notify_human_takeover()` on the detached task.
    HumanTakeover { base_handle: NativeSessionHandle },
    /// Invoke `base_handle.notify_environment_change(change)` on the detached task.
    EnvironmentChange {
        base_handle: NativeSessionHandle,
        change: NativeEnvironmentChange,
    },
    /// Invoke `action_handle.release_acting()` after a dropped `perform` future.
    ReleaseActing {
        action_handle: NativeSessionHandle,
        base_handle: Option<NativeSessionHandle>,
    },
}

#[cfg(test)]
type RevocationObserver = Arc<dyn Fn(&'static str) + Send + Sync>;
#[cfg(test)]
type RevocationObserverSlot = Arc<StdMutex<Option<RevocationObserver>>>;

/// Shared lifecycle state mediating between the adapter and its detached revocation task.
pub(crate) struct LifecycleCoordinator {
    tx: mpsc::UnboundedSender<LifecycleCommand>,
    /// Number of queued/executing revocation commands (excluding standalone `ReleaseActing`).
    revocations_in_flight: Arc<AtomicUsize>,
    /// Total queued/executing commands on the detached worker.
    pending_commands: Arc<AtomicUsize>,
    /// Signaled whenever `revocations_in_flight` or `pending_commands` drops to zero.
    idle_notify: Arc<Notify>,
    /// Process-level sticky unresolved-effect latch. Never resets once set.
    unresolved_effect: Arc<AtomicBool>,
    /// Active base handle retained while grants, in-flight actions, or detached commands exist.
    base_handle: Arc<StdMutex<Option<NativeSessionHandle>>>,
    /// Optional hook notified on the detached task right before each kernel revocation (tests).
    #[cfg(test)]
    revocation_observer: RevocationObserverSlot,
}

impl LifecycleCoordinator {
    /// Spawn the single detached lifecycle worker on the current Tokio runtime.
    pub(crate) fn spawn(
        unresolved_effect: Arc<AtomicBool>,
        base_handle: Arc<StdMutex<Option<NativeSessionHandle>>>,
    ) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let revocations_in_flight = Arc::new(AtomicUsize::new(0));
        let pending_commands = Arc::new(AtomicUsize::new(0));
        let idle_notify = Arc::new(Notify::new());
        #[cfg(test)]
        let revocation_observer: RevocationObserverSlot = Arc::new(StdMutex::new(None));

        let worker_revocations = Arc::clone(&revocations_in_flight);
        let worker_pending = Arc::clone(&pending_commands);
        let worker_idle = Arc::clone(&idle_notify);
        let worker_unresolved = Arc::clone(&unresolved_effect);
        let worker_base = Arc::clone(&base_handle);
        #[cfg(test)]
        let worker_observer = Arc::clone(&revocation_observer);

        tokio::spawn(async move {
            run_detached_worker(
                rx,
                worker_revocations,
                worker_pending,
                worker_idle,
                worker_unresolved,
                worker_base,
                #[cfg(test)]
                worker_observer,
            )
            .await;
        });

        Self {
            tx,
            revocations_in_flight,
            pending_commands,
            idle_notify,
            unresolved_effect,
            base_handle,
            #[cfg(test)]
            revocation_observer,
        }
    }

    #[cfg(test)]
    pub(crate) fn set_revocation_observer(&self, observer: RevocationObserver) {
        if let Ok(mut slot) = self.revocation_observer.lock() {
            *slot = Some(observer);
        }
    }

    /// Submit a kernel revocation (`stop`, `notify_human_takeover`, or
    /// `notify_environment_change`) to the detached task.
    pub(crate) fn submit_revocation(&self, cmd: LifecycleCommand) {
        self.revocations_in_flight.fetch_add(1, Ordering::SeqCst);
        self.pending_commands.fetch_add(1, Ordering::SeqCst);
        if self.tx.send(cmd).is_err() {
            self.revocations_in_flight.fetch_sub(1, Ordering::SeqCst);
            self.pending_commands.fetch_sub(1, Ordering::SeqCst);
            self.idle_notify.notify_waiters();
        }
    }

    /// Submit a drop-guard `release_acting` call to the detached task.
    pub(crate) fn submit_release_acting(
        &self,
        action_handle: NativeSessionHandle,
        base_handle: Option<NativeSessionHandle>,
    ) {
        self.pending_commands.fetch_add(1, Ordering::SeqCst);
        let cmd = LifecycleCommand::ReleaseActing {
            action_handle,
            base_handle,
        };
        if self.tx.send(cmd).is_err() {
            self.pending_commands.fetch_sub(1, Ordering::SeqCst);
            self.idle_notify.notify_waiters();
        }
    }

    /// Wait until all in-flight revocations from a prior session lifecycle have completed.
    pub(crate) async fn wait_for_revocations(&self) {
        loop {
            let notified = self.idle_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.revocations_in_flight.load(Ordering::SeqCst) == 0 {
                return;
            }
            notified.await;
        }
    }

    /// Wait until all detached worker commands (including drop-guard releases) have completed.
    #[cfg(test)]
    pub(crate) async fn wait_until_idle(&self) {
        loop {
            let notified = self.idle_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.pending_commands.load(Ordering::SeqCst) == 0 {
                return;
            }
            notified.await;
        }
    }

    /// Return true when no detached revocation or cleanup command is queued or running.
    pub(crate) fn is_idle(&self) -> bool {
        self.pending_commands.load(Ordering::SeqCst) == 0
    }

    /// Synchronize any kernel-recorded `effect_unresolved()` into the sticky process-level latch.
    pub(crate) fn sync_unresolved_from_base(&self) -> bool {
        if self.unresolved_effect.load(Ordering::SeqCst) {
            return true;
        }
        let kernel_unresolved = self
            .base_handle
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(NativeSessionHandle::effect_unresolved))
            .unwrap_or(false);
        if kernel_unresolved {
            self.unresolved_effect.store(true, Ordering::SeqCst);
            return true;
        }
        false
    }
}

async fn run_detached_worker(
    mut rx: mpsc::UnboundedReceiver<LifecycleCommand>,
    revocations_in_flight: Arc<AtomicUsize>,
    pending_commands: Arc<AtomicUsize>,
    idle_notify: Arc<Notify>,
    unresolved_effect: Arc<AtomicBool>,
    base_handle_slot: Arc<StdMutex<Option<NativeSessionHandle>>>,
    #[cfg(test)] revocation_observer: RevocationObserverSlot,
) {
    while let Some(cmd) = rx.recv().await {
        match cmd {
            LifecycleCommand::Stop { base_handle } => {
                #[cfg(test)]
                notify_observer(&revocation_observer, "stop");
                let res = base_handle.stop().await;
                latch_revocation_unresolved(&unresolved_effect, &base_handle, res);
                revocations_in_flight.fetch_sub(1, Ordering::SeqCst);
            }
            LifecycleCommand::HumanTakeover { base_handle } => {
                #[cfg(test)]
                notify_observer(&revocation_observer, "notify_human_takeover");
                let res = base_handle.notify_human_takeover().await;
                latch_revocation_unresolved(&unresolved_effect, &base_handle, res);
                revocations_in_flight.fetch_sub(1, Ordering::SeqCst);
            }
            LifecycleCommand::EnvironmentChange {
                base_handle,
                change,
            } => {
                #[cfg(test)]
                notify_observer(&revocation_observer, "notify_environment_change");
                let res = base_handle.notify_environment_change(change).await;
                latch_revocation_unresolved(&unresolved_effect, &base_handle, res);
                revocations_in_flight.fetch_sub(1, Ordering::SeqCst);
            }
            LifecycleCommand::ReleaseActing {
                action_handle,
                base_handle,
            } => {
                let _ = action_handle.release_acting().await;
                if action_handle.effect_unresolved()
                    || base_handle
                        .as_ref()
                        .is_some_and(NativeSessionHandle::effect_unresolved)
                {
                    unresolved_effect.store(true, Ordering::SeqCst);
                }
            }
        }
        // Always sync the retained base handle's unresolved flag after each step.
        if let Ok(guard) = base_handle_slot.lock()
            && guard
                .as_ref()
                .is_some_and(NativeSessionHandle::effect_unresolved)
        {
            unresolved_effect.store(true, Ordering::SeqCst);
        }
        pending_commands.fetch_sub(1, Ordering::SeqCst);
        idle_notify.notify_waiters();
    }
}

fn latch_revocation_unresolved(
    unresolved_effect: &AtomicBool,
    base_handle: &NativeSessionHandle,
    result: Result<(), NativeControlError>,
) {
    let cleanup_failed = matches!(
        result,
        Err(NativeControlError::ReconciliationRequired(_) | NativeControlError::PlatformError(_))
    );
    if cleanup_failed || base_handle.effect_unresolved() {
        unresolved_effect.store(true, Ordering::SeqCst);
    }
}

#[cfg(test)]
fn notify_observer(slot: &RevocationObserverSlot, kind: &'static str) {
    let cb = slot.lock().ok().and_then(|g| g.clone());
    if let Some(cb) = cb {
        cb(kind);
    }
}
