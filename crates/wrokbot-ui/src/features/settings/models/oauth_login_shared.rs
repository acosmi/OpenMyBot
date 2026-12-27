//! Shared non-generic login polling helpers and capability gate shell for SDK gateway and
//! built-in account bridge sections inside `/settings/models` (`spec revision R494` / `V7-IMPL-106`).

#![cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, unused_variables)
)]

use leptos::prelude::*;

use crate::i18n::{t, use_i18n};
use crate::primitives::{Button, ButtonSize, ButtonVariant};
use crate::runtime_capabilities::{
    RuntimeCapabilitiesDirectory, SourceSurfacePolicy, capability_reason_text,
};

/// Post-response serial polling delay in milliseconds during an active host-memory login task.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) const LOGIN_POLL_INTERVAL_MS: i32 = 1500;

/// Fast polling interval while the Desktop login task is starting or completing (`spec revision R495`).
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) const LOGIN_POLL_FAST_MS: i32 = 350;

/// Moderate polling interval while waiting for user authorization in the system browser
/// (paired with 0ms `focus`/`visibilitychange` wake on return, `spec revision R495`).
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) const LOGIN_POLL_WAITING_MS: i32 = 1000;

/// Bounded read-only catalog polling delays after `Enrolled` while backend `run_login_task`
/// commits the sole automatic `GET /api/v4/managed-models` refresh (`spec revision R495`).
#[cfg(target_arch = "wasm32")]
const POST_ENROLL_CATALOG_READ_DELAYS_MS: &[i32] = &[350, 700, 1200, 2000, 3000];

/// Grace window past `expires_at` before issuing one final converging poll and stopping.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) const LOGIN_EXPIRY_GRACE_MS: f64 = 5000.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadStatus {
    Idle,
    Loading,
    Ready,
    Failed,
}

/// Snapshot captured before initiating a re-login on an existing connection row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReloginPrior {
    pub(crate) connection_id: String,
    pub(crate) revision: i64,
}

/// Non-terminal timing decision returned by [`evaluate_poll_timing`].
#[cfg(any(target_arch = "wasm32", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PollTiming {
    ScheduleNext(i32),
    FinalPoll,
    StopTimedOut,
}

/// Evaluate whether a non-terminal login poll should sleep, issue its final converging poll, or stop.
#[cfg(any(target_arch = "wasm32", test))]
#[inline(never)]
#[must_use]
pub(crate) fn evaluate_poll_timing(
    expires_at_nanos: i128,
    now_ms: f64,
    final_poll_done: bool,
) -> PollTiming {
    evaluate_poll_timing_with_interval(
        expires_at_nanos,
        now_ms,
        final_poll_done,
        LOGIN_POLL_INTERVAL_MS,
    )
}

/// Adaptive variant for SDK gateway logins: polls rapidly during `Starting`/`Completing` and
/// gently during `Waiting` while relying on 0ms `focus`/`visibilitychange` wake (`spec revision R495`).
#[cfg(any(target_arch = "wasm32", test))]
#[inline(never)]
#[must_use]
pub(crate) fn evaluate_adaptive_poll_timing(
    expires_at_nanos: i128,
    now_ms: f64,
    final_poll_done: bool,
    fast_phase: bool,
) -> PollTiming {
    let delay = if fast_phase {
        LOGIN_POLL_FAST_MS
    } else {
        LOGIN_POLL_WAITING_MS
    };
    evaluate_poll_timing_with_interval(expires_at_nanos, now_ms, final_poll_done, delay)
}

#[cfg(any(target_arch = "wasm32", test))]
fn evaluate_poll_timing_with_interval(
    expires_at_nanos: i128,
    now_ms: f64,
    final_poll_done: bool,
    interval_ms: i32,
) -> PollTiming {
    let expires_ms = expires_at_nanos as f64 / 1_000_000.0;
    if now_ms >= expires_ms + LOGIN_EXPIRY_GRACE_MS {
        if final_poll_done {
            PollTiming::StopTimedOut
        } else {
            PollTiming::FinalPoll
        }
    } else {
        PollTiming::ScheduleNext(interval_ms)
    }
}

/// Single in-flight guard ensuring `focus`/`visibilitychange` 0ms wakes never overlap duplicate
/// `GET /api/me/sdk-gateway-logins/{id}` requests while guaranteeing one immediate follow-up poll
/// if a wake arrived mid-request (`spec revision R495`).
#[cfg(any(target_arch = "wasm32", test))]
#[derive(Clone, Copy)]
pub(crate) struct LoginPollGate {
    in_flight: RwSignal<bool>,
    wake_pending: RwSignal<bool>,
}

#[cfg(any(target_arch = "wasm32", test))]
impl LoginPollGate {
    pub(crate) fn new() -> Self {
        Self {
            in_flight: RwSignal::new(false),
            wake_pending: RwSignal::new(false),
        }
    }

    /// Attempt to start a poll request. Returns `false` and coalesces one follow-up wake if a
    /// poll is already in flight.
    pub(crate) fn try_begin(self) -> bool {
        if self.in_flight.try_get_untracked().unwrap_or(true) {
            _ = self.wake_pending.try_set(true);
            return false;
        }
        _ = self.in_flight.try_set(true);
        _ = self.wake_pending.try_set(false);
        true
    }

    /// Complete the in-flight poll and report whether a wake arrived while it was executing.
    pub(crate) fn finish_and_take_wake(self) -> bool {
        _ = self.in_flight.try_set(false);
        let wake = self.wake_pending.try_get_untracked().unwrap_or(false);
        _ = self.wake_pending.try_set(false);
        wake
    }

    /// Reset gate state when starting a new login epoch or cancelling.
    pub(crate) fn reset(self) {
        _ = self.in_flight.try_set(false);
        _ = self.wake_pending.try_set(false);
    }
}

/// Best-effort fire-and-forget Desktop SDK gateway connection prewarm (`spec revision R495`).
#[cfg(target_arch = "wasm32")]
pub(crate) fn trigger_sdk_gateway_prewarm() {
    leptos::task::spawn_local(async move {
        crate::api::prewarm_sdk_gateway_login().await;
    });
}

/// Install `window` `focus` and `document` `visibilitychange` listeners ONLY while `active` is
/// `true`, firing `on_wake` at 0ms when the user returns from the system browser (`spec revision R495`).
#[cfg(target_arch = "wasm32")]
pub(crate) fn install_login_resume_wake(active: Signal<bool>, on_wake: UnsyncCallback<()>) {
    use wasm_bindgen::{JsCast as _, closure::Closure};

    Effect::new(move |_| {
        if !active.get() {
            return;
        }
        let Some(window) = web_sys::window() else {
            return;
        };
        let on_focus = Closure::<dyn FnMut(web_sys::Event)>::new(move |_| {
            on_wake.run(());
        });
        _ = window.add_event_listener_with_callback("focus", on_focus.as_ref().unchecked_ref());
        let on_vis = window.document().map(|document| {
            let obs_doc = document.clone();
            let cb = Closure::<dyn FnMut(web_sys::Event)>::new(move |_| {
                if obs_doc.visibility_state() == web_sys::VisibilityState::Visible {
                    on_wake.run(());
                }
            });
            _ = document
                .add_event_listener_with_callback("visibilitychange", cb.as_ref().unchecked_ref());
            (document, cb)
        });
        let handle = StoredValue::new_local(Some((window, on_focus, on_vis)));
        on_cleanup(move || {
            handle.update_value(|slot| {
                if let Some((window, on_focus, on_vis)) = slot.take() {
                    _ = window.remove_event_listener_with_callback(
                        "focus",
                        on_focus.as_ref().unchecked_ref(),
                    );
                    if let Some((document, cb)) = on_vis {
                        _ = document.remove_event_listener_with_callback(
                            "visibilitychange",
                            cb.as_ref().unchecked_ref(),
                        );
                    }
                }
            });
        });
    });
}

/// Bounded read-only catalog convergence after `Enrolled`: observes backend `run_login_task`'s
/// sole automatic `GET /api/v4/managed-models` refresh via `GET` catalog reads without issuing a
/// duplicate `POST /refresh` write (`spec revision R495`).
#[cfg(target_arch = "wasm32")]
pub(crate) fn schedule_post_enroll_catalog_convergence(
    enrolled_connection_id: String,
    step_index: usize,
    epoch: u64,
    epoch_signal: RwSignal<u64>,
    on_synced: UnsyncCallback<()>,
) {
    let Some(&delay_ms) = POST_ENROLL_CATALOG_READ_DELAYS_MS.get(step_index) else {
        return;
    };
    crate::primitives::timing::schedule_timeout(delay_ms, move || {
        if epoch_signal.try_get_untracked() != Some(epoch) {
            return;
        }
        leptos::task::spawn_local(async move {
            if epoch_signal.try_get_untracked() != Some(epoch) {
                return;
            }
            let has_entries = crate::api::list_all_sdk_gateway_model_catalog()
                .await
                .is_ok_and(|entries| {
                    entries.iter().any(|entry| {
                        entry
                            .connection_id
                            .eq_ignore_ascii_case(&enrolled_connection_id)
                    })
                });
            if epoch_signal.try_get_untracked() != Some(epoch) {
                return;
            }
            if has_entries {
                on_synced.run(());
            } else {
                schedule_post_enroll_catalog_convergence(
                    enrolled_connection_id,
                    step_index + 1,
                    epoch,
                    epoch_signal,
                    on_synced,
                );
            }
        });
    });
}

/// Determine whether a completed re-login replaced `connection_id` or advanced `revision`.
#[cfg(any(target_arch = "wasm32", test))]
#[inline(never)]
#[must_use]
pub(crate) fn relogin_needs_repick(
    prior: Option<&ReloginPrior>,
    completed_connection_id: &str,
    refreshed_revision: Option<i64>,
) -> bool {
    let Some(prior) = prior else {
        return false;
    };
    if !prior
        .connection_id
        .eq_ignore_ascii_case(completed_connection_id)
    {
        return true;
    }
    refreshed_revision.is_none_or(|revision| revision != prior.revision)
}

/// Render the non-interactive capability states shared by SDK gateway and Account Bridge sections.
///
/// Returns `None` when `policy` is `SourceSurfacePolicy::Interactive`, signaling the caller to
/// mount its source-specific interactive view.
#[inline(never)]
pub(crate) fn render_non_interactive_capability_gate(
    policy: SourceSurfacePolicy,
    caps: RuntimeCapabilitiesDirectory,
) -> Option<AnyView> {
    let i18n = use_i18n();
    match policy {
        SourceSurfacePolicy::Loading => Some(
            view! {
                <p class="ob-loading" role="status">{move || t!(i18n, common.loading)}</p>
            }
            .into_any(),
        ),
        SourceSurfacePolicy::LoadFailed => Some(
            view! {
                <div class="ob-readonly-capability-bar" role="status">
                    <span>{move || t!(i18n, models.capability_load_failed)}</span>
                    <Button
                        variant=ButtonVariant::Chip
                        size=ButtonSize::Small
                        on_activate=move |_| caps.reload()
                    >
                        {move || t!(i18n, common.retry)}
                    </Button>
                </div>
            }
            .into_any(),
        ),
        SourceSurfacePolicy::ReadOnlyBlocked(reason) => Some(
            view! {
                <div class="ob-readonly-capability-bar" role="status">
                    <span>{move || capability_reason_text(i18n.get_locale(), reason)}</span>
                </div>
            }
            .into_any(),
        ),
        SourceSurfacePolicy::Interactive { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_poll_gate_enforces_single_in_flight_and_coalesces_wake() {
        Owner::new().with(|| {
            let gate = LoginPollGate::new();
            assert!(gate.try_begin());
            // Concurrent wake while in-flight is rejected and recorded as one pending wake.
            assert!(!gate.try_begin());
            assert!(!gate.try_begin());
            assert!(gate.finish_and_take_wake());
            // Next poll starts cleanly and has no pending wake unless another arrives.
            assert!(gate.try_begin());
            assert!(!gate.finish_and_take_wake());
            // Reset clears stale state.
            assert!(gate.try_begin());
            assert!(!gate.try_begin());
            gate.reset();
            assert!(gate.try_begin());
            assert!(!gate.finish_and_take_wake());
        });
    }

    #[test]
    fn adaptive_poll_timing_distinguishes_fast_and_waiting_phases() {
        let expires_nanos = 1_700_000_000_i128 * 1_000_000_000_i128;
        let before_ms = 1_700_000_000_000.0;
        let past_grace_ms = before_ms + LOGIN_EXPIRY_GRACE_MS;

        assert_eq!(
            evaluate_adaptive_poll_timing(expires_nanos, before_ms, false, true),
            PollTiming::ScheduleNext(LOGIN_POLL_FAST_MS)
        );
        assert_eq!(
            evaluate_adaptive_poll_timing(expires_nanos, before_ms, false, false),
            PollTiming::ScheduleNext(LOGIN_POLL_WAITING_MS)
        );
        assert_eq!(
            evaluate_adaptive_poll_timing(expires_nanos, past_grace_ms, false, true),
            PollTiming::FinalPoll
        );
        assert_eq!(
            evaluate_adaptive_poll_timing(expires_nanos, past_grace_ms, true, false),
            PollTiming::StopTimedOut
        );
    }
}
