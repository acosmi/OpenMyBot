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
    let expires_ms = expires_at_nanos as f64 / 1_000_000.0;
    if now_ms >= expires_ms + LOGIN_EXPIRY_GRACE_MS {
        if final_poll_done {
            PollTiming::StopTimedOut
        } else {
            PollTiming::FinalPoll
        }
    } else {
        PollTiming::ScheduleNext(LOGIN_POLL_INTERVAL_MS)
    }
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
