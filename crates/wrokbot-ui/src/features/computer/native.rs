//! Desktop macOS native accessibility control section inside Zone 4 (`spec revision R491`).
//!
//! Strictly separated from Browser screen viewing: never renders a native screen preview or
//! captures viewer mouse/keyboard input. All target authority, exclusion rules, and OS permission
//! checks remain host-owned behind the five Desktop `/api/native/*` routes.

#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]

use leptos::prelude::*;
use openmybot_contracts::ids::ThreadId;
#[cfg(any(target_arch = "wasm32", test))]
use openmybot_contracts::native_control::NativeAccessibilityPermissionState;
use openmybot_contracts::native_control::{
    NativeControlMode, NativeControlStateResponse, NativeTargetCandidate,
    NativeTargetCandidatesResponse,
};
use openmybot_contracts::runtime_capabilities::{
    RuntimeCapabilityEntry, RuntimeCapabilityId, RuntimeCapabilityReasonCode,
    RuntimeCapabilityState,
};

use crate::api::ApiError;
use crate::api::desktop_transport::is_tauri_host;
use crate::features::channels::run_observation::{OutputPhase, RunObservation};
use crate::i18n::{Locale, t, t_string, td_string, use_i18n};
use crate::icons::Icon;
use crate::local_confirmation::LocalConfirmationControl;
#[cfg(target_arch = "wasm32")]
use crate::local_confirmation::prompt_if_required;
use crate::primitives::{
    Badge, BadgeTone, Button, ButtonSize, ButtonVariant, IconSize, IconView, Notice,
    NoticePresentation, NoticeTone,
};
use crate::runtime_capabilities::{RuntimeCapabilitiesDirectory, RuntimeCapabilitiesStatus};
use crate::shell::app_sidebar::ShellAccount;

#[cfg(target_arch = "wasm32")]
const ACTING_POLL_INTERVAL_MS: i32 = 2_500;
#[cfg(target_arch = "wasm32")]
const COUNTDOWN_TICK_INTERVAL_MS: i32 = 1_000;

const NATIVE_PRIMARY_ACTION_ID: &str = "workspace-native-primary-action";
const NATIVE_REVOKE_ACTION_ID: &str = "workspace-native-revoke-action";

/// Closed UI surface policy for the macOS native accessibility control section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NativeSurfacePolicy {
    /// Non-Desktop (Web / Server) host: do not render the Desktop-only native section or call `/api/native/*`.
    Hidden,
    /// Capabilities are loading: render heading + loading hint with zero `/api/native/*` calls.
    Loading,
    /// Capabilities read failed or omitted `native_control`: read-only retry bar, zero `/api/native/*` calls.
    LoadFailed,
    /// Unsupported host, missing/invalid boundaries, missing product permission, or owner lock held
    /// by another instance: read-only reason bar, zero action buttons, zero `/api/native/*` calls.
    ReadOnlyBlocked(RuntimeCapabilityReasonCode),
    /// `(Unavailable, SourceUnproven)`: may indicate sticky process-level `Unknown`. Permit ONLY
    /// read-only `GET /api/native/threads/{thread_id}` when a thread is selected to surface the
    /// mandatory restart-to-recover notice; forbid all mutations, candidate listing, and OS prompts.
    SourceUnprovenReadOnly,
    /// `(PermissionRequired, OsPermissionAccessibilityRequired)`: show permission explanation and
    /// permit ONLY `POST /api/native/os-permission` and capability refresh.
    RequestAccessibilityPermission,
    /// `(Ready, CurrentChecksAvailable)`: full native control interaction when a thread is selected.
    Interactive,
}

/// Evaluate the exact native control surface policy from host mode and `native_control` capability.
#[must_use]
pub(crate) const fn native_surface_policy(
    is_tauri: bool,
    status: RuntimeCapabilitiesStatus,
    entry: Option<RuntimeCapabilityEntry>,
) -> NativeSurfacePolicy {
    if !is_tauri {
        return NativeSurfacePolicy::Hidden;
    }
    let Some(entry) = entry else {
        return match status {
            RuntimeCapabilitiesStatus::Idle | RuntimeCapabilitiesStatus::Loading => {
                NativeSurfacePolicy::Loading
            }
            RuntimeCapabilitiesStatus::Failed | RuntimeCapabilitiesStatus::Ready => {
                NativeSurfacePolicy::LoadFailed
            }
        };
    };
    match (entry.state(), entry.reason_code()) {
        (RuntimeCapabilityState::Ready, RuntimeCapabilityReasonCode::CurrentChecksAvailable) => {
            NativeSurfacePolicy::Interactive
        }
        (
            RuntimeCapabilityState::PermissionRequired,
            RuntimeCapabilityReasonCode::OsPermissionAccessibilityRequired,
        ) => NativeSurfacePolicy::RequestAccessibilityPermission,
        (RuntimeCapabilityState::Unavailable, RuntimeCapabilityReasonCode::SourceUnproven) => {
            NativeSurfacePolicy::SourceUnprovenReadOnly
        }
        _ => NativeSurfacePolicy::ReadOnlyBlocked(entry.reason_code()),
    }
}

/// True when `reason` is an execution-boundaries configuration block that an Admin can fix on
/// `/admin/boundaries`.
#[must_use]
pub(crate) const fn is_policy_configuration_block(reason: RuntimeCapabilityReasonCode) -> bool {
    matches!(
        reason,
        RuntimeCapabilityReasonCode::PolicyUnconfigured
            | RuntimeCapabilityReasonCode::PolicyEmpty
            | RuntimeCapabilityReasonCode::PolicyInvalid
    )
}

/// Exhaustive localized explanation for every closed capability reason code in the native section.
/// Never reuses `models.capability_*` copy.
#[must_use]
pub(crate) fn native_capability_reason_text(
    locale: Locale,
    reason: RuntimeCapabilityReasonCode,
) -> &'static str {
    match reason {
        RuntimeCapabilityReasonCode::CurrentChecksAvailable => {
            td_string!(locale, computer.native_reason_available)
        }
        RuntimeCapabilityReasonCode::PlatformUnimplemented
        | RuntimeCapabilityReasonCode::IndependentApiMissing
        | RuntimeCapabilityReasonCode::SupportUnproven => {
            td_string!(locale, computer.native_reason_unsupported)
        }
        RuntimeCapabilityReasonCode::ReleaseDependencyMissing
        | RuntimeCapabilityReasonCode::ReleaseDependencyUnproven => {
            td_string!(locale, computer.native_reason_release_missing)
        }
        RuntimeCapabilityReasonCode::PolicyUnconfigured
        | RuntimeCapabilityReasonCode::PolicyEmpty
        | RuntimeCapabilityReasonCode::PolicyInvalid => {
            td_string!(locale, computer.native_reason_policy_unconfigured)
        }
        RuntimeCapabilityReasonCode::PolicyUnproven => {
            td_string!(locale, computer.native_reason_policy_unproven)
        }
        RuntimeCapabilityReasonCode::NativeSourceMissing => {
            td_string!(locale, computer.native_reason_lock_held)
        }
        RuntimeCapabilityReasonCode::OsPermissionAccessibilityRequired
        | RuntimeCapabilityReasonCode::OsPermissionInputRequired
        | RuntimeCapabilityReasonCode::OsPermissionCaptureRequired
        | RuntimeCapabilityReasonCode::OsPermissionUnproven
        | RuntimeCapabilityReasonCode::OsPermissionExpired => {
            td_string!(locale, computer.native_reason_accessibility_required)
        }
        RuntimeCapabilityReasonCode::ProductPermissionRequired
        | RuntimeCapabilityReasonCode::ProductPermissionUnproven => {
            td_string!(locale, computer.native_reason_product_permission)
        }
        RuntimeCapabilityReasonCode::LocalConfirmationRequired
        | RuntimeCapabilityReasonCode::LocalConfirmationPending
        | RuntimeCapabilityReasonCode::LocalConfirmationUnavailable
        | RuntimeCapabilityReasonCode::LocalConfirmationUnproven
        | RuntimeCapabilityReasonCode::LocalConfirmationExpired => {
            td_string!(locale, computer.native_reason_local_confirmation)
        }
        RuntimeCapabilityReasonCode::SourceUnproven
        | RuntimeCapabilityReasonCode::SourceExpired
        | RuntimeCapabilityReasonCode::ComputerSourceMissing
        | RuntimeCapabilityReasonCode::ScreenSourceMissing
        | RuntimeCapabilityReasonCode::PixelConsentRequired
        | RuntimeCapabilityReasonCode::PixelConsentUnproven
        | RuntimeCapabilityReasonCode::PixelConsentExpired
        | RuntimeCapabilityReasonCode::ModelKeyMissing
        | RuntimeCapabilityReasonCode::ModelKeyUnproven
        | RuntimeCapabilityReasonCode::ConfigurationMissing
        | RuntimeCapabilityReasonCode::ConfigurationInvalid
        | RuntimeCapabilityReasonCode::ConfigurationUnproven
        | RuntimeCapabilityReasonCode::AccountBridgeSourceBlocked
        | RuntimeCapabilityReasonCode::AccountBridgeSourceUnproven
        | RuntimeCapabilityReasonCode::ProviderDisconnected
        | RuntimeCapabilityReasonCode::ProviderUnproven
        | RuntimeCapabilityReasonCode::ProviderExpired => {
            td_string!(locale, computer.native_reason_unavailable)
        }
    }
}

/// Compute remaining whole seconds from an authoritative server snapshot and monotonic/wall ms.
#[must_use]
pub(crate) fn remaining_seconds_at(
    observed_remaining: u32,
    observed_at_ms: i64,
    now_ms: i64,
) -> u32 {
    if now_ms <= observed_at_ms {
        return observed_remaining;
    }
    let elapsed_secs = u64::try_from((now_ms - observed_at_ms) / 1_000).unwrap_or(u64::MAX);
    let elapsed_u32 = u32::try_from(elapsed_secs).unwrap_or(u32::MAX);
    observed_remaining.saturating_sub(elapsed_u32)
}

/// Format remaining grant seconds as `MM:SS` (e.g. `15:00`, `00:42`).
#[must_use]
pub(crate) fn format_countdown_mm_ss(seconds: u32) -> String {
    format!("{:02}:{:02}", seconds / 60, seconds % 60)
}

/// Whether the native section should run its serial lightweight state reread while open.
#[must_use]
pub(crate) fn should_poll_native_state(
    active: bool,
    policy: NativeSurfacePolicy,
    has_thread: bool,
    control: Option<NativeControlMode>,
    run_phase: Option<OutputPhase>,
) -> bool {
    active
        && has_thread
        && policy == NativeSurfacePolicy::Interactive
        && (control == Some(NativeControlMode::Acting) || run_phase == Some(OutputPhase::Running))
}

/// Closed inline status/error notices for the native control section (`role="status"`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NativeNoticeKind {
    LocalConfirmationNeeded,
    CandidateStaleRefreshed,
    ReconciliationDetected,
    PermissionPromptOpened,
    PermissionStillRequired,
    StateLoadFailed,
    CandidatesLoadFailed,
    ActionFailed,
}

/// Closed mutation failure disposition so unit tests verify every HTTP branch deterministically.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NativeWriteDisposition {
    /// Keep candidate picker open, prompt `LocalConfirmationControl`, never replay automatically.
    PromptLocalConfirmationKeepPicker,
    /// Clear stale candidate selection, notify user, reload candidates and thread state.
    RefreshStaleCandidatesAndState,
    /// Collapse picker, notify user, reread thread state and reload runtime capabilities.
    ClosePickerRereadAndReloadCaps,
    /// Report generic failure without replaying.
    ShowActionFailed,
}

#[must_use]
pub(crate) const fn classify_grant_error(error: ApiError) -> NativeWriteDisposition {
    match error {
        ApiError::LocalConfirmationRequired => {
            NativeWriteDisposition::PromptLocalConfirmationKeepPicker
        }
        ApiError::NotFound => NativeWriteDisposition::RefreshStaleCandidatesAndState,
        ApiError::ReconciliationRequired | ApiError::Server => {
            NativeWriteDisposition::ClosePickerRereadAndReloadCaps
        }
        _ => NativeWriteDisposition::ShowActionFailed,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ObservedNativeState {
    response: NativeControlStateResponse,
    observed_at_ms: i64,
    zero_reread_fired: bool,
}

#[derive(Clone, Copy)]
struct NativeSectionState {
    observed: RwSignal<Option<ObservedNativeState>>,
    state_loading: RwSignal<bool>,
    state_epoch: RwSignal<u64>,
    picker_open: RwSignal<bool>,
    candidates: RwSignal<Option<NativeTargetCandidatesResponse>>,
    candidates_loading: RwSignal<bool>,
    candidates_epoch: RwSignal<u64>,
    selected_candidate: RwSignal<Option<String>>,
    mutation_pending: RwSignal<bool>,
    permission_pending: RwSignal<bool>,
    notice: RwSignal<Option<NativeNoticeKind>>,
    now_ms: RwSignal<i64>,
    reconciliation_caps_reloaded: RwSignal<bool>,
}

impl NativeSectionState {
    fn new() -> Self {
        Self {
            observed: RwSignal::new(None),
            state_loading: RwSignal::new(false),
            state_epoch: RwSignal::new(0),
            picker_open: RwSignal::new(false),
            candidates: RwSignal::new(None),
            candidates_loading: RwSignal::new(false),
            candidates_epoch: RwSignal::new(0),
            selected_candidate: RwSignal::new(None),
            mutation_pending: RwSignal::new(false),
            permission_pending: RwSignal::new(false),
            notice: RwSignal::new(None),
            now_ms: RwSignal::new(now_epoch_ms()),
            reconciliation_caps_reloaded: RwSignal::new(false),
        }
    }

    fn reset_for_thread_change(self) {
        self.state_epoch.update(|e| *e = e.wrapping_add(1));
        self.candidates_epoch.update(|e| *e = e.wrapping_add(1));
        self.observed.set(None);
        self.state_loading.set(false);
        self.picker_open.set(false);
        self.candidates.set(None);
        self.candidates_loading.set(false);
        self.selected_candidate.set(None);
        self.mutation_pending.set(false);
        self.notice.set(None);
        self.reconciliation_caps_reloaded.set(false);
    }

    fn apply_state_snapshot(
        self,
        epoch: u64,
        mut response: NativeControlStateResponse,
        observed_at_ms: i64,
    ) -> bool {
        if self.state_epoch.try_get_untracked() != Some(epoch) {
            return false;
        }
        if response.control == NativeControlMode::ReconciliationRequired {
            response.target = None;
            self.picker_open.set(false);
            self.candidates.set(None);
            self.selected_candidate.set(None);
        }
        self.observed.set(Some(ObservedNativeState {
            response,
            observed_at_ms,
            zero_reread_fired: false,
        }));
        self.state_loading.set(false);
        true
    }

    fn apply_grant_failure(self, error: ApiError) -> NativeWriteDisposition {
        let disposition = classify_grant_error(error);
        match disposition {
            NativeWriteDisposition::PromptLocalConfirmationKeepPicker => {
                self.notice
                    .set(Some(NativeNoticeKind::LocalConfirmationNeeded));
            }
            NativeWriteDisposition::RefreshStaleCandidatesAndState => {
                self.selected_candidate.set(None);
                self.notice
                    .set(Some(NativeNoticeKind::CandidateStaleRefreshed));
            }
            NativeWriteDisposition::ClosePickerRereadAndReloadCaps => {
                self.picker_open.set(false);
                self.selected_candidate.set(None);
                let kind = if error == ApiError::ReconciliationRequired {
                    NativeNoticeKind::ReconciliationDetected
                } else {
                    NativeNoticeKind::ActionFailed
                };
                self.notice.set(Some(kind));
            }
            NativeWriteDisposition::ShowActionFailed => {
                self.notice.set(Some(NativeNoticeKind::ActionFailed));
            }
        }
        disposition
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InteractiveSurface {
    ReconciliationRequired,
    Unavailable,
    Ready,
}

/// Update `now_ms` for one 1-second tick without broadcasting `state.observed`; only transitions
/// `zero_reread_fired` via `update_untracked` on the single tick where the countdown reaches zero.
fn advance_countdown_tick(state: NativeSectionState, now: i64) -> bool {
    state.now_ms.set(now);
    let should_reread = state.observed.with_untracked(|slot| {
        slot.as_ref().is_some_and(|obs| {
            obs.response.target.as_ref().is_some_and(|target| {
                remaining_seconds_at(target.remaining_seconds, obs.observed_at_ms, now) == 0
                    && !obs.zero_reread_fired
            })
        })
    });
    if should_reread {
        state.observed.update_untracked(|slot| {
            if let Some(obs) = slot.as_mut() {
                obs.zero_reread_fired = true;
            }
        });
    }
    should_reread
}

/// Independent macOS Desktop native accessibility control section mounted under Zone 4's
/// `Browser / Computer` tab (`spec revision R491`).
#[component]
pub(crate) fn NativeComputerSection(
    thread: Signal<Option<ThreadId>>,
    observation: Signal<Option<RunObservation>>,
    active: Signal<bool>,
) -> impl IntoView {
    let i18n = use_i18n();
    let capabilities = use_context::<RuntimeCapabilitiesDirectory>();
    let local_confirmation = use_context::<LocalConfirmationControl>();
    let shell_account = use_context::<ShellAccount>();
    let state = NativeSectionState::new();

    let policy = Memo::new(move |_| {
        let (status, entry) = match capabilities {
            Some(directory) => (
                directory.status.get(),
                directory.entry(RuntimeCapabilityId::NativeControl),
            ),
            None => (RuntimeCapabilitiesStatus::Failed, None),
        };
        native_surface_policy(is_tauri_host(), status, entry)
    });
    let current_control_mode = Memo::new(move |_| {
        state
            .observed
            .with(|obs| obs.as_ref().map(|o| o.response.control))
    });
    let has_granted_target = Memo::new(move |_| {
        state
            .observed
            .with(|obs| obs.as_ref().is_some_and(|o| o.response.target.is_some()))
    });
    let has_observed_state = Memo::new(move |_| state.observed.with(Option::is_some));
    let interactive_surface = Memo::new(move |_| match current_control_mode.get() {
        Some(NativeControlMode::ReconciliationRequired) => {
            InteractiveSurface::ReconciliationRequired
        }
        Some(NativeControlMode::Unavailable) => InteractiveSurface::Unavailable,
        _ => InteractiveSurface::Ready,
    });
    #[cfg(target_arch = "wasm32")]
    let run_phase = Memo::new(move |_| observation.with(|obs| obs.as_ref().map(|o| o.phase)));

    let is_admin =
        Signal::derive(move || shell_account.is_some_and(|account| account.admin_visible.get()));

    let reload_state = move |target_thread: ThreadId, show_loading: bool| {
        let next_epoch = state.state_epoch.get_untracked().wrapping_add(1);
        state.state_epoch.set(next_epoch);
        if show_loading {
            state.state_loading.set(true);
        }
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let result = crate::api::native_control::get_control_state(&target_thread).await;
            if state.state_epoch.try_get_untracked() != Some(next_epoch) {
                return;
            }
            match result {
                Ok(response) => {
                    let is_reconciliation =
                        response.control == NativeControlMode::ReconciliationRequired;
                    let now = now_epoch_ms();
                    state.now_ms.set(now);
                    state.apply_state_snapshot(next_epoch, response, now);
                    if is_reconciliation && !state.reconciliation_caps_reloaded.get_untracked() {
                        state.reconciliation_caps_reloaded.set(true);
                        if let Some(directory) = capabilities {
                            directory.reload();
                        }
                    }
                }
                Err(error) => {
                    state.state_loading.set(false);
                    if matches!(error, ApiError::ReconciliationRequired | ApiError::Server)
                        && let Some(directory) = capabilities
                    {
                        directory.reload();
                    }
                    state.notice.set(Some(NativeNoticeKind::StateLoadFailed));
                }
            }
        });
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = target_thread;
            state.state_loading.set(false);
        }
    };

    let load_candidates = move || {
        let next_epoch = state.candidates_epoch.get_untracked().wrapping_add(1);
        state.candidates_epoch.set(next_epoch);
        state.candidates_loading.set(true);
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let result = crate::api::native_control::list_target_candidates().await;
            if state.candidates_epoch.try_get_untracked() != Some(next_epoch) {
                return;
            }
            state.candidates_loading.set(false);
            match result {
                Ok(list) => {
                    let still_selected = state
                        .selected_candidate
                        .get_untracked()
                        .filter(|id| list.candidates.iter().any(|item| &item.candidate_id == id));
                    state.selected_candidate.set(still_selected);
                    state.candidates.set(Some(list));
                }
                Err(error) => {
                    state.candidates.set(None);
                    if matches!(error, ApiError::ReconciliationRequired | ApiError::Server) {
                        state.picker_open.set(false);
                        if let Some(tid) = thread.get_untracked() {
                            reload_state(tid, false);
                        }
                        if let Some(directory) = capabilities {
                            directory.reload();
                        }
                    }
                    state
                        .notice
                        .set(Some(NativeNoticeKind::CandidatesLoadFailed));
                }
            }
        });
        #[cfg(not(target_arch = "wasm32"))]
        {
            state.candidates_loading.set(false);
        }
    };

    // Trigger 2 & 3: thread switch clears prior thread immediately; tab open / policy transition
    // triggers authoritative read when allowed (Interactive or SourceUnprovenReadOnly).
    Effect::new(move |previous_thread: Option<Option<ThreadId>>| {
        let current_thread = thread.get();
        let current_policy = policy.get();
        let is_active = active.get();
        let thread_changed = previous_thread
            .as_ref()
            .is_some_and(|prev| prev != &current_thread);
        if thread_changed {
            state.reset_for_thread_change();
        }
        let allow_read = matches!(
            current_policy,
            NativeSurfacePolicy::Interactive | NativeSurfacePolicy::SourceUnprovenReadOnly
        );
        if !allow_read {
            state.picker_open.set(false);
            state.selected_candidate.set(None);
        } else if is_active && let Some(tid) = current_thread.clone() {
            reload_state(tid, state.observed.get_untracked().is_none());
        }
        current_thread
    });

    // Trigger 4: authoritative reread whenever the active conversation's RunObservation changes
    // (run start, completion, Stop/Cancelled, or Unknown).
    Effect::new(move |previous: Option<Option<(String, OutputPhase)>>| {
        let current = observation
            .get()
            .map(|row| (row.run.as_str().to_owned(), row.phase));
        if previous.is_some()
            && previous.as_ref() != Some(&current)
            && active.get_untracked()
            && matches!(
                policy.get_untracked(),
                NativeSurfacePolicy::Interactive | NativeSurfacePolicy::SourceUnprovenReadOnly
            )
            && let Some(tid) = thread.get_untracked()
        {
            reload_state(tid, false);
        }
        current
    });

    // Window focus / visibilitychange listener: refreshes OS permission status in
    // RequestAccessibilityPermission and rereads thread state when active & interactive.
    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::{JsCast as _, closure::Closure};
        Effect::new(move |_| {
            let current_policy = policy.get();
            let is_active = active.get();
            let listen = is_active
                && matches!(
                    current_policy,
                    NativeSurfacePolicy::RequestAccessibilityPermission
                        | NativeSurfacePolicy::Interactive
                        | NativeSurfacePolicy::SourceUnprovenReadOnly
                );
            if !listen {
                return;
            }
            let Some(window) = web_sys::window() else {
                return;
            };
            let on_focus =
                Closure::<dyn FnMut(web_sys::Event)>::new(move |_| match policy.get_untracked() {
                    NativeSurfacePolicy::RequestAccessibilityPermission => {
                        if let Some(directory) = capabilities {
                            directory.reload();
                        }
                    }
                    NativeSurfacePolicy::Interactive
                    | NativeSurfacePolicy::SourceUnprovenReadOnly => {
                        if let Some(tid) = thread.get_untracked() {
                            reload_state(tid, false);
                        }
                    }
                    _ => {}
                });
            _ = window.add_event_listener_with_callback("focus", on_focus.as_ref().unchecked_ref());
            let doc = window.document();
            let on_vis = doc.clone().map(|document| {
                let obs_doc = document.clone();
                let cb = Closure::<dyn FnMut(web_sys::Event)>::new(move |_| {
                    if obs_doc.visibility_state() == web_sys::VisibilityState::Visible {
                        match policy.get_untracked() {
                            NativeSurfacePolicy::RequestAccessibilityPermission => {
                                if let Some(directory) = capabilities {
                                    directory.reload();
                                }
                            }
                            NativeSurfacePolicy::Interactive
                            | NativeSurfacePolicy::SourceUnprovenReadOnly => {
                                if let Some(tid) = thread.get_untracked() {
                                    reload_state(tid, false);
                                }
                            }
                            _ => {}
                        }
                    }
                });
                _ = document.add_event_listener_with_callback(
                    "visibilitychange",
                    cb.as_ref().unchecked_ref(),
                );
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

    // Trigger 1: 1-second local countdown tick ONLY while panel is active and a target is granted.
    // Subscribes solely to stable Memos so 1s ticks and same-target refreshes never restart the
    // coroutine or invalidate structural DOM / keyboard focus.
    #[cfg(target_arch = "wasm32")]
    {
        Effect::new(move |_| {
            let is_active = active.get();
            let has_target = has_granted_target.get();
            if !is_active || !has_target || policy.get() != NativeSurfacePolicy::Interactive {
                return;
            }
            leptos::task::spawn_local_scoped_with_cancellation(async move {
                loop {
                    sleep_ms(COUNTDOWN_TICK_INTERVAL_MS).await;
                    let should_reread = advance_countdown_tick(state, now_epoch_ms());
                    if should_reread && let Some(tid) = thread.get_untracked() {
                        reload_state(tid, false);
                    }
                }
            });
        });
    }

    // Trigger 5: serial post-response lightweight reread ONLY while active + (Acting or Running).
    // Subscribes solely to Memo-backed control mode and run phase so 1s ticks and same-mode
    // snapshots never starve the 2.5s poll loop.
    #[cfg(target_arch = "wasm32")]
    {
        Effect::new(move |_| {
            let is_active = active.get();
            let current_policy = policy.get();
            let current_thread = thread.get();
            let control = current_control_mode.get();
            let phase = run_phase.get();
            if !should_poll_native_state(
                is_active,
                current_policy,
                current_thread.is_some(),
                control,
                phase,
            ) {
                return;
            }
            let Some(tid) = current_thread else {
                return;
            };
            leptos::task::spawn_local_scoped_with_cancellation(async move {
                loop {
                    sleep_ms(ACTING_POLL_INTERVAL_MS).await;
                    let expected_epoch = state.state_epoch.get_untracked();
                    let result = crate::api::native_control::get_control_state(&tid).await;
                    if state.state_epoch.try_get_untracked() != Some(expected_epoch) {
                        break;
                    }
                    match result {
                        Ok(response) => {
                            let is_reconciliation =
                                response.control == NativeControlMode::ReconciliationRequired;
                            let next_control = response.control;
                            let now = now_epoch_ms();
                            state.now_ms.set(now);
                            state.apply_state_snapshot(expected_epoch, response, now);
                            if is_reconciliation {
                                if !state.reconciliation_caps_reloaded.get_untracked() {
                                    state.reconciliation_caps_reloaded.set(true);
                                    if let Some(directory) = capabilities {
                                        directory.reload();
                                    }
                                }
                                break;
                            }
                            let cur_phase =
                                observation.with_untracked(|obs| obs.as_ref().map(|o| o.phase));
                            if !should_poll_native_state(
                                active.get_untracked(),
                                policy.get_untracked(),
                                thread.get_untracked().as_ref() == Some(&tid),
                                Some(next_control),
                                cur_phase,
                            ) {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
        });
    }

    let request_permission = move |_| {
        if state.permission_pending.get_untracked() {
            return;
        }
        state.permission_pending.set(true);
        state.notice.set(None);
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let result = crate::api::native_control::request_accessibility_permission().await;
            state.permission_pending.set(false);
            match result {
                Ok(resp) => {
                    if resp.permissions.accessibility == NativeAccessibilityPermissionState::Granted
                    {
                        state.notice.set(None);
                    } else {
                        state
                            .notice
                            .set(Some(NativeNoticeKind::PermissionPromptOpened));
                    }
                    if let Some(directory) = capabilities {
                        directory.reload();
                    }
                }
                Err(_) => {
                    state
                        .notice
                        .set(Some(NativeNoticeKind::PermissionStillRequired));
                    if let Some(directory) = capabilities {
                        directory.reload();
                    }
                }
            }
        });
        #[cfg(not(target_arch = "wasm32"))]
        {
            state.permission_pending.set(false);
        }
    };

    let open_picker = move |_| {
        state.notice.set(None);
        state.picker_open.set(true);
        load_candidates();
    };

    let close_picker = move |_| {
        state.picker_open.set(false);
        state.selected_candidate.set(None);
        focus_native_control_later(NATIVE_PRIMARY_ACTION_ID);
    };

    let authorize_selected = move |_| {
        if state.mutation_pending.get_untracked() {
            return;
        }
        let Some(tid) = thread.get_untracked() else {
            return;
        };
        let Some(candidate_id) = state.selected_candidate.get_untracked() else {
            return;
        };
        let next_epoch = state.state_epoch.get_untracked().wrapping_add(1);
        state.state_epoch.set(next_epoch);
        state.mutation_pending.set(true);
        state.notice.set(None);
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let result = crate::api::native_control::grant_target(&tid, &candidate_id).await;
            if state.state_epoch.try_get_untracked() != Some(next_epoch) {
                return;
            }
            state.mutation_pending.set(false);
            match result {
                Ok(response) => {
                    let has_target = response.target.is_some();
                    let now = now_epoch_ms();
                    state.now_ms.set(now);
                    state.apply_state_snapshot(next_epoch, response, now);
                    state.picker_open.set(false);
                    state.selected_candidate.set(None);
                    focus_native_control_later(if has_target {
                        NATIVE_REVOKE_ACTION_ID
                    } else {
                        NATIVE_PRIMARY_ACTION_ID
                    });
                }
                Err(error) => match state.apply_grant_failure(error) {
                    NativeWriteDisposition::PromptLocalConfirmationKeepPicker => {
                        prompt_if_required(local_confirmation, error);
                    }
                    NativeWriteDisposition::RefreshStaleCandidatesAndState => {
                        load_candidates();
                        reload_state(tid, false);
                    }
                    NativeWriteDisposition::ClosePickerRereadAndReloadCaps => {
                        reload_state(tid, false);
                        if let Some(directory) = capabilities {
                            directory.reload();
                        }
                        focus_native_control_later(NATIVE_PRIMARY_ACTION_ID);
                    }
                    NativeWriteDisposition::ShowActionFailed => {}
                },
            }
        });
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (tid, candidate_id, local_confirmation);
            state.mutation_pending.set(false);
        }
    };

    let revoke_current = move |_| {
        if state.mutation_pending.get_untracked() {
            return;
        }
        let Some(tid) = thread.get_untracked() else {
            return;
        };
        let next_epoch = state.state_epoch.get_untracked().wrapping_add(1);
        state.state_epoch.set(next_epoch);
        state.mutation_pending.set(true);
        state.notice.set(None);
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let result = crate::api::native_control::revoke_target(&tid).await;
            if state.state_epoch.try_get_untracked() != Some(next_epoch) {
                return;
            }
            state.mutation_pending.set(false);
            match result {
                Ok(response) => {
                    let now = now_epoch_ms();
                    state.now_ms.set(now);
                    state.apply_state_snapshot(next_epoch, response, now);
                    state.picker_open.set(false);
                    state.selected_candidate.set(None);
                    focus_native_control_later(NATIVE_PRIMARY_ACTION_ID);
                }
                Err(error) => {
                    if matches!(error, ApiError::ReconciliationRequired | ApiError::Server) {
                        reload_state(tid, false);
                        if let Some(directory) = capabilities {
                            directory.reload();
                        }
                    }
                    state
                        .notice
                        .set(Some(if error == ApiError::ReconciliationRequired {
                            NativeNoticeKind::ReconciliationDetected
                        } else {
                            NativeNoticeKind::ActionFailed
                        }));
                }
            }
        });
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = tid;
            state.mutation_pending.set(false);
        }
    };

    let refresh_capabilities = move |_| {
        if let Some(directory) = capabilities {
            directory.reload();
        }
    };

    let notice_text = move |kind: NativeNoticeKind| -> String {
        match kind {
            NativeNoticeKind::LocalConfirmationNeeded => {
                t_string!(i18n, computer.native_notice_local_confirmation).to_owned()
            }
            NativeNoticeKind::CandidateStaleRefreshed => {
                t_string!(i18n, computer.native_notice_candidate_stale).to_owned()
            }
            NativeNoticeKind::ReconciliationDetected => {
                t_string!(i18n, computer.native_reconciliation_body).to_owned()
            }
            NativeNoticeKind::PermissionPromptOpened => {
                t_string!(i18n, computer.native_permission_prompted).to_owned()
            }
            NativeNoticeKind::PermissionStillRequired => {
                t_string!(i18n, computer.native_permission_still_required).to_owned()
            }
            NativeNoticeKind::StateLoadFailed => {
                t_string!(i18n, computer.native_state_load_error).to_owned()
            }
            NativeNoticeKind::CandidatesLoadFailed => {
                t_string!(i18n, computer.native_candidates_load_error).to_owned()
            }
            NativeNoticeKind::ActionFailed => {
                t_string!(i18n, computer.native_action_failed).to_owned()
            }
        }
    };

    view! {
        <Show when=move || policy.get() != NativeSurfacePolicy::Hidden>
            <section
                class="ob-native-panel"
                aria-labelledby="workspace-native-heading"
                data-native-control-section=""
            >
                <div class="ob-compact-row">
                    <div class="ob-compact-row-main">
                        <h3 id="workspace-native-heading" class="m-0 text-sm font-medium text-fg">
                            {move || t!(i18n, computer.native_section_title)}
                        </h3>
                    </div>
                    <div class="ob-compact-row-actions">
                        {move || match current_control_mode.get() {
                            Some(mode)
                                if policy.get() == NativeSurfacePolicy::Interactive
                                    || (policy.get()
                                        == NativeSurfacePolicy::SourceUnprovenReadOnly
                                        && mode == NativeControlMode::ReconciliationRequired) =>
                            {
                                let (tone, label) = control_mode_badge(i18n.get_locale(), mode);
                                view! {
                                    <Badge tone=tone>{label}</Badge>
                                }
                                .into_any()
                            }
                            _ => ().into_any(),
                        }}
                    </div>
                </div>

                {move || match policy.get() {
                    NativeSurfacePolicy::Hidden => ().into_any(),
                    NativeSurfacePolicy::Loading => view! {
                        <p class="ob-computer-empty-hint" role="status">
                            {move || t!(i18n, common.loading)}
                        </p>
                    }
                    .into_any(),
                    NativeSurfacePolicy::LoadFailed => view! {
                        <div class="ob-readonly-capability-bar" role="status">
                            <span>{move || t!(i18n, computer.native_capability_load_error)}</span>
                            <Button
                                variant=ButtonVariant::Ghost
                                size=ButtonSize::Small
                                on_activate=refresh_capabilities
                            >
                                <IconView icon=Icon::RefreshCw size=IconSize::Inline />
                                {move || t!(i18n, common.retry)}
                            </Button>
                        </div>
                    }
                    .into_any(),
                    NativeSurfacePolicy::ReadOnlyBlocked(reason) => view! {
                        <div class="ob-readonly-capability-bar" role="status">
                            <span>{move || native_capability_reason_text(i18n.get_locale(), reason)}</span>
                            <Show when=move || is_policy_configuration_block(reason) && is_admin.get()>
                                <a class="ob-plugin-link" href="/admin/boundaries">
                                    {move || t!(i18n, computer.configure_policy)}
                                </a>
                            </Show>
                        </div>
                    }
                    .into_any(),
                    NativeSurfacePolicy::SourceUnprovenReadOnly => view! {
                        <Show
                            when=move || current_control_mode.get() == Some(NativeControlMode::ReconciliationRequired)
                            fallback=move || view! {
                                <div class="ob-readonly-capability-bar" role="status">
                                    <span>{move || native_capability_reason_text(i18n.get_locale(), RuntimeCapabilityReasonCode::SourceUnproven)}</span>
                                </div>
                            }
                        >
                            <Notice tone=NoticeTone::Error presentation=NoticePresentation::Inline>
                                <span data-native-reconciliation-notice="">
                                    {move || t!(i18n, computer.native_reconciliation_body)}
                                </span>
                            </Notice>
                        </Show>
                    }
                    .into_any(),
                    NativeSurfacePolicy::RequestAccessibilityPermission => view! {
                        <div class="ob-compact-row-main">
                            <p class="ob-computer-empty-hint">
                                {move || t!(i18n, computer.native_permission_intro)}
                            </p>
                            <div class="ob-compact-row-actions">
                                <Button
                                    id=NATIVE_PRIMARY_ACTION_ID
                                    variant=ButtonVariant::Primary
                                    size=ButtonSize::Small
                                    loading=state.permission_pending
                                    disabled=state.permission_pending
                                    on_activate=request_permission
                                >
                                    <IconView icon=Icon::ShieldCheck size=IconSize::Inline />
                                    {move || t!(i18n, computer.native_request_permission)}
                                </Button>
                                <Button
                                    variant=ButtonVariant::Ghost
                                    size=ButtonSize::Small
                                    on_activate=refresh_capabilities
                                >
                                    <IconView icon=Icon::RefreshCw size=IconSize::Inline />
                                    {move || t!(i18n, computer.native_refresh_status)}
                                </Button>
                            </div>
                        </div>
                    }
                    .into_any(),
                    NativeSurfacePolicy::Interactive => view! {
                        <Show
                            when=move || thread.get().is_some()
                            fallback=move || view! {
                                <p class="ob-computer-empty-hint">
                                    {move || t!(i18n, computer.native_no_thread_hint)}
                                </p>
                            }
                        >
                            {move || match interactive_surface.get() {
                                InteractiveSurface::ReconciliationRequired => view! {
                                    <Notice tone=NoticeTone::Error presentation=NoticePresentation::Inline>
                                        <span data-native-reconciliation-notice="">
                                            {move || t!(i18n, computer.native_reconciliation_body)}
                                        </span>
                                    </Notice>
                                }
                                .into_any(),
                                InteractiveSurface::Unavailable => view! {
                                    <div class="ob-readonly-capability-bar" role="status">
                                        <span>{move || t!(i18n, computer.native_reason_unavailable)}</span>
                                    </div>
                                }
                                .into_any(),
                                InteractiveSurface::Ready => {
                                    let busy = Signal::derive(move || state.mutation_pending.get());
                                    let choose_disabled = Signal::derive(move || {
                                        state.mutation_pending.get()
                                            || current_control_mode.get() == Some(NativeControlMode::Acting)
                                    });
                                    let authorize_disabled = Signal::derive(move || {
                                        state.mutation_pending.get()
                                            || state.candidates_loading.get()
                                            || state.selected_candidate.get().is_none()
                                            || current_control_mode.get() == Some(NativeControlMode::Acting)
                                    });
                                    view! {
                                        <Show when=move || state.state_loading.get() && !has_observed_state.get()>
                                            <p class="ob-computer-empty-hint" role="status">
                                                {move || t!(i18n, common.loading)}
                                            </p>
                                        </Show>
                                        <Show
                                            when=move || has_granted_target.get()
                                            fallback=move || view! {
                                                <div class="ob-compact-row">
                                                    <div class="ob-compact-row-main">
                                                        <span class="ob-computer-empty-hint">
                                                            {move || t!(i18n, computer.native_no_target_granted)}
                                                        </span>
                                                    </div>
                                                    <div class="ob-compact-row-actions">
                                                        <Button
                                                            id=NATIVE_PRIMARY_ACTION_ID
                                                            variant=ButtonVariant::Primary
                                                            size=ButtonSize::Small
                                                            disabled=choose_disabled
                                                            on_activate=open_picker
                                                        >
                                                            <IconView icon=Icon::Monitor size=IconSize::Inline />
                                                            {move || t!(i18n, computer.native_choose_window)}
                                                        </Button>
                                                    </div>
                                                </div>
                                            }
                                        >
                                            <div class="ob-compact-row">
                                                <div class="ob-compact-row-main">
                                                    <span class="text-sm font-medium text-fg" data-native-target-app="">
                                                        {move || state.observed.with(|obs| {
                                                            obs.as_ref()
                                                                .and_then(|o| o.response.target.as_ref())
                                                                .map(|t| t.app_name.clone())
                                                                .unwrap_or_default()
                                                        })}
                                                    </span>
                                                    <span class="ob-computer-empty-hint" data-native-target-title="">
                                                        {move || state.observed.with(|obs| {
                                                            obs.as_ref()
                                                                .and_then(|o| o.response.target.as_ref())
                                                                .map(|t| t.window_title.clone())
                                                                .unwrap_or_default()
                                                        })}
                                                    </span>
                                                    <span class="ob-compact-row-meta">
                                                        <IconView icon=Icon::Clock size=IconSize::Inline />
                                                        <span>{move || t!(i18n, computer.native_remaining_label)}</span>
                                                        <time data-native-remaining-countdown="">
                                                            {move || {
                                                                let now = state.now_ms.get();
                                                                let secs = state.observed.with(|obs| {
                                                                    obs.as_ref()
                                                                        .and_then(|o| {
                                                                            o.response.target.as_ref().map(|t| {
                                                                                remaining_seconds_at(
                                                                                    t.remaining_seconds,
                                                                                    o.observed_at_ms,
                                                                                    now,
                                                                                )
                                                                            })
                                                                        })
                                                                        .unwrap_or(0)
                                                                });
                                                                format_countdown_mm_ss(secs)
                                                            }}
                                                        </time>
                                                        <span>"·"</span>
                                                        <span>{move || t!(i18n, computer.native_untrusted_short)}</span>
                                                    </span>
                                                </div>
                                                <div class="ob-compact-row-actions">
                                                    <Button
                                                        id=NATIVE_PRIMARY_ACTION_ID
                                                        variant=ButtonVariant::Ghost
                                                        size=ButtonSize::Small
                                                        disabled=choose_disabled
                                                        on_activate=open_picker
                                                    >
                                                        {move || t!(i18n, computer.native_change_window)}
                                                    </Button>
                                                    <Button
                                                        id=NATIVE_REVOKE_ACTION_ID
                                                        variant=ButtonVariant::DangerText
                                                        size=ButtonSize::Small
                                                        loading=busy
                                                        disabled=busy
                                                        on_activate=revoke_current
                                                    >
                                                        <IconView icon=Icon::X size=IconSize::Inline />
                                                        {move || t!(i18n, computer.native_revoke)}
                                                    </Button>
                                                </div>
                                            </div>
                                        </Show>

                                        <Show when=move || current_control_mode.get() == Some(NativeControlMode::Acting)>
                                            <p class="ob-computer-empty-hint" role="status">
                                                {move || t!(i18n, computer.native_acting_hint)}
                                            </p>
                                        </Show>

                                        <Show when=move || state.picker_open.get()>
                                            <div class="ob-compact-row-main" data-native-candidate-picker="">
                                                <p class="ob-computer-empty-hint">
                                                    {move || t!(i18n, computer.native_candidates_untrusted_notice)}
                                                </p>
                                                <Show when=move || state.candidates_loading.get()>
                                                    <p class="ob-computer-empty-hint" role="status">
                                                        {move || t!(i18n, common.loading)}
                                                    </p>
                                                </Show>
                                                {move || match state.candidates.get() {
                                                    Some(list) if list.candidates.is_empty() => view! {
                                                        <p class="ob-computer-empty-hint" role="status">
                                                            {move || t!(i18n, computer.native_candidates_empty)}
                                                        </p>
                                                    }
                                                    .into_any(),
                                                    Some(list) => {
                                                        let truncated = list.truncated;
                                                        let rows: Vec<NativeTargetCandidate> = list.candidates;
                                                        view! {
                                                            <Show when=move || truncated>
                                                                <p class="ob-computer-empty-hint" role="status">
                                                                    {move || t!(i18n, computer.native_candidates_truncated)}
                                                                </p>
                                                            </Show>
                                                            <ul class="ob-native-list">
                                                                {rows.into_iter().map(|candidate| {
                                                                    let id = candidate.candidate_id;
                                                                    let select_id = id.clone();
                                                                    let pressed_id = id.clone();
                                                                    let app_name = candidate.app_name;
                                                                    let window_title = candidate.window_title;
                                                                    view! {
                                                                        <li>
                                                                            <button
                                                                                type="button"
                                                                                class="ob-native-option"
                                                                                aria-pressed=move || (state.selected_candidate.get().as_deref() == Some(pressed_id.as_str())).to_string()
                                                                                on:click=move |_| state.selected_candidate.set(Some(select_id.clone()))
                                                                            >
                                                                                <span class="text-sm font-medium text-fg">{app_name}</span>
                                                                                <span class="ob-computer-empty-hint">{window_title}</span>
                                                                            </button>
                                                                        </li>
                                                                    }
                                                                }).collect::<Vec<_>>()}
                                                            </ul>
                                                        }
                                                        .into_any()
                                                    }
                                                    None => ().into_any(),
                                                }}
                                                <div class="ob-compact-row-actions">
                                                    <Button
                                                        variant=ButtonVariant::Primary
                                                        size=ButtonSize::Small
                                                        loading=busy
                                                        disabled=authorize_disabled
                                                        on_activate=authorize_selected
                                                    >
                                                        <IconView icon=Icon::Lock size=IconSize::Inline />
                                                        {move || t!(i18n, computer.native_authorize_window)}
                                                    </Button>
                                                    <Button
                                                        variant=ButtonVariant::Ghost
                                                        size=ButtonSize::Small
                                                        disabled=state.candidates_loading
                                                        on_activate=move |_| load_candidates()
                                                    >
                                                        <IconView icon=Icon::RefreshCw size=IconSize::Inline />
                                                        {move || t!(i18n, computer.native_refresh_candidates)}
                                                    </Button>
                                                    <Button
                                                        variant=ButtonVariant::Ghost
                                                        size=ButtonSize::Small
                                                        on_activate=close_picker
                                                    >
                                                        {move || t!(i18n, common.cancel)}
                                                    </Button>
                                                </div>
                                            </div>
                                        </Show>

                                        <p class="ob-computer-empty-hint">
                                            {move || t!(i18n, computer.native_boundary_note)}
                                        </p>
                                    }
                                    .into_any()
                                }
                            }}
                        </Show>
                    }
                    .into_any(),
                }}

                {move || state.notice.get().map(|kind| {
                    let tone = match kind {
                        NativeNoticeKind::PermissionPromptOpened => NoticeTone::Status,
                        NativeNoticeKind::LocalConfirmationNeeded
                        | NativeNoticeKind::CandidateStaleRefreshed => NoticeTone::Caution,
                        NativeNoticeKind::ReconciliationDetected
                        | NativeNoticeKind::PermissionStillRequired
                        | NativeNoticeKind::StateLoadFailed
                        | NativeNoticeKind::CandidatesLoadFailed
                        | NativeNoticeKind::ActionFailed => NoticeTone::Error,
                    };
                    view! {
                        <Notice tone=tone presentation=NoticePresentation::Inline>
                            <span>{move || notice_text(kind)}</span>
                        </Notice>
                    }
                })}
            </section>
        </Show>
    }
}

fn control_mode_badge(locale: Locale, mode: NativeControlMode) -> (BadgeTone, &'static str) {
    match mode {
        NativeControlMode::Idle => (
            BadgeTone::Neutral,
            td_string!(locale, computer.native_mode_idle),
        ),
        NativeControlMode::Acting => (
            BadgeTone::Info,
            td_string!(locale, computer.native_mode_acting),
        ),
        NativeControlMode::ReconciliationRequired => (
            BadgeTone::Danger,
            td_string!(locale, computer.native_mode_reconciliation),
        ),
        NativeControlMode::Unavailable => (
            BadgeTone::Neutral,
            td_string!(locale, computer.native_mode_unavailable),
        ),
    }
}

fn now_epoch_ms() -> i64 {
    #[cfg(target_arch = "wasm32")]
    {
        js_sys::Date::now() as i64
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        time::OffsetDateTime::now_utc().unix_timestamp() * 1_000
    }
}

#[cfg(target_arch = "wasm32")]
async fn sleep_ms(ms: i32) {
    let promise = js_sys::Promise::new(&mut |resolve, _| {
        if let Some(window) = web_sys::window() {
            _ = window.set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, ms);
        }
    });
    _ = wasm_bindgen_futures::JsFuture::from(promise).await;
}

fn focus_native_control_later(id: &'static str) {
    #[cfg(target_arch = "wasm32")]
    leptos::task::spawn_local_scoped_with_cancellation(async move {
        use wasm_bindgen::JsCast as _;
        leptos::task::tick().await;
        if let Some(element) = web_sys::window()
            .and_then(|w| w.document())
            .and_then(|d| d.get_element_by_id(id))
            .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok())
        {
            _ = element.focus();
        }
    });
    #[cfg(not(target_arch = "wasm32"))]
    let _ = id;
}

#[cfg(test)]
mod tests {
    use openmybot_contracts::native_control::{
        NATIVE_CONTROL_SCHEMA_VERSION, NativeGrantedTarget, NativeOsPermissions,
    };

    use super::*;

    fn cap(
        state: RuntimeCapabilityState,
        reason: RuntimeCapabilityReasonCode,
    ) -> Option<RuntimeCapabilityEntry> {
        Some(
            RuntimeCapabilityEntry::try_new(RuntimeCapabilityId::NativeControl, state, reason)
                .expect("valid capability pair"),
        )
    }

    #[test]
    fn native_surface_policy_covers_web_desktop_lock_permission_unproven_and_ready_states() {
        assert_eq!(
            native_surface_policy(
                false,
                RuntimeCapabilitiesStatus::Ready,
                cap(
                    RuntimeCapabilityState::Ready,
                    RuntimeCapabilityReasonCode::CurrentChecksAvailable,
                ),
            ),
            NativeSurfacePolicy::Hidden
        );
        assert_eq!(
            native_surface_policy(true, RuntimeCapabilitiesStatus::Idle, None),
            NativeSurfacePolicy::Loading
        );
        assert_eq!(
            native_surface_policy(true, RuntimeCapabilitiesStatus::Loading, None),
            NativeSurfacePolicy::Loading
        );
        assert_eq!(
            native_surface_policy(true, RuntimeCapabilitiesStatus::Failed, None),
            NativeSurfacePolicy::LoadFailed
        );
        assert_eq!(
            native_surface_policy(true, RuntimeCapabilitiesStatus::Ready, None),
            NativeSurfacePolicy::LoadFailed
        );
        assert_eq!(
            native_surface_policy(
                true,
                RuntimeCapabilitiesStatus::Ready,
                cap(
                    RuntimeCapabilityState::Unsupported,
                    RuntimeCapabilityReasonCode::PlatformUnimplemented,
                ),
            ),
            NativeSurfacePolicy::ReadOnlyBlocked(
                RuntimeCapabilityReasonCode::PlatformUnimplemented
            )
        );
        assert_eq!(
            native_surface_policy(
                true,
                RuntimeCapabilitiesStatus::Ready,
                cap(
                    RuntimeCapabilityState::Unconfigured,
                    RuntimeCapabilityReasonCode::PolicyUnconfigured,
                ),
            ),
            NativeSurfacePolicy::ReadOnlyBlocked(RuntimeCapabilityReasonCode::PolicyUnconfigured)
        );
        assert_eq!(
            native_surface_policy(
                true,
                RuntimeCapabilitiesStatus::Ready,
                cap(
                    RuntimeCapabilityState::Unavailable,
                    RuntimeCapabilityReasonCode::NativeSourceMissing,
                ),
            ),
            NativeSurfacePolicy::ReadOnlyBlocked(RuntimeCapabilityReasonCode::NativeSourceMissing)
        );
        assert_eq!(
            native_surface_policy(
                true,
                RuntimeCapabilitiesStatus::Ready,
                cap(
                    RuntimeCapabilityState::Unavailable,
                    RuntimeCapabilityReasonCode::SourceUnproven,
                ),
            ),
            NativeSurfacePolicy::SourceUnprovenReadOnly
        );
        assert_eq!(
            native_surface_policy(
                true,
                RuntimeCapabilitiesStatus::Ready,
                cap(
                    RuntimeCapabilityState::PermissionRequired,
                    RuntimeCapabilityReasonCode::OsPermissionAccessibilityRequired,
                ),
            ),
            NativeSurfacePolicy::RequestAccessibilityPermission
        );
        assert_eq!(
            native_surface_policy(
                true,
                RuntimeCapabilitiesStatus::Ready,
                cap(
                    RuntimeCapabilityState::PermissionRequired,
                    RuntimeCapabilityReasonCode::ProductPermissionRequired,
                ),
            ),
            NativeSurfacePolicy::ReadOnlyBlocked(
                RuntimeCapabilityReasonCode::ProductPermissionRequired
            )
        );
        assert_eq!(
            native_surface_policy(
                true,
                RuntimeCapabilitiesStatus::Ready,
                cap(
                    RuntimeCapabilityState::Ready,
                    RuntimeCapabilityReasonCode::CurrentChecksAvailable,
                ),
            ),
            NativeSurfacePolicy::Interactive
        );
    }

    #[test]
    fn native_reason_copy_never_mentions_model_sources_in_either_locale() {
        let reasons = [
            RuntimeCapabilityReasonCode::CurrentChecksAvailable,
            RuntimeCapabilityReasonCode::PlatformUnimplemented,
            RuntimeCapabilityReasonCode::IndependentApiMissing,
            RuntimeCapabilityReasonCode::ReleaseDependencyMissing,
            RuntimeCapabilityReasonCode::PolicyUnconfigured,
            RuntimeCapabilityReasonCode::PolicyEmpty,
            RuntimeCapabilityReasonCode::PolicyInvalid,
            RuntimeCapabilityReasonCode::PolicyUnproven,
            RuntimeCapabilityReasonCode::NativeSourceMissing,
            RuntimeCapabilityReasonCode::OsPermissionAccessibilityRequired,
            RuntimeCapabilityReasonCode::ProductPermissionRequired,
            RuntimeCapabilityReasonCode::LocalConfirmationRequired,
            RuntimeCapabilityReasonCode::SourceUnproven,
        ];
        for reason in reasons {
            let en = native_capability_reason_text(Locale::en, reason);
            let zh = native_capability_reason_text(Locale::zh_CN, reason);
            let ja = native_capability_reason_text(Locale::ja, reason);
            let ko = native_capability_reason_text(Locale::ko, reason);
            assert!(!en.is_empty());
            assert!(!zh.is_empty());
            assert!(!ja.is_empty());
            assert!(!ko.is_empty());
            assert!(!en.to_ascii_lowercase().contains("model source"));
            assert!(!zh.contains("模型来源"));
        }
        assert!(is_policy_configuration_block(
            RuntimeCapabilityReasonCode::PolicyUnconfigured
        ));
        assert!(is_policy_configuration_block(
            RuntimeCapabilityReasonCode::PolicyEmpty
        ));
        assert!(is_policy_configuration_block(
            RuntimeCapabilityReasonCode::PolicyInvalid
        ));
        assert!(!is_policy_configuration_block(
            RuntimeCapabilityReasonCode::NativeSourceMissing
        ));
    }

    #[test]
    fn countdown_math_formatting_and_poll_predicate_are_bounded() {
        assert_eq!(remaining_seconds_at(900, 10_000, 10_000), 900);
        assert_eq!(remaining_seconds_at(900, 10_000, 5_000), 900);
        assert_eq!(remaining_seconds_at(900, 10_000, 15_900), 895);
        assert_eq!(remaining_seconds_at(5, 10_000, 20_000), 0);
        assert_eq!(format_countdown_mm_ss(900), "15:00");
        assert_eq!(format_countdown_mm_ss(42), "00:42");
        assert_eq!(format_countdown_mm_ss(0), "00:00");

        assert!(should_poll_native_state(
            true,
            NativeSurfacePolicy::Interactive,
            true,
            Some(NativeControlMode::Acting),
            None,
        ));
        assert!(should_poll_native_state(
            true,
            NativeSurfacePolicy::Interactive,
            true,
            Some(NativeControlMode::Idle),
            Some(OutputPhase::Running),
        ));
        assert!(!should_poll_native_state(
            true,
            NativeSurfacePolicy::Interactive,
            true,
            Some(NativeControlMode::Idle),
            Some(OutputPhase::Succeeded),
        ));
        assert!(!should_poll_native_state(
            false,
            NativeSurfacePolicy::Interactive,
            true,
            Some(NativeControlMode::Acting),
            Some(OutputPhase::Running),
        ));
        assert!(!should_poll_native_state(
            true,
            NativeSurfacePolicy::SourceUnprovenReadOnly,
            true,
            Some(NativeControlMode::Acting),
            Some(OutputPhase::Running),
        ));
    }

    #[test]
    fn state_machine_fences_stale_epochs_clears_reconciliation_and_classifies_errors() {
        let owner = Owner::new();
        owner.with(|| {
            let state = NativeSectionState::new();
            state.state_epoch.set(2);
            state.picker_open.set(true);
            state
                .selected_candidate
                .set(Some("nc-0123456789abcdef0123456789abcdef".to_owned()));

            // Stale epoch is discarded.
            assert!(!state.apply_state_snapshot(
                1,
                NativeControlStateResponse {
                    schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
                    permissions: NativeOsPermissions {
                        accessibility: NativeAccessibilityPermissionState::Granted,
                    },
                    target: None,
                    control: NativeControlMode::Idle,
                },
                1_000,
            ));
            assert!(state.observed.get_untracked().is_none());

            // 401 LocalConfirmationRequired keeps picker open and never clears selection.
            assert_eq!(
                state.apply_grant_failure(ApiError::LocalConfirmationRequired),
                NativeWriteDisposition::PromptLocalConfirmationKeepPicker
            );
            assert!(state.picker_open.get_untracked());
            assert!(state.selected_candidate.get_untracked().is_some());
            assert_eq!(
                state.notice.get_untracked(),
                Some(NativeNoticeKind::LocalConfirmationNeeded)
            );

            // 404 not_visible clears stale selection while keeping picker open for refreshed list.
            assert_eq!(
                state.apply_grant_failure(ApiError::NotFound),
                NativeWriteDisposition::RefreshStaleCandidatesAndState
            );
            assert!(state.picker_open.get_untracked());
            assert!(state.selected_candidate.get_untracked().is_none());
            assert_eq!(
                state.notice.get_untracked(),
                Some(NativeNoticeKind::CandidateStaleRefreshed)
            );

            // 202 ReconciliationRequired closes picker and flags reconciliation.
            assert_eq!(
                state.apply_grant_failure(ApiError::ReconciliationRequired),
                NativeWriteDisposition::ClosePickerRereadAndReloadCaps
            );
            assert!(!state.picker_open.get_untracked());
            assert_eq!(
                state.notice.get_untracked(),
                Some(NativeNoticeKind::ReconciliationDetected)
            );

            // ReconciliationRequired snapshot always clears any target and picker.
            state.picker_open.set(true);
            assert!(state.apply_state_snapshot(
                2,
                NativeControlStateResponse {
                    schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
                    permissions: NativeOsPermissions {
                        accessibility: NativeAccessibilityPermissionState::Granted,
                    },
                    target: Some(NativeGrantedTarget {
                        target_id: "nt-stale".to_owned(),
                        app_name: "TextEdit".to_owned(),
                        window_title: "Doc".to_owned(),
                        remaining_seconds: 120,
                    }),
                    control: NativeControlMode::ReconciliationRequired,
                },
                2_000,
            ));
            assert!(!state.picker_open.get_untracked());
            assert_eq!(
                state
                    .observed
                    .get_untracked()
                    .and_then(|obs| obs.response.target),
                None
            );

            // Thread switch resets all thread-bound UI state and advances epochs.
            state.reset_for_thread_change();
            assert!(state.observed.get_untracked().is_none());
            assert!(state.notice.get_untracked().is_none());
            assert_eq!(state.state_epoch.get_untracked(), 3);
        });
    }

    #[test]
    fn countdown_ticks_and_same_target_refreshes_keep_structural_memos_stable() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU32, Ordering};

        let owner = Owner::new();
        owner.with(|| {
            let state = NativeSectionState::new();
            state.state_epoch.set(1);
            let mode_memo = Memo::new(move |_| {
                state
                    .observed
                    .with(|obs| obs.as_ref().map(|o| o.response.control))
            });
            let target_memo = Memo::new(move |_| {
                state
                    .observed
                    .with(|obs| obs.as_ref().is_some_and(|o| o.response.target.is_some()))
            });
            let observed_recomputes = Arc::new(AtomicU32::new(0));
            let mode_notifications = Arc::new(AtomicU32::new(0));
            let target_notifications = Arc::new(AtomicU32::new(0));

            let obs_hits = Arc::clone(&observed_recomputes);
            let obs_watch = Memo::new(move |_| {
                obs_hits.fetch_add(1, Ordering::Relaxed);
                state
                    .observed
                    .with(|o| o.as_ref().map(|x| x.observed_at_ms))
            });
            let mode_hits = Arc::clone(&mode_notifications);
            let mode_derived = Memo::new(move |_| {
                mode_hits.fetch_add(1, Ordering::Relaxed);
                mode_memo.get()
            });
            let target_hits = Arc::clone(&target_notifications);
            let target_derived = Memo::new(move |_| {
                target_hits.fetch_add(1, Ordering::Relaxed);
                target_memo.get()
            });

            let make_response =
                |remaining: u32, mode: NativeControlMode| NativeControlStateResponse {
                    schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
                    permissions: NativeOsPermissions {
                        accessibility: NativeAccessibilityPermissionState::Granted,
                    },
                    target: Some(NativeGrantedTarget {
                        target_id: "nt-1".to_owned(),
                        app_name: "TextEdit".to_owned(),
                        window_title: "Notes.txt".to_owned(),
                        remaining_seconds: remaining,
                    }),
                    control: mode,
                };

            assert!(state.apply_state_snapshot(
                1,
                make_response(3, NativeControlMode::Acting),
                10_000,
            ));
            assert_eq!(
                mode_derived.get_untracked(),
                Some(NativeControlMode::Acting)
            );
            assert!(target_derived.get_untracked());
            let _ = obs_watch.get_untracked();

            let obs_before = observed_recomputes.load(Ordering::Relaxed);
            let mode_before = mode_notifications.load(Ordering::Relaxed);
            let target_before = target_notifications.load(Ordering::Relaxed);

            // 1s ticks before expiry must not notify `state.observed` OR structural Memos.
            assert!(!advance_countdown_tick(state, 11_000));
            assert!(!advance_countdown_tick(state, 12_000));
            let _ = obs_watch.get_untracked();
            assert_eq!(
                mode_derived.get_untracked(),
                Some(NativeControlMode::Acting)
            );
            assert!(target_derived.get_untracked());
            assert_eq!(observed_recomputes.load(Ordering::Relaxed), obs_before);
            assert_eq!(mode_notifications.load(Ordering::Relaxed), mode_before);
            assert_eq!(target_notifications.load(Ordering::Relaxed), target_before);

            // Crossing 0 triggers zero_reread_fired once via update_untracked (still zero signal notify).
            assert!(advance_countdown_tick(state, 13_000));
            assert!(!advance_countdown_tick(state, 14_000));
            let _ = obs_watch.get_untracked();
            assert_eq!(observed_recomputes.load(Ordering::Relaxed), obs_before);
            assert_eq!(mode_notifications.load(Ordering::Relaxed), mode_before);
            assert_eq!(target_notifications.load(Ordering::Relaxed), target_before);

            // Same-target, same-mode background reload_state refreshes observed_at_ms without
            // notifying downstream structural Memos (`mode_derived`, `target_derived`).
            assert!(state.apply_state_snapshot(
                1,
                make_response(890, NativeControlMode::Acting),
                15_000,
            ));
            let _ = obs_watch.get_untracked();
            assert_eq!(
                mode_derived.get_untracked(),
                Some(NativeControlMode::Acting)
            );
            assert!(target_derived.get_untracked());
            assert_eq!(observed_recomputes.load(Ordering::Relaxed), obs_before + 1);
            assert_eq!(mode_notifications.load(Ordering::Relaxed), mode_before);
            assert_eq!(target_notifications.load(Ordering::Relaxed), target_before);
        });
    }
}
