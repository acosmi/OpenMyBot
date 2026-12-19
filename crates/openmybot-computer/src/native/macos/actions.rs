//! Pre-approval action resolution, pre-write recheck, kernel callback execution, and post-action
//! observation (`spec revision R491` §10.7 items 7–8).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, mpsc};
use std::time::{Duration, Instant};

use openmybot_application::native::{
    NativeNodeRole, NativePerformOutcome, NativePerformRequest, NativePostObservation,
    NativeResolveActionRequest, NativeResolvedAction, NativeToolAction, NativeToolErrorCode,
};
use openmybot_contracts::auth::AuthGeneration;
use openmybot_contracts::ids::{ActorId, RunId, ThreadId};
use openmybot_domain::tool::commit::CommitState;
use time::OffsetDateTime;
use wrok_bot_macos_accessibility::{AccessibilityError, AxActionRecheck, OsSessionState};

use crate::native::control::{ActionCapability, NativeActionStatus, NativeControlError};
use crate::native::identity::{AxElementRef, NativeAction};
use crate::native::runtime::{
    NativeActionGate, NativeEnvironmentChange, NativeInjectionOutcome, NativePlatformError,
    NativeSessionHandle, NativeSessionRegistry,
};

use super::lifecycle::{LifecycleCommand, LifecycleCoordinator};
use super::observe::{map_ax_role, map_read_ax_error, observe_window_snapshot};
use super::{AdapterCore, OsElementKey, OsWindowKey, PendingActionState, PostLifecycleEvent};

/// Upper bound from entering `with_current_action` (`T0`) until the pre-write recheck completes.
pub(crate) const RECHECK_DEADLINE_FROM_T0: Duration = Duration::from_secs(2);
/// Upper bound from G2 observation start (`G2s`) until the kernel effect is invoked.
pub(crate) const RECHECK_DEADLINE_FROM_G2: Duration = Duration::from_secs(1);
/// Upper bound from `T0` until the AX write completes.
pub(crate) const WRITE_DEADLINE_FROM_T0: Duration = Duration::from_secs(3);

/// Validate `G1` and verify live element actionability before policy evaluation and user approval.
pub(crate) fn resolve_action_impl(
    core: &AdapterCore,
    request: NativeResolveActionRequest,
) -> Result<NativeResolvedAction, NativeToolErrorCode> {
    if !core.has_owner_lock() {
        return Err(NativeToolErrorCode::NativeUnavailable);
    }
    if core.is_unresolved() {
        return Err(NativeToolErrorCode::NativeUnresolvedEffect);
    }
    core.check_session_and_sleep_for_tool()?;

    let resolved = {
        let mut auth = core
            .auth
            .lock()
            .map_err(|_| NativeToolErrorCode::NativeUnavailable)?;
        auth.prune_expired(Instant::now(), &core.os);
        auth.get_matching_grant(
            &request.thread,
            &request.actor,
            request.auth_generation,
            &request.target,
        )
        .map(|grant| {
            if grant.latest_observation_gen.get() != request.observation {
                return Err(NativeToolErrorCode::NativeObservationStale);
            }
            let idx = usize::from(request.action.element());
            let elem = grant
                .latest_elements
                .get(idx)
                .ok_or(NativeToolErrorCode::NativeObservationStale)?;
            Ok((
                grant.app_name.clone(),
                grant.window_title.clone(),
                request.action.element(),
                elem.key,
                elem.role,
                elem.label.clone(),
                elem.enabled,
            ))
        })
    };
    let Some(resolved) = resolved else {
        core.maybe_drop_base_handle();
        return Err(NativeToolErrorCode::NativeTargetNotGranted);
    };
    let (app_name, window_title, element_ref, elem_key, elem_role, elem_label, elem_enabled) =
        resolved?;

    // Closed action preconditions (`§10.7 R491` item 6):
    // - `secure_text_field` is never actionable
    // - both actions require `enabled == true`
    // - `insert_text` additionally requires role in `{text_field, text_area, combo_box}`
    if elem_role == NativeNodeRole::SecureTextField || !elem_enabled {
        return Err(NativeToolErrorCode::NativeElementUnsupported);
    }
    if matches!(request.action, NativeToolAction::InsertText { .. })
        && !matches!(
            elem_role,
            NativeNodeRole::TextField | NativeNodeRole::TextArea | NativeNodeRole::ComboBox
        )
    {
        return Err(NativeToolErrorCode::NativeElementUnsupported);
    }

    let supported = match &request.action {
        NativeToolAction::AxPress { .. } => core.os.element_supports_ax_press(elem_key),
        NativeToolAction::InsertText { .. } => core.os.element_supports_insert_text(elem_key),
    }
    .map_err(map_read_ax_error)?;

    if !supported {
        return Err(NativeToolErrorCode::NativeElementUnsupported);
    }

    Ok(NativeResolvedAction {
        target: request.target,
        app_name,
        window_title,
        element_ref,
        element_role: elem_role,
        element_label: elem_label,
    })
}

/// Drop guard ensuring every exit path after step `(b)` (including future cancellation) delegates
/// `release_acting` to the detached lifecycle worker and decrements in-flight counters.
struct ActingDropGuard {
    core: Arc<AdapterCore>,
    action_handle: Option<NativeSessionHandle>,
    base_handle: Option<NativeSessionHandle>,
    disarmed: bool,
}

impl ActingDropGuard {
    fn new(
        core: Arc<AdapterCore>,
        action_handle: NativeSessionHandle,
        base_handle: NativeSessionHandle,
    ) -> Self {
        Self {
            core,
            action_handle: Some(action_handle),
            base_handle: Some(base_handle),
            disarmed: false,
        }
    }

    async fn finish_explicitly(mut self) {
        self.disarmed = true;
        if let Some(action_handle) = self.action_handle.take() {
            let _ = action_handle.release_acting().await;
            if action_handle.effect_unresolved() {
                self.core.mark_unresolved();
            }
            drop(action_handle);
        }
        self.base_handle.take();
        self.core.finish_in_flight_action();
    }
}

impl Drop for ActingDropGuard {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        // Future was dropped (e.g. executor timeout or host disconnect): delegate `release_acting`
        // to the detached worker so the next action can acquire the owner cleanly, and latch any
        // kernel `unknown_effect` set by `NativeActionGate::drop`.
        let action_handle = self.action_handle.take();
        let base_handle = self.base_handle.take();
        if action_handle
            .as_ref()
            .is_some_and(NativeSessionHandle::effect_unresolved)
            || base_handle
                .as_ref()
                .is_some_and(NativeSessionHandle::effect_unresolved)
        {
            self.core.mark_unresolved();
        }
        if let Some(action_handle) = action_handle {
            self.core
                .lifecycle
                .submit_release_acting(action_handle, base_handle);
        }
        self.core.finish_in_flight_action();
    }
}

/// RAII cleanup for the single-active-action bridge slot.
struct PendingSlotGuard {
    slot: Arc<StdMutex<Option<Arc<PendingActionState>>>>,
}

impl Drop for PendingSlotGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.slot.lock() {
            *guard = None;
        }
    }
}

/// Execute `perform` steps `(b)` through `(h)` (`spec revision R491` §10.7 item 7).
pub(crate) async fn perform_impl(
    core: Arc<AdapterCore>,
    request: NativePerformRequest,
) -> NativePerformOutcome {
    if !core.has_owner_lock() {
        return not_committed(NativeToolErrorCode::NativeUnavailable);
    }
    if core.is_unresolved() {
        return not_committed(NativeToolErrorCode::NativeUnresolvedEffect);
    }
    if let Err(code) = core.check_session_and_sleep_for_tool() {
        return not_committed(code);
    }

    // Obtain the retained base handle; if none exists, no grant is active.
    let Some(base_handle) = core.current_base_handle() else {
        return not_committed(NativeToolErrorCode::NativeTargetNotGranted);
    };

    // Step (b): acquire a dedicated action handle on the same coordinator and `acquire_acting`.
    let action_handle = match NativeSessionRegistry::new()
        .get_or_create(
            core.session_id.clone(),
            core.owner_id.clone(),
            core.platform.clone(),
        )
        .await
    {
        Ok(handle) => handle,
        Err(err) => {
            if matches!(err, NativeControlError::ReconciliationRequired(_)) {
                core.mark_unresolved();
            }
            return not_committed(NativeToolErrorCode::NativeUnavailable);
        }
    };

    if let Err(err) = action_handle.acquire_acting().await {
        if matches!(err, NativeControlError::ReconciliationRequired(_)) {
            core.mark_unresolved();
            return not_committed(NativeToolErrorCode::NativeUnresolvedEffect);
        }
        return not_committed(map_kernel_error_pre_effect(err));
    }

    core.begin_in_flight_action(request.run_id.clone());
    let acting_guard = ActingDropGuard::new(
        Arc::clone(&core),
        action_handle.clone(),
        base_handle.clone(),
    );

    // Execute steps (c)–(f) inside an inner async block so step (g) always runs cleanly.
    let (outcome, post_lifecycle, should_observe_g3) =
        run_steps_c_to_f(&core, &base_handle, &action_handle, &request).await;

    // Step (f): process any takeover/environment facts observed during recheck AFTER `perform_action` returned.
    if let Some(event) = post_lifecycle {
        core.apply_post_lifecycle_event(event);
    }

    // Step (g): release acting and drop the action handle before post-observation (G3).
    // `release_acting`'s result never alters `commit_state`.
    acting_guard.finish_explicitly().await;

    // Step (h): independent post-observation (G3) on confirmed commits. Failure never changes `commit_state`.
    if should_observe_g3 && outcome.commit_state == CommitState::Committed {
        let post = match core
            .observe_authorized_target(
                &request.actor,
                request.auth_generation,
                &request.thread,
                &request.target,
            )
            .await
        {
            Ok(obs) => NativePostObservation::Observed(obs),
            Err(code) => NativePostObservation::Failed(code),
        };
        return NativePerformOutcome {
            post_observation: Some(post),
            ..outcome
        };
    }

    outcome
}

async fn run_steps_c_to_f(
    core: &Arc<AdapterCore>,
    base_handle: &NativeSessionHandle,
    action_handle: &NativeSessionHandle,
    request: &NativePerformRequest,
) -> (NativePerformOutcome, Option<PostLifecycleEvent>, bool) {
    // Step (c): verify grant matches `resolve_action` and capture G1 element identity.
    let g1_snapshot = {
        let mut auth = match core.auth.lock() {
            Ok(guard) => guard,
            Err(_) => {
                return (
                    not_committed(NativeToolErrorCode::NativeUnavailable),
                    None,
                    false,
                );
            }
        };
        auth.prune_expired(Instant::now(), &core.os);
        let Some(grant) = auth.get_matching_grant(
            &request.thread,
            &request.actor,
            request.auth_generation,
            &request.target,
        ) else {
            return (
                not_committed(NativeToolErrorCode::NativeTargetNotGranted),
                None,
                false,
            );
        };
        if grant.latest_observation_gen.get() != request.observation {
            return (
                not_committed(NativeToolErrorCode::NativeObservationStale),
                None,
                false,
            );
        }
        let idx = usize::from(request.action.element());
        let Some(g1_elem) = grant.latest_elements.get(idx).cloned() else {
            return (
                not_committed(NativeToolErrorCode::NativeObservationStale),
                None,
                false,
            );
        };
        (
            grant.grant_generation,
            grant.target_handle.clone(),
            grant.app_name.clone(),
            grant.registered_target.clone(),
            grant.process.clone(),
            grant.window_key,
            grant.latest_observation_gen.next(),
            g1_elem,
        )
    };

    let (
        grant_generation,
        target_handle,
        app_name,
        registered_target,
        process,
        window_key,
        g2_gen,
        g1_elem,
    ) = g1_snapshot;

    // Re-observe to obtain G2.
    let g2 = match observe_window_snapshot(
        core.os.as_ref(),
        &core.installation_id,
        core.uid,
        target_handle.as_str(),
        &app_name,
        &registered_target,
        &process,
        window_key,
        g2_gen,
    ) {
        Ok(snapshot) => snapshot,
        Err(code) => {
            if code == NativeToolErrorCode::NativeTargetGone {
                core.invalidate_grant_for_thread(&request.thread, grant_generation);
            }
            let post = (code == NativeToolErrorCode::NativeSessionLocked).then_some(
                PostLifecycleEvent::EnvironmentChange(NativeEnvironmentChange::LockScreen),
            );
            return (not_committed(code), post, false);
        }
    };

    // Update kernel observation generation BEFORE acquiring auth-table lock (lock ordering).
    if let Err(err) = base_handle
        .update_observation(&target_handle, g2_gen, g2.started_wall)
        .await
    {
        let keys: Vec<_> = g2.elements.iter().map(|e| e.key).collect();
        let _ = core.os.release_elements(keys);
        return (not_committed(map_kernel_error_pre_effect(err)), None, false);
    }

    // Locate the approved G1 element in G2 via OS element identity (`CFEqual`).
    let g2_keys: Vec<OsElementKey> = g2.elements.iter().map(|e| e.key).collect();
    let matched_idx = match core.os.find_matching_element_index(g1_elem.key, g2_keys) {
        Ok(found) => found,
        Err(err) => {
            let keys: Vec<_> = g2.elements.iter().map(|e| e.key).collect();
            let _ = core.os.release_elements(keys);
            return (not_committed(map_read_ax_error(err)), None, false);
        }
    };

    // Install G2 into the grant's latest observation table (releasing G1 handles) only if the same
    // grant is still active.
    let old_keys_to_release = {
        let mut auth = match core.auth.lock() {
            Ok(guard) => guard,
            Err(_) => {
                return (
                    not_committed(NativeToolErrorCode::NativeUnavailable),
                    None,
                    false,
                );
            }
        };
        if let Some(grant) = auth.get_matching_grant_mut(
            &request.thread,
            &request.actor,
            request.auth_generation,
            &request.target,
        ) && grant.grant_generation == grant_generation
        {
            let old: Vec<_> = grant.latest_elements.iter().map(|e| e.key).collect();
            grant.latest_observation_gen = g2_gen;
            grant.latest_elements = g2.elements.clone();
            grant.window_title = g2.updated_window_title;
            grant.registered_target = g2.updated_target;
            old
        } else {
            let new_keys: Vec<_> = g2.elements.iter().map(|e| e.key).collect();
            let _ = core.os.release_elements(new_keys);
            return (
                not_committed(NativeToolErrorCode::NativeTargetNotGranted),
                None,
                false,
            );
        }
    };
    if !old_keys_to_release.is_empty() {
        let _ = core.os.release_elements(old_keys_to_release);
    }

    let Some(g2_idx) = matched_idx else {
        return (
            not_committed(NativeToolErrorCode::NativeObservationStale),
            None,
            false,
        );
    };
    let Some(g2_elem) = g2.elements.get(g2_idx) else {
        return (
            not_committed(NativeToolErrorCode::NativeObservationStale),
            None,
            false,
        );
    };
    if g2_elem.role != g1_elem.role
        || g2_elem.label != g1_elem.label
        || g2_elem.value != g1_elem.value
        || g2_elem.enabled != g1_elem.enabled
    {
        return (
            not_committed(NativeToolErrorCode::NativeTargetChanged),
            None,
            false,
        );
    }
    let Ok(g2_idx_u16) = u16::try_from(g2_idx) else {
        return (
            not_committed(NativeToolErrorCode::NativeObservationStale),
            None,
            false,
        );
    };

    // Step (d): mint fresh kernel ActionCapability bound to G2 and current epoch (after acquire_acting).
    let epoch_before = action_handle.current_epoch().await;
    let elem_ref = AxElementRef {
        observation: g2_gen,
        index: g2_idx_u16,
    };
    let native_action = match &request.action {
        NativeToolAction::AxPress { .. } => NativeAction::AxAction {
            action_name: "AXPress".to_owned(),
            element: elem_ref,
        },
        NativeToolAction::InsertText { text, .. } => NativeAction::InsertText {
            text: text.clone(),
            element: elem_ref,
        },
    };
    let capability = ActionCapability::new(
        request.capability_id.clone(),
        request.actor.clone(),
        request.run_id.clone(),
        request.decision_id.clone(),
        target_handle.clone(),
        g2_gen,
        request.auth_generation,
        epoch_before,
    )
    .with_action(native_action.clone());

    let expected_pid = match i32::try_from(process.pid) {
        Ok(pid) => pid,
        Err(_) => {
            return (
                not_committed(NativeToolErrorCode::NativeTargetGone),
                None,
                false,
            );
        }
    };

    // Install per-action context for `NativePlatformPort::with_current_action` / `inject_action`.
    let pending_state = Arc::new(PendingActionState::new(
        request.thread.clone(),
        grant_generation,
        request.actor.clone(),
        request.auth_generation,
        request.target.clone(),
        g2.started_mono,
        g2_elem.key,
        g2_elem.role,
        window_key,
        expected_pid,
        request.action.clone(),
    ));
    let _pending_slot_guard = {
        let mut slot = match core.pending_action.lock() {
            Ok(guard) => guard,
            Err(_) => {
                return (
                    not_committed(NativeToolErrorCode::NativeUnavailable),
                    None,
                    false,
                );
            }
        };
        *slot = Some(Arc::clone(&pending_state));
        PendingSlotGuard {
            slot: Arc::clone(&core.pending_action),
        }
    };

    // Step (e): invoke kernel `perform_action` with G2's wall-clock start time.
    let perform_result = action_handle
        .perform_action(
            capability,
            native_action,
            g2.started_wall,
            OffsetDateTime::now_utc(),
        )
        .await;

    #[cfg(test)]
    core.maybe_pause_after_kernel_perform().await;

    // Step (f): collect callback outcome and determine authoritative `CommitState`.
    let callback_entered = pending_state.callback_entered.load(Ordering::SeqCst);
    let effect_called = pending_state.effect_called.load(Ordering::SeqCst);
    let recheck_error = pending_state
        .recheck_error
        .lock()
        .ok()
        .and_then(|guard| *guard);
    let post_lifecycle = pending_state
        .post_lifecycle
        .lock()
        .ok()
        .and_then(|guard| *guard);

    if action_handle.effect_unresolved() || base_handle.effect_unresolved() {
        core.mark_unresolved();
    }

    if effect_called {
        match perform_result {
            Ok(receipt) if matches!(receipt.status(), NativeActionStatus::Confirmed) => {
                let outcome = NativePerformOutcome {
                    commit_state: CommitState::Committed,
                    code: None,
                    operation_id: Some(receipt.operation_id().to_owned()),
                    post_observation: None,
                };
                return (outcome, post_lifecycle, true);
            }
            Ok(receipt) => {
                core.mark_unresolved();
                core.invalidate_all_grants();
                let outcome = NativePerformOutcome {
                    commit_state: CommitState::Unknown,
                    code: Some(NativeToolErrorCode::NativeReconciliationRequired),
                    operation_id: Some(receipt.operation_id().to_owned()),
                    post_observation: None,
                };
                return (outcome, post_lifecycle, false);
            }
            Err(_) => {
                core.mark_unresolved();
                core.invalidate_all_grants();
                let outcome = NativePerformOutcome {
                    commit_state: CommitState::Unknown,
                    code: Some(NativeToolErrorCode::NativeReconciliationRequired),
                    operation_id: Some(format!("op-{}", request.capability_id.as_str())),
                    post_observation: None,
                };
                return (outcome, post_lifecycle, false);
            }
        }
    }

    // Kernel effect was NOT called -> strictly `CommitState::NotCommitted` and NEVER sets unresolved.
    let error_code = match perform_result {
        Err(NativeControlError::PlatformError(_)) => {
            if let Some(code) = recheck_error {
                code
            } else if !callback_entered {
                // Kernel rejected at `gate.dispatch` entry before invoking `with_current_action`.
                let epoch_now = action_handle.current_epoch().await;
                if epoch_now != epoch_before {
                    NativeToolErrorCode::NativeStopped
                } else {
                    NativeToolErrorCode::NativeObservationStale
                }
            } else {
                NativeToolErrorCode::NativeUnavailable
            }
        }
        Err(NativeControlError::ReconciliationRequired(_)) => {
            core.mark_unresolved();
            NativeToolErrorCode::NativeUnresolvedEffect
        }
        Err(NativeControlError::ActionTimeout) => NativeToolErrorCode::NativeTargetUnresponsive,
        Err(other) => {
            if let Some(code) = recheck_error {
                code
            } else {
                map_kernel_error_pre_effect(other)
            }
        }
        Ok(_) => NativeToolErrorCode::NativeUnavailable,
    };

    if error_code == NativeToolErrorCode::NativeTargetGone {
        core.invalidate_grant_for_thread(&request.thread, grant_generation);
    }

    (not_committed(error_code), post_lifecycle, false)
}

/// Synchronous body invoked inside `NativePlatformPort::inject_action` via `block_in_place`.
///
/// There are zero `.await` points after `gate.dispatch` returns.
pub(crate) fn inject_action_blocking(
    core: &AdapterCore,
    gate: &NativeActionGate<'_>,
) -> Result<NativeInjectionOutcome, NativePlatformError> {
    let pending = core
        .pending_action
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
        .ok_or_else(|| NativePlatformError("native_action_context_missing".into()))?;

    let write_confirmed = Arc::new(AtomicBool::new(false));
    let write_confirmed_inner = Arc::clone(&write_confirmed);
    let pending_for_write = Arc::clone(&pending);
    let os_for_write = Arc::clone(&core.os);

    let dispatch_result = gate.dispatch(move || {
        // Kernel has now recorded `sent = true`. Any error or timeout beyond `T0 + 3.0s` MUST be
        // treated as `Unknown` (never `NotCommitted`), logging only integer `raw_ax_error`.
        let t0 = pending_for_write
            .t0
            .lock()
            .ok()
            .and_then(|g| *g)
            .unwrap_or_else(Instant::now);
        let remaining = WRITE_DEADLINE_FROM_T0.saturating_sub(t0.elapsed());
        if remaining.is_zero() {
            tracing::warn!(
                deadline_ms = WRITE_DEADLINE_FROM_T0.as_millis() as u64,
                "native ax write exceeded T0+3.0s budget before dispatch"
            );
            return;
        }

        let elem_key = pending_for_write.element_key;
        let action = pending_for_write.action.clone();
        let write_res = run_bounded_os_call(remaining, move || match action {
            NativeToolAction::AxPress { .. } => os_for_write.perform_ax_press(elem_key),
            NativeToolAction::InsertText { text, .. } => {
                os_for_write.perform_insert_text(elem_key, text)
            }
        });

        match write_res {
            Ok(Ok(())) => {
                write_confirmed_inner.store(true, Ordering::SeqCst);
            }
            Ok(Err(AccessibilityError::WriteFailed { raw_ax_error })) => {
                // §10.7 L5259: log integer AX error code only; zero element text, zero separate file.
                tracing::warn!(
                    raw_ax_error,
                    "native ax write returned non-zero AXError after sent; commit state is unknown"
                );
            }
            Ok(Err(other)) => {
                tracing::warn!(
                    error = %other,
                    "native ax write failed after sent; commit state is unknown"
                );
            }
            Err(TimedOut) => {
                tracing::warn!(
                    deadline_ms = WRITE_DEADLINE_FROM_T0.as_millis() as u64,
                    "native ax write timed out past T0+3.0s after sent; commit state is unknown"
                );
            }
        }
    });

    if dispatch_result.is_err() {
        return Err(NativePlatformError("native_dispatch_refused".into()));
    }

    if write_confirmed.load(Ordering::SeqCst) {
        Ok(NativeInjectionOutcome::Success)
    } else {
        Ok(NativeInjectionOutcome::Unknown {
            reason: "native_ax_write_unconfirmed".into(),
        })
    }
}

/// Callback invoked by the kernel while holding its session lock (`§10.7 L5257`).
///
/// Lock order is strictly kernel session lock FIRST, adapter auth-table lock SECOND. While holding
/// the auth-table lock, no kernel API is invoked except calling `effect()` at most once.
pub(crate) fn with_current_action_impl(
    core: &AdapterCore,
    effect: &mut dyn FnMut() -> Result<(), NativePlatformError>,
) -> Result<(), NativePlatformError> {
    let t0 = Instant::now();
    let pending = core
        .pending_action
        .lock()
        .ok()
        .and_then(|guard| guard.clone())
        .ok_or_else(|| NativePlatformError("native_action_context_missing".into()))?;

    pending.callback_entered.store(true, Ordering::SeqCst);
    if let Ok(mut slot) = pending.t0.lock() {
        *slot = Some(t0);
    }

    // Hold action priority from recheck entry through write completion so normal observe/candidate
    // work yields cleanly.
    let _priority_guard = core.os.enter_action_priority();

    // Acquire adapter auth-table lock SECOND (kernel session lock is already held by caller).
    let mut auth = core
        .auth
        .lock()
        .map_err(|_| NativePlatformError("auth_lock_poisoned".into()))?;
    auth.prune_expired(Instant::now(), &core.os);

    // 1. Verify the grant is still the exact one checked at step (c).
    let process_token = {
        let Some(grant) = auth.get_matching_grant(
            &pending.thread,
            &pending.actor,
            pending.auth_generation,
            &pending.target_handle,
        ) else {
            pending.set_recheck_error(NativeToolErrorCode::NativeTargetNotGranted);
            return Err(NativePlatformError("native_target_not_granted".into()));
        };
        if grant.grant_generation != pending.grant_generation {
            pending.set_recheck_error(NativeToolErrorCode::NativeTargetNotGranted);
            return Err(NativePlatformError("native_target_not_granted".into()));
        }
        grant.process.token.clone()
    };

    // 2. Process identity revalidation (`ProcessIdentity::revalidate`).
    if !core.os.revalidate_process(&process_token) {
        pending.set_recheck_error(NativeToolErrorCode::NativeTargetGone);
        return Err(NativePlatformError("native_target_gone".into()));
    }

    // 3. Enforce strict `min(T0 + 2.0s, G2s + 1.0s)` budget before/across the recheck roundtrip.
    let g2_deadline = pending.g2_mono + RECHECK_DEADLINE_FROM_G2;
    let t0_deadline = t0 + RECHECK_DEADLINE_FROM_T0;
    let effective_deadline = g2_deadline.min(t0_deadline);
    let now = Instant::now();
    if now > g2_deadline {
        pending.set_recheck_error(NativeToolErrorCode::NativeObservationStale);
        return Err(NativePlatformError("native_observation_stale".into()));
    }
    if now > t0_deadline {
        pending.set_recheck_error(NativeToolErrorCode::NativeTargetUnresponsive);
        return Err(NativePlatformError("native_target_unresponsive".into()));
    }

    let remaining = effective_deadline.saturating_duration_since(now);
    let os_for_recheck = Arc::clone(&core.os);
    let elem_key = pending.element_key;
    let window_key = pending.window_key;
    let expected_pid = pending.target_pid;
    let recheck_cancelled = Arc::new(AtomicBool::new(false));
    let cancelled_clone = Arc::clone(&recheck_cancelled);

    let recheck_res = run_bounded_os_call(remaining, move || {
        let res = os_for_recheck.recheck_element_for_action(elem_key, window_key, expected_pid);
        if cancelled_clone.load(Ordering::Acquire) {
            return Err(AccessibilityError::CannotComplete);
        }
        res
    });

    let recheck: AxActionRecheck = match recheck_res {
        Ok(Ok(snapshot)) => snapshot,
        Ok(Err(err)) => {
            pending.set_recheck_error(map_read_ax_error(err));
            return Err(NativePlatformError("recheck_failed".into()));
        }
        Err(TimedOut) => {
            recheck_cancelled.store(true, Ordering::Release);
            let now_after = Instant::now();
            if now_after > g2_deadline && now_after <= t0_deadline {
                pending.set_recheck_error(NativeToolErrorCode::NativeObservationStale);
                return Err(NativePlatformError("native_observation_stale".into()));
            }
            pending.set_recheck_error(NativeToolErrorCode::NativeTargetUnresponsive);
            return Err(NativePlatformError("native_target_unresponsive".into()));
        }
    };

    // Always capture OS-level session / sleep / takeover facts regardless of element outcome.
    let sleep_detected = auth.record_and_check_sleep(recheck.sleep_clocks);
    if recheck.session_state != OsSessionState::Active {
        let change = match recheck.session_state {
            OsSessionState::Locked => NativeEnvironmentChange::LockScreen,
            OsSessionState::Terminated => NativeEnvironmentChange::ProcessTerminated,
            OsSessionState::Active => unreachable!(),
        };
        pending.set_post_lifecycle(PostLifecycleEvent::EnvironmentChange(change));
        pending.set_recheck_error(NativeToolErrorCode::NativeSessionLocked);
        return Err(NativePlatformError("native_session_locked".into()));
    }
    if sleep_detected {
        pending.set_post_lifecycle(PostLifecycleEvent::EnvironmentChange(
            NativeEnvironmentChange::Sleep,
        ));
        pending.set_recheck_error(NativeToolErrorCode::NativeSessionLocked);
        return Err(NativePlatformError("native_session_locked".into()));
    }

    // Human takeover triggers ONLY when the target application is frontmost AND hardware input
    // occurred more recently than elapsed time since G2 (`§10.7 L5267`).
    let elapsed_since_g2 = pending.g2_mono.elapsed().as_secs_f64();
    if let (Ok(idle_secs), Ok(frontmost_pid)) =
        (recheck.hardware_idle_seconds, recheck.frontmost_pid)
        && frontmost_pid == Some(expected_pid)
        && idle_secs.is_finite()
        && idle_secs >= 0.0
        && idle_secs < elapsed_since_g2
    {
        pending.set_post_lifecycle(PostLifecycleEvent::HumanTakeover);
        pending.set_recheck_error(NativeToolErrorCode::NativeHumanTakeover);
        return Err(NativePlatformError("native_human_takeover".into()));
    }

    if !recheck.trusted {
        pending.set_recheck_error(NativeToolErrorCode::NativeOsPermissionRequired);
        return Err(NativePlatformError("native_os_permission_required".into()));
    }

    let elem_recheck = match recheck.element {
        Ok(elem) => elem,
        Err(err) => {
            pending.set_recheck_error(map_read_ax_error(err));
            return Err(NativePlatformError("recheck_element_failed".into()));
        }
    };

    if !elem_recheck.pid_matches || !elem_recheck.belongs_to_window {
        pending.set_recheck_error(NativeToolErrorCode::NativeTargetGone);
        return Err(NativePlatformError("native_target_gone".into()));
    }
    let recheck_role = map_ax_role(&elem_recheck.role, None);
    let role_allowed_for_action = match pending.action {
        NativeToolAction::AxPress { .. } => recheck_role != NativeNodeRole::SecureTextField,
        NativeToolAction::InsertText { .. } => matches!(
            recheck_role,
            NativeNodeRole::TextField | NativeNodeRole::TextArea | NativeNodeRole::ComboBox
        ),
    };
    if !elem_recheck.enabled || recheck_role != pending.expected_role || !role_allowed_for_action {
        pending.set_recheck_error(NativeToolErrorCode::NativeTargetChanged);
        return Err(NativePlatformError("native_target_changed".into()));
    }

    // Final deadline gate immediately before crossing into kernel `effect()` (`sent = true`).
    let now_before_effect = Instant::now();
    if now_before_effect > t0_deadline {
        pending.set_recheck_error(NativeToolErrorCode::NativeTargetUnresponsive);
        return Err(NativePlatformError("native_target_unresponsive".into()));
    }
    if now_before_effect > g2_deadline {
        pending.set_recheck_error(NativeToolErrorCode::NativeObservationStale);
        return Err(NativePlatformError("native_observation_stale".into()));
    }

    // All proofs passed within budget: invoke the kernel effect callback ONCE.
    pending.effect_called.store(true, Ordering::SeqCst);
    effect()
}

struct TimedOut;

fn run_bounded_os_call<T, F>(budget: Duration, work: F) -> Result<T, TimedOut>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let value = work();
        let _ = tx.send(value);
    });
    rx.recv_timeout(budget).map_err(|_| TimedOut)
}

pub(crate) fn not_committed(code: NativeToolErrorCode) -> NativePerformOutcome {
    NativePerformOutcome {
        commit_state: CommitState::NotCommitted,
        code: Some(code),
        operation_id: None,
        post_observation: None,
    }
}

pub(crate) fn map_kernel_error_pre_effect(err: NativeControlError) -> NativeToolErrorCode {
    match err {
        NativeControlError::Stopped | NativeControlError::EpochStale => {
            NativeToolErrorCode::NativeStopped
        }
        NativeControlError::HumanLeaseActive => NativeToolErrorCode::NativeHumanTakeover,
        NativeControlError::SessionBusy
        | NativeControlError::OwnerConflict
        | NativeControlError::BoundedQueueFull => NativeToolErrorCode::NativeOwnerBusy,
        NativeControlError::ReconciliationRequired(_) => {
            NativeToolErrorCode::NativeUnresolvedEffect
        }
        NativeControlError::TargetMismatch => NativeToolErrorCode::NativeTargetGone,
        NativeControlError::ObservationExpired => NativeToolErrorCode::NativeObservationStale,
        NativeControlError::SessionLocked => NativeToolErrorCode::NativeSessionLocked,
        NativeControlError::ActionTimeout => NativeToolErrorCode::NativeTargetUnresponsive,
        NativeControlError::CapabilityConsumed
        | NativeControlError::InvalidAction(_)
        | NativeControlError::PlatformError(_) => NativeToolErrorCode::NativeUnavailable,
    }
}

/// Request stop on the detached lifecycle worker ONLY if `run_id` currently has an in-flight
/// native action (`§10.7 L5266`).
pub(crate) fn request_stop_impl(core: &AdapterCore, run_id: &RunId) {
    let matches_in_flight = core
        .in_flight_run_id
        .lock()
        .ok()
        .is_some_and(|guard| guard.as_ref() == Some(run_id));
    if !matches_in_flight {
        return;
    }
    let base_handle = core.take_base_handle();
    core.invalidate_all_grants();
    if let Some(base_handle) = base_handle {
        core.lifecycle
            .submit_revocation(LifecycleCommand::Stop { base_handle });
    }
}

/// Snapshot helper used by `PendingActionState` for storing recheck error & post-lifecycle facts.
impl PendingActionState {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        thread: ThreadId,
        grant_generation: u64,
        actor: ActorId,
        auth_generation: AuthGeneration,
        target_handle: String,
        g2_mono: Instant,
        element_key: OsElementKey,
        expected_role: NativeNodeRole,
        window_key: OsWindowKey,
        target_pid: i32,
        action: NativeToolAction,
    ) -> Self {
        Self {
            thread,
            grant_generation,
            actor,
            auth_generation,
            target_handle,
            g2_mono,
            element_key,
            expected_role,
            window_key,
            target_pid,
            action,
            t0: StdMutex::new(None),
            callback_entered: AtomicBool::new(false),
            effect_called: AtomicBool::new(false),
            recheck_error: StdMutex::new(None),
            post_lifecycle: StdMutex::new(None),
        }
    }

    pub(crate) fn set_recheck_error(&self, code: NativeToolErrorCode) {
        if let Ok(mut guard) = self.recheck_error.lock() {
            *guard = Some(code);
        }
    }

    pub(crate) fn set_post_lifecycle(&self, event: PostLifecycleEvent) {
        if let Ok(mut guard) = self.post_lifecycle.lock() {
            *guard = Some(event);
        }
    }
}

/// Unused-import guard for `LifecycleCoordinator` when referenced only via `core.lifecycle`.
const _: fn(&LifecycleCoordinator) = |_| {};
