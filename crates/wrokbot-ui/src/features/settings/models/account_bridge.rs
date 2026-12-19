//! Built-in Account Bridge login, connection lifecycle, catalog refresh, and persisted model
//! catalog display inside `/settings/models` (`spec revision R486`).
//!
//! Unlike SDK gateway catalog refresh, all four account-bridge write endpoints enforce fresh
//! native window authority (`authority.is_fresh()`), so this section never performs silent
//! mount-time or picker-open catalog auto-refresh.

#![cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, unused_variables)
)]

use leptos::prelude::*;
use openmybot_contracts::account_bridge::{
    AccountBridgeConnection, AccountBridgeConnectionState, AccountBridgeConnector,
    AccountBridgeLoginAttempt, AccountBridgeLoginAttemptState, AccountBridgeLoginChallenge,
    AccountBridgeModelCatalogEntry, AccountBridgeModelCatalogRefresh,
    AccountBridgeRemoteRevocation, BeginAccountBridgeLogin,
};
use openmybot_contracts::runtime_capabilities::RuntimeCapabilityId;

#[cfg(any(target_arch = "wasm32", test))]
use crate::api::ApiError;
#[cfg(target_arch = "wasm32")]
use crate::api::{
    begin_account_bridge_login, cancel_account_bridge_login, disconnect_account_bridge_connection,
    get_account_bridge_login, list_account_bridge_connections,
    list_all_account_bridge_model_catalog, refresh_account_bridge_model_catalog,
};
use crate::features::bot_threads::model::image_input_label;
use crate::features::layout::{PageActions, PageEmpty, PageRows};
use crate::i18n::{Locale, t, t_string, td_string, use_i18n};
use crate::icons::Icon;
#[cfg(target_arch = "wasm32")]
use crate::primitives::timing::schedule_timeout;
use crate::primitives::{
    Badge, BadgeTone, Button, ButtonSize, ButtonVariant, CopyButton, Field, IconSize, IconView,
    Input, InputType, Label, Notice, NoticePresentation, NoticeTone, Select, SelectContent,
    SelectItem, SelectTrigger,
};
use crate::runtime_capabilities::{
    RuntimeCapabilitiesDirectory, SourceSurfacePolicy, capability_reason_text,
    source_surface_policy,
};

/// Post-response serial polling delay in milliseconds while a login attempt is `pending`.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) const LOGIN_POLL_INTERVAL_MS: i32 = 1500;
/// Grace window past `expires_at` before issuing one final converging poll and stopping.
#[cfg(any(target_arch = "wasm32", test))]
const LOGIN_EXPIRY_GRACE_MS: f64 = 5000.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadStatus {
    Idle,
    Loading,
    Ready,
    Failed,
}

/// Snapshot captured before initiating a re-login on an existing account bridge row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReloginPrior {
    pub(crate) connection_id: String,
    pub(crate) revision: i64,
}

/// Pure decision produced after inspecting one polled `AccountBridgeLoginAttempt` snapshot.
#[cfg(any(target_arch = "wasm32", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PollDecision {
    /// Wait `LOGIN_POLL_INTERVAL_MS` after the response and poll again.
    ScheduleNext(i32),
    /// Past `expires_at + 5s`; issue one final converging poll immediately.
    FinalPoll,
    /// Past `expires_at + 5s` and final poll was already executed; stop polling.
    StopTimedOut,
    /// Attempt reached a terminal state; stop polling immediately.
    Stop(AccountBridgeLoginAttemptState),
}

/// Whether one `AccountBridgeLoginAttemptState` is terminal.
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) const fn is_terminal_attempt_state(state: AccountBridgeLoginAttemptState) -> bool {
    !matches!(state, AccountBridgeLoginAttemptState::Pending)
}

/// Evaluate the next action for the on-demand login polling loop.
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn poll_step_decision(
    attempt: &AccountBridgeLoginAttempt,
    now_ms: f64,
    final_poll_done: bool,
) -> PollDecision {
    if is_terminal_attempt_state(attempt.state) {
        return PollDecision::Stop(attempt.state);
    }
    let expires_ms = attempt.expires_at.unix_timestamp_nanos() as f64 / 1_000_000.0;
    if now_ms >= expires_ms + LOGIN_EXPIRY_GRACE_MS {
        if final_poll_done {
            PollDecision::StopTimedOut
        } else {
            PollDecision::FinalPoll
        }
    } else {
        PollDecision::ScheduleNext(LOGIN_POLL_INTERVAL_MS)
    }
}

/// Parse an optional connection display name before dispatching `POST /api/me/account-bridge-logins`.
///
/// Blank input maps to `Ok(None)`; non-empty input must satisfy the contract's `1..=100` UTF-8
/// byte non-control bound after trimming.
pub(crate) fn parse_optional_name(
    connector: AccountBridgeConnector,
    raw: &str,
) -> Result<Option<String>, ()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let candidate = BeginAccountBridgeLogin {
        connector,
        connection_id: None,
        name: Some(trimmed.to_owned()),
    };
    if candidate.is_valid() {
        Ok(candidate.name)
    } else {
        Err(())
    }
}

/// Determine whether a completed re-login replaced `connection_id` or advanced `revision`, which
/// requires prompting the user to re-select their model in the conversation composer.
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn relogin_requires_repick(
    prior: Option<&ReloginPrior>,
    refreshed_connections: &[AccountBridgeConnection],
    completed_connection_id: &str,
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
    refreshed_connections
        .iter()
        .find(|row| row.id.eq_ignore_ascii_case(completed_connection_id))
        .is_none_or(|row| row.revision != prior.revision)
}

/// Closed feedback shown after a write action (`begin`, `cancel`, `refresh`, `disconnect`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum BridgeFeedback {
    /// Explicit notice from a login lifecycle state transition.
    LoginState(AccountBridgeLoginAttemptState),
    /// Local disconnect succeeded with explicit, separate 4-state vendor revocation disposition.
    Disconnected(AccountBridgeRemoteRevocation),
    /// Catalog refresh succeeded with server-reported active and retired counts.
    CatalogRefreshed(AccountBridgeModelCatalogRefresh),
    /// Sign-in completed while the window was unfocused; prompt local confirmation before catalog refresh.
    LoginCompletedNeedsRefreshConfirmation,
    /// `202 ReconciliationRequired`: authority changed mid-write; reload without replay.
    WriteReconcileRequired,
    /// `403 Forbidden` or `401 Unauthorized`: fresh window session required; reload without replay.
    WriteFreshAuthRequired,
    /// `409 Conflict` or `404 NotFound`: connection revision/state drifted; reload without replay.
    WriteConflict,
    /// Any other closed write failure; reload authoritative reads without auto-replay.
    WriteFailed,
}

/// Map one write failure to closed UI feedback (never requests automatic replay).
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) const fn write_error_feedback(error: ApiError) -> BridgeFeedback {
    match error {
        ApiError::ReconciliationRequired => BridgeFeedback::WriteReconcileRequired,
        ApiError::Forbidden | ApiError::Unauthorized | ApiError::LocalConfirmationRequired => {
            BridgeFeedback::WriteFreshAuthRequired
        }
        ApiError::Conflict | ApiError::NotFound => BridgeFeedback::WriteConflict,
        ApiError::NotSubmitted
        | ApiError::Network
        | ApiError::InvalidResponse
        | ApiError::Server
        | ApiError::Unavailable
        | ApiError::ThreadNotIdle { .. }
        | ApiError::PendingInputLimit
        | ApiError::PendingInputState
        | ApiError::AnchorUnsupported
        | ApiError::RunCostBudgetUnpriced
        | ApiError::BadRequest => BridgeFeedback::WriteFailed,
    }
}

/// Only clear an in-flight login attempt when the host confirmed cancellation or reported `404`.
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn should_clear_active_attempt_on_cancel(
    result: &Result<AccountBridgeLoginAttempt, ApiError>,
) -> bool {
    matches!(result, Ok(_) | Err(ApiError::NotFound))
}

/// Preserve the post-login success message when external OAuth unfocused the desktop window.
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn post_login_refresh_feedback(
    result: Result<AccountBridgeModelCatalogRefresh, ApiError>,
) -> BridgeFeedback {
    match result {
        Ok(receipt) => BridgeFeedback::CatalogRefreshed(receipt),
        Err(ApiError::LocalConfirmationRequired) => {
            BridgeFeedback::LoginCompletedNeedsRefreshConfirmation
        }
        Err(error) => write_error_feedback(error),
    }
}

/// Map one disconnect receipt to closed UI feedback preserving all four vendor-revocation states.
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) const fn disconnect_receipt_feedback(
    remote_revocation: AccountBridgeRemoteRevocation,
) -> BridgeFeedback {
    BridgeFeedback::Disconnected(remote_revocation)
}

/// Localized display label for one of the six closed first-release connectors.
#[must_use]
pub(crate) fn connector_label(locale: Locale, connector: AccountBridgeConnector) -> &'static str {
    match connector {
        AccountBridgeConnector::Openai => td_string!(locale, models.bridge_connector_openai),
        AccountBridgeConnector::Anthropic => {
            td_string!(locale, models.bridge_connector_anthropic)
        }
        AccountBridgeConnector::Xai => td_string!(locale, models.bridge_connector_xai),
        AccountBridgeConnector::Qwen => td_string!(locale, models.bridge_connector_qwen),
        AccountBridgeConnector::Kimi => td_string!(locale, models.bridge_connector_kimi),
        AccountBridgeConnector::Zai => td_string!(locale, models.bridge_connector_zai),
    }
}

fn feedback_tone(feedback: &BridgeFeedback) -> NoticeTone {
    match feedback {
        BridgeFeedback::LoginState(
            AccountBridgeLoginAttemptState::Pending
            | AccountBridgeLoginAttemptState::Completed
            | AccountBridgeLoginAttemptState::Cancelled,
        )
        | BridgeFeedback::Disconnected(
            AccountBridgeRemoteRevocation::Revoked
            | AccountBridgeRemoteRevocation::NotSupported
            | AccountBridgeRemoteRevocation::NotAttempted,
        )
        | BridgeFeedback::CatalogRefreshed(_)
        | BridgeFeedback::LoginCompletedNeedsRefreshConfirmation => NoticeTone::Status,
        BridgeFeedback::LoginState(AccountBridgeLoginAttemptState::Expired)
        | BridgeFeedback::Disconnected(AccountBridgeRemoteRevocation::Failed) => {
            NoticeTone::Caution
        }
        BridgeFeedback::LoginState(AccountBridgeLoginAttemptState::Failed)
        | BridgeFeedback::WriteReconcileRequired
        | BridgeFeedback::WriteFreshAuthRequired
        | BridgeFeedback::WriteConflict
        | BridgeFeedback::WriteFailed => NoticeTone::Error,
    }
}

fn feedback_text(locale: Locale, feedback: &BridgeFeedback) -> String {
    match feedback {
        BridgeFeedback::LoginState(state) => match state {
            AccountBridgeLoginAttemptState::Pending => {
                td_string!(locale, models.bridge_login_pending)
            }
            AccountBridgeLoginAttemptState::Completed => {
                td_string!(locale, models.bridge_login_completed)
            }
            AccountBridgeLoginAttemptState::Cancelled => {
                td_string!(locale, models.bridge_login_cancelled)
            }
            AccountBridgeLoginAttemptState::Expired => {
                td_string!(locale, models.bridge_login_expired)
            }
            AccountBridgeLoginAttemptState::Failed => {
                td_string!(locale, models.bridge_login_failed)
            }
        }
        .to_owned(),
        BridgeFeedback::Disconnected(revocation) => match revocation {
            AccountBridgeRemoteRevocation::Revoked => {
                td_string!(locale, models.bridge_disconnected_revoked)
            }
            AccountBridgeRemoteRevocation::NotSupported => {
                td_string!(locale, models.bridge_disconnected_not_supported)
            }
            AccountBridgeRemoteRevocation::Failed => {
                td_string!(locale, models.bridge_disconnected_failed)
            }
            AccountBridgeRemoteRevocation::NotAttempted => {
                td_string!(locale, models.bridge_disconnected_not_attempted)
            }
        }
        .to_owned(),
        BridgeFeedback::CatalogRefreshed(receipt) => td_string!(
            locale,
            models.bridge_catalog_refreshed,
            active = receipt.active_count,
            retired = receipt.retired_count
        )
        .to_owned(),
        BridgeFeedback::LoginCompletedNeedsRefreshConfirmation => {
            td_string!(locale, models.bridge_login_completed_confirm_refresh).to_owned()
        }
        BridgeFeedback::WriteReconcileRequired => {
            td_string!(locale, models.bridge_write_reconcile).to_owned()
        }
        BridgeFeedback::WriteFreshAuthRequired => {
            td_string!(locale, models.bridge_write_forbidden).to_owned()
        }
        BridgeFeedback::WriteConflict => td_string!(locale, models.conflict).to_owned(),
        BridgeFeedback::WriteFailed => td_string!(locale, models.bridge_write_failed).to_owned(),
    }
}

fn connection_state_badge(
    locale: Locale,
    state: AccountBridgeConnectionState,
) -> (BadgeTone, &'static str) {
    match state {
        AccountBridgeConnectionState::Ready => (
            BadgeTone::Success,
            td_string!(locale, models.bridge_state_ready),
        ),
        AccountBridgeConnectionState::Missing => (
            BadgeTone::Neutral,
            td_string!(locale, models.bridge_state_missing),
        ),
        AccountBridgeConnectionState::RotationPending => (
            BadgeTone::Info,
            td_string!(locale, models.bridge_state_rotation_pending),
        ),
        AccountBridgeConnectionState::AuthRequired => (
            BadgeTone::Caution,
            td_string!(locale, models.bridge_state_auth_required),
        ),
    }
}

/// Built-in Account Bridge management section mounted inside `/settings/models`.
#[component]
pub(super) fn AccountBridgeSection() -> impl IntoView {
    let i18n = use_i18n();
    let caps = expect_context::<RuntimeCapabilitiesDirectory>();
    if caps.status.get_untracked() == crate::runtime_capabilities::RuntimeCapabilitiesStatus::Idle {
        caps.reload();
    }
    let policy = Signal::derive(move || {
        source_surface_policy(
            caps.status.get(),
            caps.entry(RuntimeCapabilityId::ModelAccountBridge),
        )
    });

    view! {
        {move || match policy.get() {
            SourceSurfacePolicy::Loading => view! {
                <p class="ob-loading" role="status">{move || t!(i18n, common.loading)}</p>
            }.into_any(),
            SourceSurfacePolicy::LoadFailed => view! {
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
            }.into_any(),
            SourceSurfacePolicy::ReadOnlyBlocked(reason) => view! {
                <div class="ob-readonly-capability-bar" role="status">
                    <span>{move || capability_reason_text(i18n.get_locale(), reason)}</span>
                </div>
            }.into_any(),
            SourceSurfacePolicy::Interactive { .. } => view! {
                <AccountBridgeInteractive policy/>
            }.into_any(),
        }}
    }
}

#[component]
fn AccountBridgeInteractive(policy: Signal<SourceSurfacePolicy>) -> impl IntoView {
    let i18n = use_i18n();
    let caps = expect_context::<RuntimeCapabilitiesDirectory>();
    #[cfg(target_arch = "wasm32")]
    let local_confirmation = use_context::<crate::local_confirmation::LocalConfirmationControl>();

    let connections = RwSignal::new(Vec::<AccountBridgeConnection>::new());
    let connections_status = RwSignal::new(ReadStatus::Idle);
    let catalog = RwSignal::new(Vec::<AccountBridgeModelCatalogEntry>::new());
    let catalog_status = RwSignal::new(ReadStatus::Idle);
    let read_epoch = RwSignal::new(0_u64);

    let selected_connector =
        RwSignal::new(Some(AccountBridgeConnector::Openai.as_str().to_owned()));
    let connector_open = RwSignal::new(false);
    let connect_name = RwSignal::new(String::new());
    let name_invalid = RwSignal::new(false);
    let write_busy = RwSignal::new(false);
    let active_attempt = RwSignal::new(None::<AccountBridgeLoginAttempt>);
    let relogin_prior = RwSignal::new(None::<ReloginPrior>);
    let repick_notice = RwSignal::new(false);
    let feedback = RwSignal::new(None::<BridgeFeedback>);
    let confirm_disconnect_id = RwSignal::new(None::<String>);
    let poll_epoch = RwSignal::new(0_u64);

    // Leaving `/settings/models` or unmounting immediately cancels any scheduled poll timer.
    on_cleanup(move || {
        poll_epoch.try_update(|epoch| *epoch = epoch.saturating_add(1));
    });

    // Read-only reload: deliberately performs ZERO mount-time catalog writes because
    // `refresh_account_bridge_model_catalog` enforces fresh native window authority.
    let reload_all = UnsyncCallback::new(move |()| {
        let epoch = read_epoch.get_untracked().saturating_add(1);
        read_epoch.set(epoch);
        connections_status.set(ReadStatus::Loading);
        catalog_status.set(ReadStatus::Loading);
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let conn_result = list_account_bridge_connections().await;
            let cat_result = list_all_account_bridge_model_catalog().await;
            if read_epoch.try_get_untracked() != Some(epoch) {
                return;
            }
            match conn_result {
                Ok(list) => {
                    connections.set(list.connections);
                    connections_status.set(ReadStatus::Ready);
                }
                Err(_) => {
                    connections_status.set(ReadStatus::Failed);
                }
            }
            match cat_result {
                Ok(entries) => {
                    catalog.set(entries);
                    catalog_status.set(ReadStatus::Ready);
                }
                Err(_) => {
                    catalog_status.set(ReadStatus::Failed);
                }
            }
        });
        #[cfg(not(target_arch = "wasm32"))]
        {
            connections_status.set(ReadStatus::Failed);
            catalog_status.set(ReadStatus::Failed);
        }
    });

    // Initial load on mount and reactive reload whenever the global v2 catalog epoch advances.
    Effect::new(move |previous: Option<u64>| {
        let current = caps.v2_catalog_epoch.get();
        if previous.is_none() || previous != Some(current) {
            reload_all.run(());
        }
        current
    });

    #[cfg(target_arch = "wasm32")]
    let finalize_completed = UnsyncCallback::new(move |completed_id: String| {
        let prior = relogin_prior.get_untracked();
        relogin_prior.set(None);
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            if let Ok(list) = list_account_bridge_connections().await {
                if relogin_requires_repick(prior.as_ref(), &list.connections, &completed_id) {
                    repick_notice.set(true);
                }
                if let Some(conn) = list.connections.iter().find(|row| {
                    row.id.eq_ignore_ascii_case(&completed_id)
                        && row.state == AccountBridgeConnectionState::Ready
                        && row.enabled
                        && !row.needs_login
                }) {
                    let refresh_result =
                        refresh_account_bridge_model_catalog(&conn.id, conn.revision).await;
                    if let Err(error) = &refresh_result {
                        crate::local_confirmation::prompt_if_required(local_confirmation, *error);
                    }
                    feedback.set(Some(post_login_refresh_feedback(refresh_result)));
                }
            }
            caps.bump_v2_catalog();
            caps.reload();
            reload_all.run(());
        });
    });

    #[cfg(target_arch = "wasm32")]
    #[inline(never)]
    fn schedule_poll(
        attempt_id: String,
        expected_epoch: u64,
        poll_epoch: RwSignal<u64>,
        active_attempt: RwSignal<Option<AccountBridgeLoginAttempt>>,
        relogin_prior: RwSignal<Option<ReloginPrior>>,
        feedback: RwSignal<Option<BridgeFeedback>>,
        caps: RuntimeCapabilitiesDirectory,
        reload_all: UnsyncCallback<()>,
        finalize_completed: UnsyncCallback<String>,
    ) {
        schedule_timeout(LOGIN_POLL_INTERVAL_MS, move || {
            spawn_poll_step(
                attempt_id,
                expected_epoch,
                false,
                poll_epoch,
                active_attempt,
                relogin_prior,
                feedback,
                caps,
                reload_all,
                finalize_completed,
            );
        });
    }

    #[cfg(target_arch = "wasm32")]
    fn spawn_poll_step(
        attempt_id: String,
        expected_epoch: u64,
        final_poll_done: bool,
        poll_epoch: RwSignal<u64>,
        active_attempt: RwSignal<Option<AccountBridgeLoginAttempt>>,
        relogin_prior: RwSignal<Option<ReloginPrior>>,
        feedback: RwSignal<Option<BridgeFeedback>>,
        caps: RuntimeCapabilitiesDirectory,
        reload_all: UnsyncCallback<()>,
        finalize_completed: UnsyncCallback<String>,
    ) {
        if poll_epoch.try_get_untracked() != Some(expected_epoch) {
            return;
        }
        leptos::task::spawn_local(async move {
            let result = get_account_bridge_login(&attempt_id).await;
            if poll_epoch.try_get_untracked() != Some(expected_epoch) {
                return;
            }
            match result {
                Ok(snapshot) => {
                    let now_ms = js_sys::Date::now();
                    match poll_step_decision(&snapshot, now_ms, final_poll_done) {
                        PollDecision::ScheduleNext(delay_ms) => {
                            active_attempt.set(Some(snapshot));
                            schedule_timeout(delay_ms, move || {
                                spawn_poll_step(
                                    attempt_id,
                                    expected_epoch,
                                    false,
                                    poll_epoch,
                                    active_attempt,
                                    relogin_prior,
                                    feedback,
                                    caps,
                                    reload_all,
                                    finalize_completed,
                                );
                            });
                        }
                        PollDecision::FinalPoll => {
                            active_attempt.set(Some(snapshot));
                            spawn_poll_step(
                                attempt_id,
                                expected_epoch,
                                true,
                                poll_epoch,
                                active_attempt,
                                relogin_prior,
                                feedback,
                                caps,
                                reload_all,
                                finalize_completed,
                            );
                        }
                        PollDecision::StopTimedOut => {
                            active_attempt.set(None);
                            relogin_prior.set(None);
                            feedback.set(Some(BridgeFeedback::LoginState(
                                AccountBridgeLoginAttemptState::Expired,
                            )));
                            caps.reload();
                            reload_all.run(());
                        }
                        PollDecision::Stop(terminal) => {
                            active_attempt.set(None);
                            feedback.set(Some(BridgeFeedback::LoginState(terminal)));
                            match terminal {
                                AccountBridgeLoginAttemptState::Completed => {
                                    if let Some(conn_id) = snapshot.connection_id {
                                        finalize_completed.run(conn_id);
                                    } else {
                                        relogin_prior.set(None);
                                        caps.bump_v2_catalog();
                                        caps.reload();
                                        reload_all.run(());
                                    }
                                }
                                AccountBridgeLoginAttemptState::Cancelled
                                | AccountBridgeLoginAttemptState::Expired
                                | AccountBridgeLoginAttemptState::Failed
                                | AccountBridgeLoginAttemptState::Pending => {
                                    relogin_prior.set(None);
                                    caps.reload();
                                    reload_all.run(());
                                }
                            }
                        }
                    }
                }
                Err(ApiError::Unauthorized | ApiError::NotFound) => {
                    active_attempt.set(None);
                    relogin_prior.set(None);
                    feedback.set(Some(BridgeFeedback::WriteFailed));
                    caps.reload();
                    reload_all.run(());
                }
                Err(_) => {
                    active_attempt.set(None);
                    relogin_prior.set(None);
                    feedback.set(Some(BridgeFeedback::WriteFailed));
                    caps.reload();
                    reload_all.run(());
                }
            }
        });
    }

    let start_login = UnsyncCallback::new(
        move |(input, prior): (BeginAccountBridgeLogin, Option<ReloginPrior>)| {
            if write_busy.get_untracked() || active_attempt.get_untracked().is_some() {
                return;
            }
            repick_notice.set(false);
            confirm_disconnect_id.set(None);
            write_busy.set(true);
            relogin_prior.set(prior);
            feedback.set(None);
            #[cfg(target_arch = "wasm32")]
            leptos::task::spawn_local_scoped_with_cancellation(async move {
                let result = begin_account_bridge_login(input).await;
                write_busy.set(false);
                match result {
                    Ok(attempt) => {
                        connect_name.set(String::new());
                        let next_epoch = poll_epoch.get_untracked().saturating_add(1);
                        poll_epoch.set(next_epoch);
                        let attempt_id = attempt.attempt_id.clone();
                        if is_terminal_attempt_state(attempt.state) {
                            active_attempt.set(None);
                            feedback.set(Some(BridgeFeedback::LoginState(attempt.state)));
                            if attempt.state == AccountBridgeLoginAttemptState::Completed
                                && let Some(conn_id) = attempt.connection_id
                            {
                                finalize_completed.run(conn_id);
                            } else {
                                relogin_prior.set(None);
                                caps.reload();
                                reload_all.run(());
                            }
                        } else {
                            active_attempt.set(Some(attempt));
                            schedule_poll(
                                attempt_id,
                                next_epoch,
                                poll_epoch,
                                active_attempt,
                                relogin_prior,
                                feedback,
                                caps,
                                reload_all,
                                finalize_completed,
                            );
                        }
                    }
                    Err(error) => {
                        relogin_prior.set(None);
                        crate::local_confirmation::prompt_if_required(local_confirmation, error);
                        feedback.set(Some(write_error_feedback(error)));
                        caps.reload();
                        reload_all.run(());
                    }
                }
            });
            #[cfg(not(target_arch = "wasm32"))]
            {
                let _ = input;
                write_busy.set(false);
                relogin_prior.set(None);
                feedback.set(Some(BridgeFeedback::WriteFailed));
            }
        },
    );

    let cancel_login = UnsyncCallback::new(move |()| {
        let Some(current) = active_attempt.get_untracked() else {
            return;
        };
        if write_busy.get_untracked() {
            return;
        }
        write_busy.set(true);
        // Stop any scheduled poll callback before cancelling.
        let cancel_epoch = poll_epoch.get_untracked().saturating_add(1);
        poll_epoch.set(cancel_epoch);
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let result = cancel_account_bridge_login(&current.attempt_id).await;
            write_busy.set(false);
            if should_clear_active_attempt_on_cancel(&result) {
                active_attempt.set(None);
                relogin_prior.set(None);
            }
            match result {
                Ok(attempt) => {
                    feedback.set(Some(BridgeFeedback::LoginState(attempt.state)));
                    if attempt.state == AccountBridgeLoginAttemptState::Completed
                        && let Some(conn_id) = attempt.connection_id
                    {
                        finalize_completed.run(conn_id);
                        return;
                    }
                }
                Err(error) => {
                    crate::local_confirmation::prompt_if_required(local_confirmation, error);
                    feedback.set(Some(write_error_feedback(error)));
                    if error != ApiError::NotFound && !is_terminal_attempt_state(current.state) {
                        schedule_poll(
                            current.attempt_id,
                            cancel_epoch,
                            poll_epoch,
                            active_attempt,
                            relogin_prior,
                            feedback,
                            caps,
                            reload_all,
                            finalize_completed,
                        );
                    }
                }
            }
            caps.reload();
            reload_all.run(());
        });
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = current;
            write_busy.set(false);
            active_attempt.set(None);
            relogin_prior.set(None);
            feedback.set(Some(BridgeFeedback::WriteFailed));
        }
    });

    let refresh_catalog = UnsyncCallback::new(move |(connection_id, revision): (String, i64)| {
        if write_busy.get_untracked() || active_attempt.get_untracked().is_some() {
            return;
        }
        write_busy.set(true);
        feedback.set(None);
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let result = refresh_account_bridge_model_catalog(&connection_id, revision).await;
            write_busy.set(false);
            match result {
                Ok(receipt) => {
                    feedback.set(Some(BridgeFeedback::CatalogRefreshed(receipt)));
                    caps.bump_v2_catalog();
                }
                Err(error) => {
                    crate::local_confirmation::prompt_if_required(local_confirmation, error);
                    feedback.set(Some(write_error_feedback(error)));
                }
            }
            caps.reload();
            reload_all.run(());
        });
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (connection_id, revision);
            write_busy.set(false);
            feedback.set(Some(BridgeFeedback::WriteFailed));
        }
    });

    let disconnect_connection =
        UnsyncCallback::new(move |(connection_id, revision): (String, i64)| {
            if write_busy.get_untracked() || active_attempt.get_untracked().is_some() {
                return;
            }
            write_busy.set(true);
            confirm_disconnect_id.set(None);
            feedback.set(None);
            #[cfg(target_arch = "wasm32")]
            leptos::task::spawn_local_scoped_with_cancellation(async move {
                let result = disconnect_account_bridge_connection(&connection_id, revision).await;
                write_busy.set(false);
                match result {
                    Ok(disconnected) => {
                        feedback.set(Some(disconnect_receipt_feedback(
                            disconnected.remote_revocation,
                        )));
                        caps.bump_v2_catalog();
                    }
                    Err(error) => {
                        crate::local_confirmation::prompt_if_required(local_confirmation, error);
                        feedback.set(Some(write_error_feedback(error)));
                    }
                }
                caps.reload();
                reload_all.run(());
            });
            #[cfg(not(target_arch = "wasm32"))]
            {
                let _ = (connection_id, revision);
                write_busy.set(false);
                feedback.set(Some(BridgeFeedback::WriteFailed));
            }
        });

    let login_in_progress = Signal::derive(move || active_attempt.get().is_some());
    let controls_disabled = Signal::derive(move || write_busy.get() || login_in_progress.get());
    let reading = Signal::derive(move || {
        matches!(
            connections_status.get(),
            ReadStatus::Idle | ReadStatus::Loading
        ) || matches!(catalog_status.get(), ReadStatus::Idle | ReadStatus::Loading)
    });
    let submit_connect = UnsyncCallback::new(move |()| {
        let connector = selected_connector
            .get_untracked()
            .as_deref()
            .and_then(AccountBridgeConnector::parse)
            .unwrap_or(AccountBridgeConnector::Openai);
        let Ok(name) = parse_optional_name(connector, &connect_name.get_untracked()) else {
            name_invalid.set(true);
            return;
        };
        name_invalid.set(false);
        start_login.run((
            BeginAccountBridgeLogin {
                connector,
                connection_id: None,
                name,
            },
            None,
        ));
    });

    view! {
        <PageActions>
            <p class="text-sm text-fg-muted m-0">{move || t!(i18n, models.bridge_description)}</p>
            <div class="ob-compact-row-actions">
                <Button
                    variant=ButtonVariant::Chip
                    size=ButtonSize::Small
                    disabled=Signal::derive(move || reading.get() || write_busy.get())
                    on_activate=move |_| {
                        caps.reload();
                        reload_all.run(());
                    }
                >
                    <IconView icon=Icon::RefreshCw size=IconSize::Inline />
                    {move || t!(i18n, models.refresh)}
                </Button>
            </div>
        </PageActions>

        <Show when=move || matches!(policy.get(), SourceSurfacePolicy::Interactive { provider_unproven: true, .. })>
            <Notice tone=NoticeTone::Caution presentation=NoticePresentation::Inline>
                {move || t!(i18n, models.bridge_provider_unproven_note)}
            </Notice>
        </Show>
        <Show when=move || matches!(policy.get(), SourceSurfacePolicy::Interactive { provider_expired: true, .. })>
            <Notice tone=NoticeTone::Caution presentation=NoticePresentation::Inline>
                {move || t!(i18n, models.bridge_provider_expired_note)}
            </Notice>
        </Show>
        <Show when=move || repick_notice.get()>
            <Notice tone=NoticeTone::Caution presentation=NoticePresentation::Inline>
                {move || t!(i18n, models.bridge_relogin_repick)}
            </Notice>
        </Show>
        <Show when=move || feedback.get().is_some()>
            {move || feedback.get().map(|item| {
                let tone = feedback_tone(&item);
                view! {
                    <Notice tone=tone presentation=NoticePresentation::Inline>
                        {move || feedback_text(i18n.get_locale(), &item)}
                    </Notice>
                }
            })}
        </Show>

        <Show when=move || login_in_progress.get()>
            {move || active_attempt.get().map(|attempt| {
                let connector = attempt.connector;
                let challenge = attempt.challenge;
                view! {
                    <div class="ob-compact-row" role="status">
                        <div class="ob-compact-row-main">
                            <div class="flex flex-wrap items-center gap-2 min-w-0">
                                <Badge tone=BadgeTone::Info>
                                    {move || connector_label(i18n.get_locale(), connector)}
                                </Badge>
                                <span class="text-sm text-fg">
                                    {move || t!(i18n, models.bridge_login_pending)}
                                </span>
                            </div>
                            {match challenge {
                                Some(AccountBridgeLoginChallenge::Browser) => view! {
                                    <p class="text-xs text-fg-muted m-0">
                                        {move || t!(i18n, models.bridge_challenge_browser)}
                                    </p>
                                }.into_any(),
                                Some(AccountBridgeLoginChallenge::DeviceCode { verification_url, user_code }) => {
                                    let copy_url = verification_url.clone();
                                    let copy_code = user_code.clone();
                                    view! {
                                        <p class="text-xs text-fg-muted m-0">
                                            {move || t!(i18n, models.bridge_challenge_device_code)}
                                        </p>
                                        <div class="ob-compact-row-meta">
                                            <span>{move || t!(i18n, models.bridge_challenge_url_label)}</span>
                                            <code class="text-xs font-mono text-fg-secondary">{verification_url}</code>
                                            <CopyButton text=copy_url />
                                        </div>
                                        <div class="ob-compact-row-meta">
                                            <span>{move || t!(i18n, models.bridge_challenge_code_label)}</span>
                                            <code class="text-sm font-mono font-semibold text-fg">{user_code}</code>
                                            <CopyButton text=copy_code />
                                        </div>
                                    }.into_any()
                                }
                                None => view! {
                                    <span />
                                }.into_any(),
                            }}
                        </div>
                        <div class="ob-compact-row-actions">
                            <Button
                                variant=ButtonVariant::DangerText
                                size=ButtonSize::Small
                                disabled=Signal::derive(move || write_busy.get())
                                on_activate=move |_| cancel_login.run(())
                            >
                                {move || t!(i18n, models.bridge_login_cancel)}
                            </Button>
                        </div>
                    </div>
                }
            })}
        </Show>

        <div class="ob-compact-row">
            <div class="ob-compact-row-main">
                <div class="ob-field">
                    <Label for_id="account-bridge-connector">
                        {move || t!(i18n, models.bridge_connector_label)}
                    </Label>
                    <Select
                        id="account-bridge-connector"
                        value=selected_connector
                        open=connector_open
                        disabled=controls_disabled
                    >
                        <SelectTrigger
                            aria_label=move || t_string!(i18n, models.bridge_connector_label).to_owned()
                            placeholder=move || t_string!(i18n, models.bridge_connector_label).to_owned()
                        />
                        <SelectContent>
                            {AccountBridgeConnector::ALL.into_iter().map(|connector| {
                                let item_id = format!("account-bridge-connector-{}", connector.as_str());
                                let value = connector.as_str();
                                view! {
                                    <SelectItem
                                        id=item_id
                                        value=value
                                        label=move || connector_label(i18n.get_locale(), connector).to_owned()
                                    >
                                        {move || connector_label(i18n.get_locale(), connector)}
                                    </SelectItem>
                                }
                            }).collect_view()}
                        </SelectContent>
                    </Select>
                </div>
                <Field
                    control_id="account-bridge-name"
                    label=move || t_string!(i18n, models.bridge_name_label).to_owned()
                    error=move || t_string!(i18n, models.bridge_name_invalid).to_owned()
                    invalid=name_invalid
                    disabled=controls_disabled
                >
                    <Input
                        value=connect_name
                        input_type=InputType::Text
                        placeholder=move || t_string!(i18n, models.bridge_name_placeholder).to_owned()
                        on_submit=submit_connect
                    />
                </Field>
            </div>
            <div class="ob-compact-row-actions">
                <Button
                    id="account-bridge-connect"
                    variant=ButtonVariant::Primary
                    size=ButtonSize::Small
                    disabled=controls_disabled
                    loading=Signal::derive(move || write_busy.get() && !login_in_progress.get())
                    on_activate=move |_| submit_connect.run(())
                >
                    <IconView icon=Icon::Plus size=IconSize::Inline />
                    {move || t!(i18n, models.bridge_connect)}
                </Button>
            </div>
        </div>

        <Show when=move || reading.get()>
            <p class="ob-loading" role="status">{move || t!(i18n, common.loading)}</p>
        </Show>
        <Show when=move || connections_status.get() == ReadStatus::Failed>
            <Notice tone=NoticeTone::Error>{move || t!(i18n, models.load_failed)}</Notice>
        </Show>

        <Show when=move || connections_status.get() == ReadStatus::Ready || !connections.get().is_empty()>
            <Show when=move || connections.get().is_empty()>
                <PageEmpty>{move || t!(i18n, models.bridge_empty)}</PageEmpty>
            </Show>
            <Show when=move || !connections.get().is_empty()>
                <PageRows>
                    <For
                        each=move || connections.get()
                        key=|row| (
                            row.id.clone(),
                            row.revision,
                            row.state.as_str(),
                            row.enabled,
                            row.needs_login,
                        )
                        children=move |row| {
                            let row_id = row.id.clone();
                            let refresh_id = row.id.clone();
                            let disconnect_id = row.id.clone();
                            let confirm_check_id = row.id.clone();
                            let stored_disconnect_id = StoredValue::new(row.id.clone());
                            let relogin_id = row.id.clone();
                            let row_connector = row.connector;
                            let row_revision = row.revision;
                            let row_state = row.state;
                            let row_enabled = row.enabled;
                            let row_needs_login = row.needs_login;
                            let can_refresh = row_state == AccountBridgeConnectionState::Ready
                                && row_enabled
                                && !row_needs_login;
                            let show_relogin = row_needs_login || row_state != AccountBridgeConnectionState::Ready;
                            view! {
                                <div class="ob-compact-row">
                                    <div class="ob-compact-row-main">
                                        <div class="flex flex-wrap items-center gap-2 min-w-0">
                                            <strong class="text-sm font-semibold text-fg truncate">{row.name}</strong>
                                            <Badge tone=BadgeTone::Neutral>
                                                {move || connector_label(i18n.get_locale(), row_connector)}
                                            </Badge>
                                            {move || {
                                                let (tone, text) = connection_state_badge(i18n.get_locale(), row_state);
                                                view! { <Badge tone=tone>{text}</Badge> }
                                            }}
                                            <Badge tone=if row_enabled { BadgeTone::Success } else { BadgeTone::Neutral }>
                                                {move || if row_enabled {
                                                    t_string!(i18n, models.enabled).to_owned()
                                                } else {
                                                    t_string!(i18n, models.disabled).to_owned()
                                                }}
                                            </Badge>
                                        </div>
                                        <div class="ob-compact-row-meta">
                                            <span class="truncate">{row.account_id}</span>
                                            <span>"·"</span>
                                            <code class="text-xs font-mono text-fg-secondary">{row_id}</code>
                                            <span>"·"</span>
                                            <span>{move || t_string!(i18n, bot_work.pending_model_revision, revision = row_revision).to_owned()}</span>
                                            {row_needs_login.then(|| view! {
                                                <span>"·"</span>
                                                <span>{move || t!(i18n, models.bridge_needs_login)}</span>
                                            })}
                                        </div>
                                        <Show when=move || confirm_disconnect_id.get().as_deref() == Some(confirm_check_id.as_str())>
                                            <p class="text-xs text-fg-muted m-0">{move || t!(i18n, models.bridge_disconnect_help)}</p>
                                        </Show>
                                    </div>
                                    <div class="ob-compact-row-actions">
                                        {can_refresh.then(|| view! {
                                            <Button
                                                variant=ButtonVariant::Chip
                                                size=ButtonSize::Small
                                                disabled=controls_disabled
                                                on_activate=move |_| refresh_catalog.run((refresh_id.clone(), row_revision))
                                            >
                                                <IconView icon=Icon::RefreshCw size=IconSize::Inline />
                                                {move || t!(i18n, models.bridge_refresh_catalog)}
                                            </Button>
                                        })}
                                        {show_relogin.then(|| view! {
                                            <Button
                                                variant=ButtonVariant::Primary
                                                size=ButtonSize::Small
                                                disabled=controls_disabled
                                                on_activate=move |_| start_login.run((
                                                    BeginAccountBridgeLogin {
                                                        connector: row_connector,
                                                        connection_id: Some(relogin_id.clone()),
                                                        name: None,
                                                    },
                                                    Some(ReloginPrior {
                                                        connection_id: relogin_id.clone(),
                                                        revision: row_revision,
                                                    }),
                                                ))
                                            >
                                                {move || t!(i18n, models.bridge_relogin)}
                                            </Button>
                                        })}
                                        <Show
                                            when=move || confirm_disconnect_id.get().as_deref() == Some(disconnect_id.as_str())
                                            fallback=move || view! {
                                                <Button
                                                    variant=ButtonVariant::DangerText
                                                    size=ButtonSize::Small
                                                    disabled=controls_disabled
                                                    on_activate=move |_| confirm_disconnect_id.set(Some(stored_disconnect_id.get_value()))
                                                >
                                                    {move || t!(i18n, models.bridge_disconnect)}
                                                </Button>
                                            }
                                        >
                                            <Button
                                                variant=ButtonVariant::DangerText
                                                size=ButtonSize::Small
                                                disabled=controls_disabled
                                                on_activate=move |_| disconnect_connection.run((stored_disconnect_id.get_value(), row_revision))
                                            >
                                                {move || t!(i18n, models.bridge_disconnect_confirm)}
                                            </Button>
                                            <Button
                                                variant=ButtonVariant::Ghost
                                                size=ButtonSize::Small
                                                disabled=controls_disabled
                                                on_activate=move |_| confirm_disconnect_id.set(None)
                                            >
                                                {move || t!(i18n, common.close)}
                                            </Button>
                                        </Show>
                                    </div>
                                </div>
                            }
                        }
                    />
                </PageRows>
            </Show>
        </Show>

        <Show when=move || catalog_status.get() == ReadStatus::Failed>
            <Notice tone=NoticeTone::Error>{move || t!(i18n, models.bridge_catalog_load_failed)}</Notice>
        </Show>
        <Show when=move || catalog_status.get() == ReadStatus::Ready && (!catalog.get().is_empty() || !connections.get().is_empty())>
            <p class="text-sm font-semibold text-fg m-0">{move || t!(i18n, models.bridge_catalog_title)}</p>
            <Show when=move || catalog.get().is_empty()>
                <PageEmpty>{move || t!(i18n, models.bridge_catalog_empty)}</PageEmpty>
            </Show>
            <Show when=move || !catalog.get().is_empty()>
                <PageRows>
                    <For
                        each=move || catalog.get()
                        key=|entry| (
                            entry.model_id.clone(),
                            entry.connection_revision,
                            entry.catalog_revision,
                            entry.enabled,
                            entry.retired,
                            entry.image_input,
                        )
                        children=move |entry| {
                            let connector = entry.connector;
                            let image_input = entry.image_input;
                            let enabled = entry.enabled;
                            let retired = entry.retired;
                            view! {
                                <div class="ob-compact-row">
                                    <div class="ob-compact-row-main">
                                        <div class="flex flex-wrap items-center gap-2 min-w-0">
                                            <strong class="text-sm font-semibold text-fg truncate">{entry.name}</strong>
                                            <code class="text-xs font-mono text-fg-secondary">{entry.model}</code>
                                            <Badge tone=BadgeTone::Neutral>
                                                {move || connector_label(i18n.get_locale(), connector)}
                                            </Badge>
                                            <Badge tone=BadgeTone::Neutral>{move || t!(i18n, models.unpriced_badge)}</Badge>
                                            <Badge tone=if enabled { BadgeTone::Success } else { BadgeTone::Neutral }>
                                                {move || if retired {
                                                    t_string!(i18n, models.bridge_retired).to_owned()
                                                } else if enabled {
                                                    t_string!(i18n, models.enabled).to_owned()
                                                } else {
                                                    t_string!(i18n, models.disabled).to_owned()
                                                }}
                                            </Badge>
                                        </div>
                                        <div class="ob-compact-row-meta">
                                            <span>{move || connector_label(i18n.get_locale(), connector)}</span>
                                            {move || image_input_label(i18n.get_locale(), image_input).map(|label| view! {
                                                <span>"·"</span>
                                                <span>{label}</span>
                                            })}
                                        </div>
                                    </div>
                                </div>
                            }
                        }
                    />
                </PageRows>
            </Show>
        </Show>
    }
}

#[cfg(test)]
mod tests {
    use openmybot_contracts::model_connections::ModelConnectionSource;
    use time::OffsetDateTime;

    use super::*;

    const ATTEMPT_ID: &str = "01234567-89ab-4def-8123-456789abcdef";
    const CONN_A: &str = "11234567-89ab-4def-8123-456789abcdef";
    const CONN_B: &str = "21234567-89ab-4def-8123-456789abcdef";

    fn attempt_snapshot(
        state: AccountBridgeLoginAttemptState,
        expires_at_secs: i64,
        connection_id: Option<&str>,
        challenge: Option<AccountBridgeLoginChallenge>,
    ) -> AccountBridgeLoginAttempt {
        AccountBridgeLoginAttempt {
            attempt_id: ATTEMPT_ID.to_owned(),
            connector: AccountBridgeConnector::Openai,
            connection_id: connection_id.map(str::to_owned),
            state,
            challenge,
            connection: None,
            created_at: OffsetDateTime::from_unix_timestamp(expires_at_secs - 600)
                .expect("created"),
            expires_at: OffsetDateTime::from_unix_timestamp(expires_at_secs).expect("expires"),
            completed_at: is_terminal_attempt_state(state).then(|| {
                OffsetDateTime::from_unix_timestamp(expires_at_secs - 10).expect("completed")
            }),
        }
    }

    fn connection_row(id: &str, revision: i64) -> AccountBridgeConnection {
        AccountBridgeConnection {
            id: id.to_owned(),
            source: ModelConnectionSource::AccountBridge,
            name: "Personal".to_owned(),
            connector: AccountBridgeConnector::Openai,
            account_id: "acct_123".to_owned(),
            enabled: true,
            revision,
            credential_generation: 1,
            state: AccountBridgeConnectionState::Ready,
            needs_login: false,
            created_at: OffsetDateTime::UNIX_EPOCH,
            updated_at: OffsetDateTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn closed_six_connector_inventory_excludes_google_and_has_bilingual_labels() {
        assert_eq!(AccountBridgeConnector::ALL.len(), 6);
        assert!(AccountBridgeConnector::parse("google").is_none());
        let expected = ["openai", "anthropic", "xai", "qwen", "kimi", "zai"];
        let actual: Vec<&str> = AccountBridgeConnector::ALL
            .into_iter()
            .map(AccountBridgeConnector::as_str)
            .collect();
        assert_eq!(actual, expected);
        for connector in AccountBridgeConnector::ALL {
            assert!(!connector_label(Locale::en, connector).is_empty());
            assert!(!connector_label(Locale::zh_CN, connector).is_empty());
        }
    }

    #[test]
    fn optional_name_parser_trims_allows_blank_and_rejects_oversize_or_control() {
        assert_eq!(
            parse_optional_name(AccountBridgeConnector::Openai, "   "),
            Ok(None)
        );
        assert_eq!(
            parse_optional_name(AccountBridgeConnector::Anthropic, "  Work Claude  "),
            Ok(Some("Work Claude".to_owned()))
        );
        assert!(parse_optional_name(AccountBridgeConnector::Qwen, "bad\nname").is_err());
        let too_long = "a".repeat(101);
        assert!(parse_optional_name(AccountBridgeConnector::Zai, &too_long).is_err());
    }

    #[test]
    fn polling_state_machine_continues_only_while_pending_and_stops_at_terminal_or_grace_deadline()
    {
        let expires_secs = 1_700_000_000_i64;
        let before_deadline_ms = (expires_secs as f64) * 1000.0;
        let past_grace_ms = (expires_secs as f64) * 1000.0 + LOGIN_EXPIRY_GRACE_MS;

        let pending_browser = attempt_snapshot(
            AccountBridgeLoginAttemptState::Pending,
            expires_secs,
            None,
            Some(AccountBridgeLoginChallenge::Browser),
        );
        assert!(pending_browser.is_valid());
        assert_eq!(
            poll_step_decision(&pending_browser, before_deadline_ms, false),
            PollDecision::ScheduleNext(LOGIN_POLL_INTERVAL_MS)
        );
        assert_eq!(
            poll_step_decision(&pending_browser, past_grace_ms, false),
            PollDecision::FinalPoll
        );
        assert_eq!(
            poll_step_decision(&pending_browser, past_grace_ms, true),
            PollDecision::StopTimedOut
        );

        let pending_device = attempt_snapshot(
            AccountBridgeLoginAttemptState::Pending,
            expires_secs,
            None,
            Some(AccountBridgeLoginChallenge::DeviceCode {
                verification_url: "https://auth.example.com/device".to_owned(),
                user_code: "ABCD-1234".to_owned(),
            }),
        );
        assert!(pending_device.is_valid());
        assert_eq!(
            poll_step_decision(&pending_device, before_deadline_ms, false),
            PollDecision::ScheduleNext(LOGIN_POLL_INTERVAL_MS)
        );

        for (terminal, conn) in [
            (AccountBridgeLoginAttemptState::Completed, Some(CONN_A)),
            (AccountBridgeLoginAttemptState::Cancelled, None),
            (AccountBridgeLoginAttemptState::Expired, None),
            (AccountBridgeLoginAttemptState::Failed, None),
        ] {
            let snap = attempt_snapshot(terminal, expires_secs, conn, None);
            assert!(snap.is_valid());
            assert_eq!(
                poll_step_decision(&snap, before_deadline_ms, false),
                PollDecision::Stop(terminal)
            );
        }
    }

    #[test]
    fn relogin_repick_triggers_when_connection_id_or_revision_changes() {
        let prior = ReloginPrior {
            connection_id: CONN_A.to_owned(),
            revision: 3,
        };
        let unchanged = vec![connection_row(CONN_A, 3)];
        let revised = vec![connection_row(CONN_A, 4)];
        let replaced = vec![connection_row(CONN_B, 1)];

        assert!(!relogin_requires_repick(None, &unchanged, CONN_A));
        assert!(!relogin_requires_repick(Some(&prior), &unchanged, CONN_A));
        assert!(relogin_requires_repick(Some(&prior), &revised, CONN_A));
        assert!(relogin_requires_repick(Some(&prior), &replaced, CONN_B));
    }

    #[test]
    fn disconnect_receipt_distinguishes_local_removal_from_all_four_remote_revocation_states() {
        let cases = [
            (
                AccountBridgeRemoteRevocation::Revoked,
                NoticeTone::Status,
                "Vendor revocation succeeded",
                "远端撤销成功",
            ),
            (
                AccountBridgeRemoteRevocation::NotSupported,
                NoticeTone::Status,
                "does not support remote revocation",
                "不支持远端撤销",
            ),
            (
                AccountBridgeRemoteRevocation::Failed,
                NoticeTone::Caution,
                "Remote revocation at the provider failed",
                "远端撤销失败",
            ),
            (
                AccountBridgeRemoteRevocation::NotAttempted,
                NoticeTone::Status,
                "Remote revocation was not attempted",
                "未向厂商发起远端撤销",
            ),
        ];

        for (revocation, expected_tone, en_marker, zh_marker) in cases {
            let fb = disconnect_receipt_feedback(revocation);
            assert_eq!(feedback_tone(&fb), expected_tone, "{revocation:?}");
            let en = feedback_text(Locale::en, &fb);
            let zh = feedback_text(Locale::zh_CN, &fb);
            assert!(en.contains("Disconnected locally"), "{en}");
            assert!(en.contains(en_marker), "{en}");
            assert!(zh.contains("已在本地断开连接"), "{zh}");
            assert!(zh.contains(zh_marker), "{zh}");
        }
    }

    #[test]
    fn write_errors_and_catalog_refresh_receipt_map_without_replay() {
        assert_eq!(
            write_error_feedback(ApiError::ReconciliationRequired),
            BridgeFeedback::WriteReconcileRequired
        );
        assert_eq!(
            write_error_feedback(ApiError::Forbidden),
            BridgeFeedback::WriteFreshAuthRequired
        );
        assert_eq!(
            write_error_feedback(ApiError::Unauthorized),
            BridgeFeedback::WriteFreshAuthRequired
        );
        assert_eq!(
            write_error_feedback(ApiError::LocalConfirmationRequired),
            BridgeFeedback::WriteFreshAuthRequired
        );
        assert_eq!(
            post_login_refresh_feedback(Err(ApiError::LocalConfirmationRequired)),
            BridgeFeedback::LoginCompletedNeedsRefreshConfirmation
        );
        assert_eq!(
            feedback_tone(&BridgeFeedback::LoginCompletedNeedsRefreshConfirmation),
            NoticeTone::Status
        );
        assert!(should_clear_active_attempt_on_cancel(&Err(
            ApiError::NotFound
        )));
        assert!(!should_clear_active_attempt_on_cancel(&Err(
            ApiError::LocalConfirmationRequired
        )));
        assert!(!should_clear_active_attempt_on_cancel(&Err(
            ApiError::Network
        )));
        assert_eq!(
            write_error_feedback(ApiError::Conflict),
            BridgeFeedback::WriteConflict
        );
        assert_eq!(
            write_error_feedback(ApiError::BadRequest),
            BridgeFeedback::WriteFailed
        );

        for (state, expected_tone) in [
            (AccountBridgeLoginAttemptState::Pending, NoticeTone::Status),
            (
                AccountBridgeLoginAttemptState::Completed,
                NoticeTone::Status,
            ),
            (
                AccountBridgeLoginAttemptState::Cancelled,
                NoticeTone::Status,
            ),
            (AccountBridgeLoginAttemptState::Expired, NoticeTone::Caution),
            (AccountBridgeLoginAttemptState::Failed, NoticeTone::Error),
        ] {
            let fb = BridgeFeedback::LoginState(state);
            assert_eq!(feedback_tone(&fb), expected_tone, "{state:?}");
            for locale in [Locale::en, Locale::zh_CN, Locale::ja, Locale::ko] {
                assert!(!feedback_text(locale, &fb).is_empty());
            }
        }

        let refreshed = BridgeFeedback::CatalogRefreshed(AccountBridgeModelCatalogRefresh {
            connection_id: CONN_A.to_owned(),
            connection_revision: 5,
            active_count: 6,
            retired_count: 1,
            refreshed_at: OffsetDateTime::UNIX_EPOCH,
        });
        assert_eq!(feedback_tone(&refreshed), NoticeTone::Status);
        assert!(feedback_text(Locale::en, &refreshed).contains("6 active, 1 retired"));
        assert!(feedback_text(Locale::zh_CN, &refreshed).contains("6 个可用，1 个已下线"));
        assert!(feedback_text(Locale::ja, &refreshed).contains('6'));
        assert!(feedback_text(Locale::ko, &refreshed).contains('6'));
    }
}
