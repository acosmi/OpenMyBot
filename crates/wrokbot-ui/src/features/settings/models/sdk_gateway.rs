//! SDK gateway login, connection lifecycle, catalog refresh, and persisted model catalog display
//! inside `/settings/models` (`spec revision R489`, `spec revision R490`).

#![cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, unused_variables)
)]

use leptos::prelude::*;
use openmybot_contracts::runtime_capabilities::RuntimeCapabilityId;
use openmybot_contracts::sdk_gateway_login::{
    BeginSdkGatewayLogin, SdkGatewayConnectionState, SdkGatewayConnectionSummary, SdkGatewayLogin,
    SdkGatewayLoginState, SdkGatewayVendorRevocation,
};
use openmybot_contracts::sdk_gateway_model_catalog::{
    SdkGatewayModelCatalogEntry, SdkGatewayModelCatalogRefresh, SdkGatewayModelProtocol,
};

#[cfg(any(target_arch = "wasm32", test))]
use crate::api::ApiError;
#[cfg(target_arch = "wasm32")]
use crate::api::{
    begin_sdk_gateway_login, cancel_sdk_gateway_login, disconnect_sdk_gateway_connection,
    get_sdk_gateway_login, list_all_sdk_gateway_model_catalog, list_sdk_gateway_connections,
    refresh_sdk_gateway_model_catalog,
};
use crate::features::bot_threads::model::image_input_label;
use crate::features::layout::{PageActions, PageEmpty, PageRows};
use crate::i18n::{Locale, t, t_string, td_string, use_i18n};
use crate::icons::Icon;
#[cfg(target_arch = "wasm32")]
use crate::primitives::timing::schedule_timeout;
use crate::primitives::{
    Badge, BadgeTone, Button, ButtonSize, ButtonVariant, Field, IconSize, IconView, Input,
    InputType, Notice, NoticePresentation, NoticeTone,
};
use crate::runtime_capabilities::{
    RuntimeCapabilitiesDirectory, SourceSurfacePolicy, capability_reason_text,
    source_surface_policy,
};

/// Post-response serial polling delay in milliseconds during an active host-memory login task.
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

/// Snapshot captured before initiating a re-login on an existing SDK gateway row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReloginPrior {
    pub(crate) connection_id: String,
    pub(crate) revision: i64,
}

/// Pure decision produced after inspecting one polled `SdkGatewayLogin` snapshot.
#[cfg(any(target_arch = "wasm32", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PollDecision {
    /// Wait `LOGIN_POLL_INTERVAL_MS` after the response and poll again.
    ScheduleNext(i32),
    /// Past `expires_at + 5s`; issue one final converging poll immediately.
    FinalPoll,
    /// Past `expires_at + 5s` and final poll was already executed; stop polling.
    StopTimedOut,
    /// Login reached one of the six terminal states; stop polling immediately.
    Stop(SdkGatewayLoginState),
}

/// Evaluate the next action for the on-demand login polling loop.
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn poll_step_decision(
    login: &SdkGatewayLogin,
    now_ms: f64,
    final_poll_done: bool,
) -> PollDecision {
    if login.state.is_terminal() {
        return PollDecision::Stop(login.state);
    }
    let expires_ms = login.expires_at.unix_timestamp_nanos() as f64 / 1_000_000.0;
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

/// Determine whether a completed re-login replaced `connection_id` or advanced `revision`, which
/// requires prompting the user to re-select their model in the conversation composer.
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn relogin_requires_repick(
    prior: Option<&ReloginPrior>,
    refreshed_connections: &[SdkGatewayConnectionSummary],
    enrolled_connection_id: &str,
) -> bool {
    let Some(prior) = prior else {
        return false;
    };
    if !prior
        .connection_id
        .eq_ignore_ascii_case(enrolled_connection_id)
    {
        return true;
    }
    refreshed_connections
        .iter()
        .find(|row| {
            row.connection_id
                .eq_ignore_ascii_case(enrolled_connection_id)
        })
        .is_none_or(|row| row.revision != prior.revision)
}

/// Closed feedback shown after a write action (`begin`, `cancel`, `refresh`, `disconnect`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum GatewayFeedback {
    /// Explicit notice from a login lifecycle state transition.
    LoginState(SdkGatewayLoginState),
    /// Local disconnect succeeded with explicit vendor-revocation disposition.
    Disconnected(SdkGatewayVendorRevocation),
    /// Catalog refresh succeeded with server-reported counts.
    CatalogRefreshed(SdkGatewayModelCatalogRefresh),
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
pub(crate) const fn write_error_feedback(error: ApiError) -> GatewayFeedback {
    match error {
        ApiError::ReconciliationRequired => GatewayFeedback::WriteReconcileRequired,
        ApiError::Forbidden | ApiError::Unauthorized | ApiError::LocalConfirmationRequired => {
            GatewayFeedback::WriteFreshAuthRequired
        }
        ApiError::Conflict | ApiError::NotFound => GatewayFeedback::WriteConflict,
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
        | ApiError::BadRequest => GatewayFeedback::WriteFailed,
    }
}

/// Only clear an in-flight login when the host confirmed cancellation or reported `404`.
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn should_clear_active_login_on_cancel(
    result: &Result<SdkGatewayLogin, ApiError>,
) -> bool {
    matches!(result, Ok(_) | Err(ApiError::NotFound))
}

/// Map one disconnect confirmation to closed UI feedback.
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) const fn disconnect_receipt_feedback(
    vendor_revocation: SdkGatewayVendorRevocation,
) -> GatewayFeedback {
    GatewayFeedback::Disconnected(vendor_revocation)
}

fn feedback_tone(feedback: &GatewayFeedback) -> NoticeTone {
    match feedback {
        GatewayFeedback::LoginState(
            SdkGatewayLoginState::Starting
            | SdkGatewayLoginState::Waiting
            | SdkGatewayLoginState::Completing
            | SdkGatewayLoginState::Enrolled
            | SdkGatewayLoginState::Cancelled,
        )
        | GatewayFeedback::Disconnected(SdkGatewayVendorRevocation::NotAttempted)
        | GatewayFeedback::CatalogRefreshed(_) => NoticeTone::Status,
        GatewayFeedback::LoginState(
            SdkGatewayLoginState::Expired | SdkGatewayLoginState::Denied,
        ) => NoticeTone::Caution,
        GatewayFeedback::LoginState(
            SdkGatewayLoginState::Unknown | SdkGatewayLoginState::Failed,
        )
        | GatewayFeedback::WriteReconcileRequired
        | GatewayFeedback::WriteFreshAuthRequired
        | GatewayFeedback::WriteConflict
        | GatewayFeedback::WriteFailed => NoticeTone::Error,
    }
}

fn feedback_text(locale: Locale, feedback: &GatewayFeedback) -> String {
    match feedback {
        GatewayFeedback::LoginState(state) => match state {
            SdkGatewayLoginState::Starting => td_string!(locale, models.gateway_login_starting),
            SdkGatewayLoginState::Waiting => td_string!(locale, models.gateway_login_waiting),
            SdkGatewayLoginState::Completing => td_string!(locale, models.gateway_login_completing),
            SdkGatewayLoginState::Enrolled => td_string!(locale, models.gateway_login_enrolled),
            SdkGatewayLoginState::Cancelled => td_string!(locale, models.gateway_login_cancelled),
            SdkGatewayLoginState::Expired => td_string!(locale, models.gateway_login_expired),
            SdkGatewayLoginState::Denied => td_string!(locale, models.gateway_login_denied),
            SdkGatewayLoginState::Unknown => td_string!(locale, models.gateway_login_unknown),
            SdkGatewayLoginState::Failed => td_string!(locale, models.gateway_login_failed),
        }
        .to_owned(),
        GatewayFeedback::Disconnected(SdkGatewayVendorRevocation::NotAttempted) => {
            td_string!(locale, models.gateway_disconnected_local).to_owned()
        }
        GatewayFeedback::CatalogRefreshed(receipt) => td_string!(
            locale,
            models.gateway_catalog_refreshed,
            total = receipt.total,
            added = receipt.added,
            changed = receipt.changed,
            retired = receipt.retired
        )
        .to_owned(),
        GatewayFeedback::WriteReconcileRequired => {
            td_string!(locale, models.gateway_write_reconcile).to_owned()
        }
        GatewayFeedback::WriteFreshAuthRequired => {
            td_string!(locale, models.gateway_write_forbidden).to_owned()
        }
        GatewayFeedback::WriteConflict => td_string!(locale, models.conflict).to_owned(),
        GatewayFeedback::WriteFailed => td_string!(locale, models.gateway_write_failed).to_owned(),
    }
}

fn connection_state_badge(
    locale: Locale,
    state: SdkGatewayConnectionState,
) -> (BadgeTone, &'static str) {
    match state {
        SdkGatewayConnectionState::Ready => (
            BadgeTone::Success,
            td_string!(locale, models.gateway_state_ready),
        ),
        SdkGatewayConnectionState::Missing => (
            BadgeTone::Neutral,
            td_string!(locale, models.gateway_state_missing),
        ),
        SdkGatewayConnectionState::RotationPending => (
            BadgeTone::Info,
            td_string!(locale, models.gateway_state_rotation_pending),
        ),
        SdkGatewayConnectionState::AuthRequired => (
            BadgeTone::Caution,
            td_string!(locale, models.gateway_state_auth_required),
        ),
    }
}

fn protocol_label(locale: Locale, protocol: SdkGatewayModelProtocol) -> &'static str {
    match protocol {
        SdkGatewayModelProtocol::OpenaiChatCompletions => {
            td_string!(locale, models.gateway_protocol_openai)
        }
        SdkGatewayModelProtocol::AnthropicMessages => {
            td_string!(locale, models.gateway_protocol_anthropic)
        }
    }
}

/// SDK gateway management section mounted inside `/settings/models`.
#[component]
pub(super) fn SdkGatewaySection() -> impl IntoView {
    let i18n = use_i18n();
    let caps = expect_context::<RuntimeCapabilitiesDirectory>();
    if caps.status.get_untracked() == crate::runtime_capabilities::RuntimeCapabilitiesStatus::Idle {
        caps.reload();
    }
    let policy = Signal::derive(move || {
        source_surface_policy(
            caps.status.get(),
            caps.entry(RuntimeCapabilityId::ModelSdkGateway),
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
                <SdkGatewayInteractive policy/>
            }.into_any(),
        }}
    }
}

#[component]
fn SdkGatewayInteractive(policy: Signal<SourceSurfacePolicy>) -> impl IntoView {
    let i18n = use_i18n();
    let caps = expect_context::<RuntimeCapabilitiesDirectory>();
    #[cfg(target_arch = "wasm32")]
    let local_confirmation = use_context::<crate::local_confirmation::LocalConfirmationControl>();

    let connections = RwSignal::new(Vec::<SdkGatewayConnectionSummary>::new());
    let connections_truncated = RwSignal::new(false);
    let connections_status = RwSignal::new(ReadStatus::Idle);
    let catalog = RwSignal::new(Vec::<SdkGatewayModelCatalogEntry>::new());
    let catalog_status = RwSignal::new(ReadStatus::Idle);
    let read_epoch = RwSignal::new(0_u64);

    let connect_name = RwSignal::new(String::new());
    let name_invalid = RwSignal::new(false);
    let write_busy = RwSignal::new(false);
    let active_login = RwSignal::new(None::<SdkGatewayLogin>);
    let relogin_prior = RwSignal::new(None::<ReloginPrior>);
    let repick_notice = RwSignal::new(false);
    let feedback = RwSignal::new(None::<GatewayFeedback>);
    let confirm_disconnect_id = RwSignal::new(None::<String>);
    let poll_epoch = RwSignal::new(0_u64);

    // Leaving `/settings/models` or unmounting immediately cancels any in-flight poll timer.
    on_cleanup(move || {
        poll_epoch.try_update(|epoch| *epoch = epoch.saturating_add(1));
    });

    let reload_all = UnsyncCallback::new(move |()| {
        let epoch = read_epoch.get_untracked().saturating_add(1);
        read_epoch.set(epoch);
        connections_status.set(ReadStatus::Loading);
        catalog_status.set(ReadStatus::Loading);
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let conn_result = list_sdk_gateway_connections().await;
            let cat_result = list_all_sdk_gateway_model_catalog().await;
            if read_epoch.try_get_untracked() != Some(epoch) {
                return;
            }
            let loaded_connections = match conn_result {
                Ok(list) => {
                    connections_truncated.set(list.truncated);
                    connections.set(list.connections.clone());
                    connections_status.set(ReadStatus::Ready);
                    Some(list.connections)
                }
                Err(_) => {
                    connections_status.set(ReadStatus::Failed);
                    None
                }
            };
            let loaded_catalog = match cat_result {
                Ok(entries) => {
                    catalog.set(entries.clone());
                    catalog_status.set(ReadStatus::Ready);
                    Some(entries)
                }
                Err(_) => {
                    catalog_status.set(ReadStatus::Failed);
                    None
                }
            };
            // Guarded one-shot auto-refresh (G4): if ProviderUnproven OR a ready connection has 0
            // active persisted catalog rows, trigger at most one refresh per (id, revision).
            if let Some(conns) = loaded_connections {
                let unproven = matches!(
                    policy.get_untracked(),
                    SourceSurfacePolicy::Interactive {
                        provider_unproven: true,
                        ..
                    }
                );
                let missing_catalog_conns: Vec<SdkGatewayConnectionSummary> = conns
                    .iter()
                    .filter(|conn| {
                        unproven
                            || loaded_catalog.as_ref().is_some_and(|entries| {
                                !entries.iter().any(|entry| {
                                    entry.enabled
                                        && entry
                                            .connection_id
                                            .eq_ignore_ascii_case(&conn.connection_id)
                                })
                            })
                    })
                    .cloned()
                    .collect();
                if !missing_catalog_conns.is_empty() {
                    caps.maybe_auto_refresh_sdk_gateway_connections(&missing_catalog_conns);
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
    let finalize_enrolled = UnsyncCallback::new(move |enrolled_id: String| {
        let prior = relogin_prior.get_untracked();
        relogin_prior.set(None);
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            if let Ok(list) = list_sdk_gateway_connections().await {
                if relogin_requires_repick(prior.as_ref(), &list.connections, &enrolled_id) {
                    repick_notice.set(true);
                }
                if let Some(conn) = list.connections.iter().find(|row| {
                    row.connection_id.eq_ignore_ascii_case(&enrolled_id)
                        && row.state == SdkGatewayConnectionState::Ready
                        && row.enabled
                        && !row.needs_login
                }) {
                    match refresh_sdk_gateway_model_catalog(&conn.connection_id, conn.revision)
                        .await
                    {
                        Ok(receipt) => {
                            feedback.set(Some(GatewayFeedback::CatalogRefreshed(receipt)));
                        }
                        Err(error) => {
                            feedback.set(Some(write_error_feedback(error)));
                        }
                    }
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
        login_id: String,
        expected_epoch: u64,
        poll_epoch: RwSignal<u64>,
        active_login: RwSignal<Option<SdkGatewayLogin>>,
        relogin_prior: RwSignal<Option<ReloginPrior>>,
        feedback: RwSignal<Option<GatewayFeedback>>,
        caps: RuntimeCapabilitiesDirectory,
        reload_all: UnsyncCallback<()>,
        finalize_enrolled: UnsyncCallback<String>,
    ) {
        schedule_timeout(LOGIN_POLL_INTERVAL_MS, move || {
            spawn_poll_step(
                login_id,
                expected_epoch,
                false,
                poll_epoch,
                active_login,
                relogin_prior,
                feedback,
                caps,
                reload_all,
                finalize_enrolled,
            );
        });
    }

    #[cfg(target_arch = "wasm32")]
    fn spawn_poll_step(
        login_id: String,
        expected_epoch: u64,
        final_poll_done: bool,
        poll_epoch: RwSignal<u64>,
        active_login: RwSignal<Option<SdkGatewayLogin>>,
        relogin_prior: RwSignal<Option<ReloginPrior>>,
        feedback: RwSignal<Option<GatewayFeedback>>,
        caps: RuntimeCapabilitiesDirectory,
        reload_all: UnsyncCallback<()>,
        finalize_enrolled: UnsyncCallback<String>,
    ) {
        if poll_epoch.try_get_untracked() != Some(expected_epoch) {
            return;
        }
        leptos::task::spawn_local(async move {
            let result = get_sdk_gateway_login(&login_id).await;
            if poll_epoch.try_get_untracked() != Some(expected_epoch) {
                return;
            }
            match result {
                Ok(snapshot) => {
                    let now_ms = js_sys::Date::now();
                    match poll_step_decision(&snapshot, now_ms, final_poll_done) {
                        PollDecision::ScheduleNext(delay_ms) => {
                            active_login.set(Some(snapshot.clone()));
                            feedback.set(Some(GatewayFeedback::LoginState(snapshot.state)));
                            schedule_timeout(delay_ms, move || {
                                spawn_poll_step(
                                    login_id,
                                    expected_epoch,
                                    false,
                                    poll_epoch,
                                    active_login,
                                    relogin_prior,
                                    feedback,
                                    caps,
                                    reload_all,
                                    finalize_enrolled,
                                );
                            });
                        }
                        PollDecision::FinalPoll => {
                            active_login.set(Some(snapshot));
                            spawn_poll_step(
                                login_id,
                                expected_epoch,
                                true,
                                poll_epoch,
                                active_login,
                                relogin_prior,
                                feedback,
                                caps,
                                reload_all,
                                finalize_enrolled,
                            );
                        }
                        PollDecision::StopTimedOut => {
                            active_login.set(None);
                            relogin_prior.set(None);
                            feedback.set(Some(GatewayFeedback::LoginState(
                                SdkGatewayLoginState::Expired,
                            )));
                            caps.reload();
                            reload_all.run(());
                        }
                        PollDecision::Stop(terminal) => {
                            active_login.set(None);
                            feedback.set(Some(GatewayFeedback::LoginState(terminal)));
                            match terminal {
                                SdkGatewayLoginState::Enrolled => {
                                    if let Some(conn_id) = snapshot.connection_id {
                                        finalize_enrolled.run(conn_id);
                                    } else {
                                        relogin_prior.set(None);
                                        caps.bump_v2_catalog();
                                        caps.reload();
                                        reload_all.run(());
                                    }
                                }
                                SdkGatewayLoginState::Unknown => {
                                    // Never auto-retry Unknown; immediately reload authoritative state.
                                    relogin_prior.set(None);
                                    caps.reload();
                                    reload_all.run(());
                                }
                                SdkGatewayLoginState::Cancelled
                                | SdkGatewayLoginState::Expired
                                | SdkGatewayLoginState::Denied
                                | SdkGatewayLoginState::Failed
                                | SdkGatewayLoginState::Starting
                                | SdkGatewayLoginState::Waiting
                                | SdkGatewayLoginState::Completing => {
                                    relogin_prior.set(None);
                                    caps.reload();
                                    reload_all.run(());
                                }
                            }
                        }
                    }
                }
                Err(ApiError::Unauthorized | ApiError::NotFound) => {
                    active_login.set(None);
                    relogin_prior.set(None);
                    feedback.set(Some(GatewayFeedback::WriteFailed));
                    caps.reload();
                    reload_all.run(());
                }
                Err(_) => {
                    active_login.set(None);
                    relogin_prior.set(None);
                    feedback.set(Some(GatewayFeedback::WriteFailed));
                    caps.reload();
                    reload_all.run(());
                }
            }
        });
    }

    let start_login =
        UnsyncCallback::new(move |(raw_name, prior): (String, Option<ReloginPrior>)| {
            if write_busy.get_untracked() || active_login.get_untracked().is_some() {
                return;
            }
            let candidate = BeginSdkGatewayLogin { name: raw_name };
            let Some(trimmed) = candidate.trimmed_name().map(str::to_owned) else {
                name_invalid.set(true);
                return;
            };
            name_invalid.set(false);
            repick_notice.set(false);
            confirm_disconnect_id.set(None);
            write_busy.set(true);
            relogin_prior.set(prior);
            feedback.set(None);
            #[cfg(target_arch = "wasm32")]
            leptos::task::spawn_local_scoped_with_cancellation(async move {
                let result = begin_sdk_gateway_login(&trimmed).await;
                write_busy.set(false);
                match result {
                    Ok(login) => {
                        connect_name.set(String::new());
                        let next_epoch = poll_epoch.get_untracked().saturating_add(1);
                        poll_epoch.set(next_epoch);
                        let login_id = login.login_id.clone();
                        if login.state.is_terminal() {
                            active_login.set(None);
                            feedback.set(Some(GatewayFeedback::LoginState(login.state)));
                            if login.state == SdkGatewayLoginState::Enrolled
                                && let Some(conn_id) = login.connection_id
                            {
                                finalize_enrolled.run(conn_id);
                            } else {
                                relogin_prior.set(None);
                                caps.reload();
                                reload_all.run(());
                            }
                        } else {
                            active_login.set(Some(login.clone()));
                            feedback.set(Some(GatewayFeedback::LoginState(login.state)));
                            schedule_poll(
                                login_id,
                                next_epoch,
                                poll_epoch,
                                active_login,
                                relogin_prior,
                                feedback,
                                caps,
                                reload_all,
                                finalize_enrolled,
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
                let _ = trimmed;
                write_busy.set(false);
                relogin_prior.set(None);
                feedback.set(Some(GatewayFeedback::WriteFailed));
            }
        });

    let cancel_login = UnsyncCallback::new(move |()| {
        let Some(current) = active_login.get_untracked() else {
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
            let result = cancel_sdk_gateway_login(&current.login_id).await;
            write_busy.set(false);
            if should_clear_active_login_on_cancel(&result) {
                active_login.set(None);
                relogin_prior.set(None);
            }
            match result {
                Ok(login) => {
                    feedback.set(Some(GatewayFeedback::LoginState(login.state)));
                    if login.state == SdkGatewayLoginState::Enrolled
                        && let Some(conn_id) = login.connection_id
                    {
                        finalize_enrolled.run(conn_id);
                        return;
                    }
                }
                Err(error) => {
                    crate::local_confirmation::prompt_if_required(local_confirmation, error);
                    feedback.set(Some(write_error_feedback(error)));
                    if error != ApiError::NotFound && !current.state.is_terminal() {
                        schedule_poll(
                            current.login_id,
                            cancel_epoch,
                            poll_epoch,
                            active_login,
                            relogin_prior,
                            feedback,
                            caps,
                            reload_all,
                            finalize_enrolled,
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
            active_login.set(None);
            relogin_prior.set(None);
            feedback.set(Some(GatewayFeedback::WriteFailed));
        }
    });

    let refresh_catalog = UnsyncCallback::new(move |(connection_id, revision): (String, i64)| {
        if write_busy.get_untracked() || active_login.get_untracked().is_some() {
            return;
        }
        write_busy.set(true);
        feedback.set(None);
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let result = refresh_sdk_gateway_model_catalog(&connection_id, revision).await;
            write_busy.set(false);
            match result {
                Ok(receipt) => {
                    feedback.set(Some(GatewayFeedback::CatalogRefreshed(receipt)));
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
            feedback.set(Some(GatewayFeedback::WriteFailed));
        }
    });

    let disconnect_connection =
        UnsyncCallback::new(move |(connection_id, revision): (String, i64)| {
            if write_busy.get_untracked() || active_login.get_untracked().is_some() {
                return;
            }
            write_busy.set(true);
            confirm_disconnect_id.set(None);
            feedback.set(None);
            #[cfg(target_arch = "wasm32")]
            leptos::task::spawn_local_scoped_with_cancellation(async move {
                let result = disconnect_sdk_gateway_connection(&connection_id, revision).await;
                write_busy.set(false);
                match result {
                    Ok(disconnected) => {
                        feedback.set(Some(disconnect_receipt_feedback(
                            disconnected.vendor_revocation,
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
                feedback.set(Some(GatewayFeedback::WriteFailed));
            }
        });

    let login_in_progress = Signal::derive(move || active_login.get().is_some());
    let controls_disabled = Signal::derive(move || write_busy.get() || login_in_progress.get());
    let reading = Signal::derive(move || {
        matches!(
            connections_status.get(),
            ReadStatus::Idle | ReadStatus::Loading
        ) || matches!(catalog_status.get(), ReadStatus::Idle | ReadStatus::Loading)
    });
    let submit_connect = UnsyncCallback::new(move |()| {
        start_login.run((connect_name.get_untracked(), None));
    });

    view! {
        <PageActions>
            <p class="text-sm text-fg-muted m-0">{move || t!(i18n, models.gateway_description)}</p>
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
                {move || t!(i18n, models.gateway_provider_unproven_note)}
            </Notice>
        </Show>
        <Show when=move || matches!(policy.get(), SourceSurfacePolicy::Interactive { provider_expired: true, .. })>
            <Notice tone=NoticeTone::Caution presentation=NoticePresentation::Inline>
                {move || t!(i18n, models.gateway_provider_expired_note)}
            </Notice>
        </Show>
        <Show when=move || repick_notice.get()>
            <Notice tone=NoticeTone::Caution presentation=NoticePresentation::Inline>
                {move || t!(i18n, models.gateway_relogin_repick)}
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
            <div class="ob-compact-row" role="status">
                <div class="ob-compact-row-main">
                    <span class="text-sm text-fg">
                        {move || active_login.get().map(|login| {
                            feedback_text(i18n.get_locale(), &GatewayFeedback::LoginState(login.state))
                        })}
                    </span>
                </div>
                <div class="ob-compact-row-actions">
                    <Button
                        variant=ButtonVariant::DangerText
                        size=ButtonSize::Small
                        disabled=Signal::derive(move || write_busy.get())
                        on_activate=move |_| cancel_login.run(())
                    >
                        {move || t!(i18n, models.gateway_login_cancel)}
                    </Button>
                </div>
            </div>
        </Show>

        <div class="ob-compact-row">
            <div class="ob-compact-row-main">
                <Field
                    control_id="sdk-gateway-name"
                    label=move || t_string!(i18n, models.gateway_name_label).to_owned()
                    error=move || t_string!(i18n, models.gateway_name_invalid).to_owned()
                    invalid=name_invalid
                    disabled=controls_disabled
                >
                    <Input
                        value=connect_name
                        input_type=InputType::Text
                        placeholder=move || t_string!(i18n, models.gateway_name_placeholder).to_owned()
                        on_submit=submit_connect
                    />
                </Field>
            </div>
            <div class="ob-compact-row-actions">
                <Button
                    id="sdk-gateway-connect"
                    variant=ButtonVariant::Primary
                    size=ButtonSize::Small
                    disabled=controls_disabled
                    loading=Signal::derive(move || write_busy.get() && !login_in_progress.get())
                    on_activate=move |_| submit_connect.run(())
                >
                    <IconView icon=Icon::Plus size=IconSize::Inline />
                    {move || t!(i18n, models.gateway_connect)}
                </Button>
            </div>
        </div>

        <Show when=move || connections_truncated.get()>
            <Notice tone=NoticeTone::Caution presentation=NoticePresentation::Inline>
                {move || t!(i18n, models.gateway_truncated)}
            </Notice>
        </Show>

        <Show when=move || reading.get()>
            <p class="ob-loading" role="status">{move || t!(i18n, common.loading)}</p>
        </Show>
        <Show when=move || connections_status.get() == ReadStatus::Failed>
            <Notice tone=NoticeTone::Error>{move || t!(i18n, models.load_failed)}</Notice>
        </Show>

        <Show when=move || connections_status.get() == ReadStatus::Ready || !connections.get().is_empty()>
            <Show when=move || connections.get().is_empty()>
                <PageEmpty>{move || t!(i18n, models.gateway_empty)}</PageEmpty>
            </Show>
            <Show when=move || !connections.get().is_empty()>
                <PageRows>
                    <For
                        each=move || connections.get()
                        key=|row| (row.connection_id.clone(), row.revision, row.state.as_str(), row.enabled, row.needs_login)
                        children=move |row| {
                            let row_id = row.connection_id.clone();
                            let refresh_id = row.connection_id.clone();
                            let disconnect_id = row.connection_id.clone();
                            let confirm_check_id = row.connection_id.clone();
                            let stored_disconnect_id = StoredValue::new(row.connection_id.clone());
                            let relogin_name = row.name.clone();
                            let relogin_id = row.connection_id.clone();
                            let row_revision = row.revision;
                            let row_state = row.state;
                            let row_enabled = row.enabled;
                            let row_needs_login = row.needs_login;
                            let can_refresh = row_state == SdkGatewayConnectionState::Ready
                                && row_enabled
                                && !row_needs_login;
                            let show_relogin = row_needs_login || row_state != SdkGatewayConnectionState::Ready;
                            view! {
                                <div class="ob-compact-row">
                                    <div class="ob-compact-row-main">
                                        <div class="flex flex-wrap items-center gap-2 min-w-0">
                                            <strong class="text-sm font-semibold text-fg truncate">{row.name}</strong>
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
                                            <code class="text-xs font-mono text-fg-secondary">{row_id}</code>
                                            <span>"·"</span>
                                            <span>{move || t_string!(i18n, bot_work.pending_model_revision, revision = row_revision).to_owned()}</span>
                                            {row_needs_login.then(|| view! {
                                                <span>"·"</span>
                                                <span>{move || t!(i18n, models.gateway_needs_login)}</span>
                                            })}
                                        </div>
                                        <Show when=move || confirm_disconnect_id.get().as_deref() == Some(confirm_check_id.as_str())>
                                            <p class="text-xs text-fg-muted m-0">{move || t!(i18n, models.gateway_disconnect_help)}</p>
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
                                                {move || t!(i18n, models.gateway_refresh_catalog)}
                                            </Button>
                                        })}
                                        {show_relogin.then(|| view! {
                                            <Button
                                                variant=ButtonVariant::Primary
                                                size=ButtonSize::Small
                                                disabled=controls_disabled
                                                on_activate=move |_| start_login.run((
                                                    relogin_name.clone(),
                                                    Some(ReloginPrior {
                                                        connection_id: relogin_id.clone(),
                                                        revision: row_revision,
                                                    }),
                                                ))
                                            >
                                                {move || t!(i18n, models.gateway_relogin)}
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
                                                    {move || t!(i18n, models.gateway_disconnect)}
                                                </Button>
                                            }
                                        >
                                            <Button
                                                variant=ButtonVariant::DangerText
                                                size=ButtonSize::Small
                                                disabled=controls_disabled
                                                on_activate=move |_| disconnect_connection.run((stored_disconnect_id.get_value(), row_revision))
                                            >
                                                {move || t!(i18n, models.gateway_disconnect_confirm)}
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
            <Notice tone=NoticeTone::Error>{move || t!(i18n, models.gateway_catalog_load_failed)}</Notice>
        </Show>
        <Show when=move || catalog_status.get() == ReadStatus::Ready && (!catalog.get().is_empty() || !connections.get().is_empty())>
            <p class="text-sm font-semibold text-fg m-0">{move || t!(i18n, models.gateway_catalog_title)}</p>
            <Show when=move || catalog.get().is_empty()>
                <PageEmpty>{move || t!(i18n, models.gateway_catalog_empty)}</PageEmpty>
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
                            entry.image_input,
                        )
                        children=move |entry| {
                            let protocol = entry.protocol;
                            let image_input = entry.image_input;
                            let enabled = entry.enabled;
                            view! {
                                <div class="ob-compact-row">
                                    <div class="ob-compact-row-main">
                                        <div class="flex flex-wrap items-center gap-2 min-w-0">
                                            <strong class="text-sm font-semibold text-fg truncate">{entry.name}</strong>
                                            <code class="text-xs font-mono text-fg-secondary">{entry.model}</code>
                                            <Badge tone=BadgeTone::Neutral>{move || t!(i18n, models.unpriced_badge)}</Badge>
                                            <Badge tone=if enabled { BadgeTone::Success } else { BadgeTone::Neutral }>
                                                {move || if enabled {
                                                    t_string!(i18n, models.enabled).to_owned()
                                                } else {
                                                    t_string!(i18n, models.disabled).to_owned()
                                                }}
                                            </Badge>
                                        </div>
                                        <div class="ob-compact-row-meta">
                                            <span>{move || protocol_label(i18n.get_locale(), protocol)}</span>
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
    use time::OffsetDateTime;

    use super::*;

    const LOGIN_ID: &str = "01234567-89ab-4def-8123-456789abcdef";
    const CONN_A: &str = "11234567-89ab-4def-8123-456789abcdef";
    const CONN_B: &str = "21234567-89ab-4def-8123-456789abcdef";

    fn login_snapshot(
        state: SdkGatewayLoginState,
        expires_at_secs: i64,
        connection_id: Option<&str>,
    ) -> SdkGatewayLogin {
        SdkGatewayLogin {
            login_id: LOGIN_ID.to_owned(),
            state,
            expires_at: OffsetDateTime::from_unix_timestamp(expires_at_secs).expect("timestamp"),
            connection_id: connection_id.map(str::to_owned),
        }
    }

    #[test]
    fn polling_state_machine_continues_only_while_non_terminal_and_stops_at_terminal_or_grace_deadline()
     {
        let expires_secs = 1_700_000_000_i64;
        let before_deadline_ms = (expires_secs as f64) * 1000.0;
        let past_grace_ms = (expires_secs as f64) * 1000.0 + LOGIN_EXPIRY_GRACE_MS;

        for active in [
            SdkGatewayLoginState::Starting,
            SdkGatewayLoginState::Waiting,
            SdkGatewayLoginState::Completing,
        ] {
            let snap = login_snapshot(active, expires_secs, None);
            assert_eq!(
                poll_step_decision(&snap, before_deadline_ms, false),
                PollDecision::ScheduleNext(LOGIN_POLL_INTERVAL_MS)
            );
            // Crossing expires_at + 5s issues one final converging poll, then stops.
            assert_eq!(
                poll_step_decision(&snap, past_grace_ms, false),
                PollDecision::FinalPoll
            );
            assert_eq!(
                poll_step_decision(&snap, past_grace_ms, true),
                PollDecision::StopTimedOut
            );
        }

        for (terminal, conn) in [
            (SdkGatewayLoginState::Enrolled, Some(CONN_A)),
            (SdkGatewayLoginState::Cancelled, None),
            (SdkGatewayLoginState::Expired, None),
            (SdkGatewayLoginState::Denied, None),
            (SdkGatewayLoginState::Unknown, None),
            (SdkGatewayLoginState::Failed, None),
        ] {
            let snap = login_snapshot(terminal, expires_secs, conn);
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
        let unchanged = vec![SdkGatewayConnectionSummary {
            connection_id: CONN_A.to_owned(),
            revision: 3,
            name: "Work".to_owned(),
            state: SdkGatewayConnectionState::Ready,
            enabled: true,
            needs_login: false,
        }];
        let revised = vec![SdkGatewayConnectionSummary {
            connection_id: CONN_A.to_owned(),
            revision: 4,
            name: "Work".to_owned(),
            state: SdkGatewayConnectionState::Ready,
            enabled: true,
            needs_login: false,
        }];
        let replaced = vec![SdkGatewayConnectionSummary {
            connection_id: CONN_B.to_owned(),
            revision: 1,
            name: "Work".to_owned(),
            state: SdkGatewayConnectionState::Ready,
            enabled: true,
            needs_login: false,
        }];

        // Initial login without prior does not raise a repick warning.
        assert!(!relogin_requires_repick(None, &unchanged, CONN_A));
        // Same connection_id and same revision -> no repick needed.
        assert!(!relogin_requires_repick(Some(&prior), &unchanged, CONN_A));
        // Same connection_id but revision advanced -> repick required!
        assert!(relogin_requires_repick(Some(&prior), &revised, CONN_A));
        // Replaced connection_id -> repick required!
        assert!(relogin_requires_repick(Some(&prior), &replaced, CONN_B));
    }

    #[test]
    fn disconnect_receipt_explicitly_reports_local_only_without_provider_revocation() {
        let fb = disconnect_receipt_feedback(SdkGatewayVendorRevocation::NotAttempted);
        assert_eq!(
            fb,
            GatewayFeedback::Disconnected(SdkGatewayVendorRevocation::NotAttempted)
        );
        let en = feedback_text(Locale::en, &fb);
        let zh = feedback_text(Locale::zh_CN, &fb);
        assert!(en.contains("not revoked at the provider"), "{en}");
        assert!(zh.contains("未向厂商撤销授权"), "{zh}");
    }

    #[test]
    fn write_errors_202_and_403_map_to_non_replay_authoritative_reload_feedback() {
        assert_eq!(
            write_error_feedback(ApiError::ReconciliationRequired),
            GatewayFeedback::WriteReconcileRequired
        );
        assert_eq!(
            write_error_feedback(ApiError::Forbidden),
            GatewayFeedback::WriteFreshAuthRequired
        );
        assert_eq!(
            write_error_feedback(ApiError::Unauthorized),
            GatewayFeedback::WriteFreshAuthRequired
        );
        assert_eq!(
            write_error_feedback(ApiError::LocalConfirmationRequired),
            GatewayFeedback::WriteFreshAuthRequired
        );
        assert!(should_clear_active_login_on_cancel(&Err(
            ApiError::NotFound
        )));
        assert!(!should_clear_active_login_on_cancel(&Err(
            ApiError::LocalConfirmationRequired
        )));
        assert!(!should_clear_active_login_on_cancel(&Err(
            ApiError::Network
        )));
        assert_eq!(
            write_error_feedback(ApiError::Conflict),
            GatewayFeedback::WriteConflict
        );
        assert_eq!(
            write_error_feedback(ApiError::BadRequest),
            GatewayFeedback::WriteFailed
        );
        let unknown_en = feedback_text(
            Locale::en,
            &GatewayFeedback::LoginState(SdkGatewayLoginState::Unknown),
        );
        let unknown_zh = feedback_text(
            Locale::zh_CN,
            &GatewayFeedback::LoginState(SdkGatewayLoginState::Unknown),
        );
        assert!(unknown_en.contains("Do not retry automatically"));
        assert!(unknown_zh.contains("请勿自动重试"));

        let refreshed = GatewayFeedback::CatalogRefreshed(SdkGatewayModelCatalogRefresh {
            connection_id: CONN_A.to_owned(),
            connection_revision: 2,
            total: 4,
            added: 2,
            changed: 1,
            retired: 1,
            rejected: 0,
        });
        assert_eq!(feedback_tone(&refreshed), NoticeTone::Status);
        assert!(feedback_text(Locale::en, &refreshed).contains("4 active"));
        assert!(feedback_text(Locale::zh_CN, &refreshed).contains("4 个可用模型"));
        assert!(feedback_text(Locale::ja, &refreshed).contains('4'));
        assert!(feedback_text(Locale::ko, &refreshed).contains('4'));
    }
}
