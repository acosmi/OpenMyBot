//! First-login 3-step skippable, re-enterable onboarding modal (`UI v5.3 V53-12` §7.1a).
//!
//! Pure UI dismiss state (`wrokbot.onboarding.dismissed.v1`) lives solely in Rust `wasm32`
//! `localStorage` (zero DB migration, zero `app_data_root` files, zero `openmybot-bootstrap.mjs`
//! edits, zero secrets or authority truth). macOS Accessibility permission is NEVER requested on
//! startup — `POST /api/native/os-permission` runs strictly on explicit user button click in Step 3.

use leptos::prelude::*;
#[cfg(target_arch = "wasm32")]
use openmybot_contracts::native_control::NativeAccessibilityPermissionState;
use openmybot_contracts::runtime_capabilities::{
    RuntimeCapabilityEntry, RuntimeCapabilityId, RuntimeCapabilityReasonCode,
    RuntimeCapabilityState,
};
#[cfg(any(target_arch = "wasm32", test))]
use openmybot_contracts::sdk_gateway_login::SdkGatewayConnectionSummary;
#[cfg(target_arch = "wasm32")]
use openmybot_contracts::sdk_gateway_login::{SdkGatewayLogin, SdkGatewayLoginState};

#[cfg(target_arch = "wasm32")]
use crate::api::desktop_transport::is_tauri_host;
#[cfg(target_arch = "wasm32")]
use crate::api::{
    begin_sdk_gateway_login, cancel_sdk_gateway_login, get_sdk_gateway_login,
    list_sdk_gateway_connections,
};
use crate::features::computer::native::{
    NativeSurfacePolicy, native_capability_reason_text, native_surface_policy,
};
#[cfg(target_arch = "wasm32")]
use crate::features::settings::models::sdk_gateway::{
    LOGIN_POLL_FAST_MS, LOGIN_POLL_WAITING_MS, LoginPollGate, PollDecision,
    install_login_resume_wake, poll_step_decision, trigger_sdk_gateway_prewarm,
};
use crate::i18n::{t, t_string, use_i18n};
use crate::icons::Icon;
#[cfg(target_arch = "wasm32")]
use crate::local_confirmation::LocalConfirmationControl;
#[cfg(target_arch = "wasm32")]
use crate::primitives::timing::schedule_timeout;
use crate::primitives::{
    Badge, BadgeTone, Button, ButtonSize, ButtonVariant, Dialog, DialogBody, DialogContent,
    DialogFooter, IconSize, IconView, Notice, NoticePresentation, NoticeTone,
};
use crate::runtime_capabilities::{
    HomeModelReadiness, RuntimeCapabilitiesDirectory, RuntimeCapabilitiesStatus,
    SourceSurfacePolicy, capability_reason_text, source_surface_policy,
};
#[cfg(any(target_arch = "wasm32", test))]
use crate::shell::app_sidebar::account::gateway_connection_operable;
#[cfg(target_arch = "wasm32")]
use crate::shell::app_sidebar::account::{
    CardLoginNotice, card_login_error_notice, primary_gateway_connection,
    should_clear_card_login_on_cancel, split_profile_summary,
};

/// Pure UI boolean key stored in browser `localStorage` from Rust `wasm32` only when the user
/// skips or completes onboarding (`UI v5.3 V53-12` §7.1a). Contains zero secrets or authority.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) const ONBOARDING_DISMISSED_STORAGE_KEY: &str = "wrokbot.onboarding.dismissed.v1";

/// Closed step set of the onboarding flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OnboardingStep {
    /// Step 1: 1-click Acosmi SDK Gateway sign-in (skippable).
    Account,
    /// Step 2: Live model readiness across all 3 sources + Custom API / Account Bridge entry.
    Models,
    /// Step 3 (Desktop-only): On-demand macOS Accessibility permission + honest browser status.
    Computer,
}

impl OnboardingStep {
    const fn tab_id(self) -> &'static str {
        match self {
            Self::Account => "onboarding-tab-account",
            Self::Models => "onboarding-tab-models",
            Self::Computer => "onboarding-tab-computer",
        }
    }
}

const DESKTOP_STEPS: &[OnboardingStep] = &[
    OnboardingStep::Account,
    OnboardingStep::Models,
    OnboardingStep::Computer,
];
const WEB_STEPS: &[OnboardingStep] = &[OnboardingStep::Account, OnboardingStep::Models];

/// Steps presented for the active host mode (Web/Server automatically skips Desktop-only Step 3).
#[must_use]
pub(crate) const fn onboarding_steps_for_host(is_tauri: bool) -> &'static [OnboardingStep] {
    if is_tauri { DESKTOP_STEPS } else { WEB_STEPS }
}

/// Closed Step 1 presentation state for an optional primary SDK gateway connection.
#[cfg(any(target_arch = "wasm32", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step1ConnectionState {
    /// No persisted connection yet; show 1-click Acosmi sign-in CTA.
    Disconnected,
    /// Connection exists but is expired, disabled, or requires re-authentication;
    /// show Caution badge AND keep 1-click sign-in CTA available.
    ReauthRequired,
    /// Connection is `Ready`, enabled, and does not need login; show green Connected badge.
    Connected,
}

/// Classify Step 1's Acosmi connection honesty state without ever marking expired/disabled rows ready.
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn step1_connection_state(
    conn: Option<&SdkGatewayConnectionSummary>,
) -> Step1ConnectionState {
    match conn {
        None => Step1ConnectionState::Disconnected,
        Some(row) if gateway_connection_operable(row) => Step1ConnectionState::Connected,
        Some(_) => Step1ConnectionState::ReauthRequired,
    }
}

/// Closed observation of whether the signed-in workspace already has persisted channel history.
#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OnboardingHistoryStatus {
    Loading,
    Empty,
    HasHistory,
    Failed,
}

const fn entry_has_configured_model(entry: Option<RuntimeCapabilityEntry>) -> bool {
    match entry {
        Some(entry) => {
            matches!(entry.state(), RuntimeCapabilityState::Ready)
                || matches!(
                    entry.reason_code(),
                    RuntimeCapabilityReasonCode::ProviderUnproven
                        | RuntimeCapabilityReasonCode::ProviderExpired
                        | RuntimeCapabilityReasonCode::ProviderDisconnected
                        | RuntimeCapabilityReasonCode::ModelKeyUnproven
                        | RuntimeCapabilityReasonCode::ConfigurationInvalid
                )
        }
        None => false,
    }
}

const fn entry_is_configurable_unconfigured(entry: Option<RuntimeCapabilityEntry>) -> bool {
    match entry {
        Some(entry) => matches!(
            (entry.state(), entry.reason_code()),
            (
                RuntimeCapabilityState::Unconfigured,
                RuntimeCapabilityReasonCode::ModelKeyMissing
            ) | (
                RuntimeCapabilityState::Unavailable,
                RuntimeCapabilityReasonCode::AccountBridgeSourceUnproven
            )
        ),
        None => false,
    }
}

/// Two-tier authoritative onboarding trigger predicate (`UI v5.3 V53-12` §7.1a):
/// auto-opens at most once per mount ONLY when capabilities loaded cleanly, zero model sources are
/// configured/connected, at least one model source is genuinely configurable (`ModelKeyMissing` or
/// verified `AccountBridgeSourceUnproven`, never hard-blocked `AccountBridgeSourceBlocked`),
/// persisted conversation history is confirmed empty, and the user has not dismissed the guide.
#[must_use]
pub(crate) const fn should_auto_open_onboarding(
    already_evaluated: bool,
    dismissed: bool,
    caps_status: RuntimeCapabilitiesStatus,
    history_status: OnboardingHistoryStatus,
    custom: Option<RuntimeCapabilityEntry>,
    sdk_gateway: Option<RuntimeCapabilityEntry>,
    account_bridge: Option<RuntimeCapabilityEntry>,
) -> bool {
    if already_evaluated || dismissed {
        return false;
    }
    if !matches!(caps_status, RuntimeCapabilitiesStatus::Ready)
        || !matches!(history_status, OnboardingHistoryStatus::Empty)
    {
        return false;
    }
    let any_configured = entry_has_configured_model(custom)
        || entry_has_configured_model(sdk_gateway)
        || entry_has_configured_model(account_bridge);
    let any_configurable = entry_is_configurable_unconfigured(custom)
        || entry_is_configurable_unconfigured(sdk_gateway)
        || entry_is_configurable_unconfigured(account_bridge);
    !any_configured && any_configurable
}

#[cfg(target_arch = "wasm32")]
fn is_dismissed_in_storage() -> bool {
    web_sys::window()
        .and_then(|window| window.local_storage().ok().flatten())
        .and_then(|storage| {
            storage
                .get_item(ONBOARDING_DISMISSED_STORAGE_KEY)
                .ok()
                .flatten()
        })
        .is_some_and(|value| value == "1")
}

#[cfg(not(target_arch = "wasm32"))]
fn is_dismissed_in_storage() -> bool {
    false
}

#[cfg(target_arch = "wasm32")]
fn persist_dismissed_in_storage() {
    if let Some(storage) =
        web_sys::window().and_then(|window| window.local_storage().ok().flatten())
    {
        let _ = storage.set_item(ONBOARDING_DISMISSED_STORAGE_KEY, "1");
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn persist_dismissed_in_storage() {}

/// Mount-scoped handle for opening/dismissing the onboarding guide from Zone 1 or `/settings`.
#[derive(Clone, Copy)]
pub(crate) struct OnboardingControl {
    pub(crate) open: RwSignal<bool>,
    pub(crate) step: RwSignal<OnboardingStep>,
    history_status: RwSignal<OnboardingHistoryStatus>,
    auto_evaluated: RwSignal<bool>,
}

impl OnboardingControl {
    pub(crate) fn provide() {
        provide_context(Self {
            open: RwSignal::new(false),
            step: RwSignal::new(OnboardingStep::Account),
            history_status: RwSignal::new(OnboardingHistoryStatus::Loading),
            auto_evaluated: RwSignal::new(false),
        });
    }

    /// Record the authoritative first-page channel history observation without extra RPCs.
    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) fn set_history_status(self, status: OnboardingHistoryStatus) {
        self.history_status.try_set(status);
    }

    /// Explicitly open the guide at Step 1 (Zone 1 `?` button or `/settings` re-entry).
    pub(crate) fn open_guide(self) {
        self.auto_evaluated.try_set(true);
        self.step.try_set(OnboardingStep::Account);
        self.open.try_set(true);
    }

    /// Close the guide and remember pure UI dismissal (`wrokbot.onboarding.dismissed.v1 = "1"`).
    pub(crate) fn dismiss(self) {
        self.auto_evaluated.try_set(true);
        self.open.try_set(false);
        persist_dismissed_in_storage();
    }
}

pub(crate) fn use_onboarding() -> OnboardingControl {
    expect_context::<OnboardingControl>()
}

/// First-login onboarding modal mounted once inside `AppLayout` (strictly BEFORE
/// `LocalConfirmationDialog` so stacked confirmation prompts always paint above it).
#[component]
pub(crate) fn OnboardingModal() -> impl IntoView {
    let i18n = use_i18n();
    let control = use_onboarding();
    let caps = use_context::<RuntimeCapabilitiesDirectory>();

    Effect::new(move |_| {
        if control.auto_evaluated.get() {
            return;
        }
        let Some(caps) = caps else {
            return;
        };
        let caps_status = caps.status.get();
        let history_status = control.history_status.get();
        if !matches!(caps_status, RuntimeCapabilitiesStatus::Ready)
            || matches!(history_status, OnboardingHistoryStatus::Loading)
        {
            return;
        }
        let should_open = should_auto_open_onboarding(
            false,
            is_dismissed_in_storage(),
            caps_status,
            history_status,
            caps.entry(RuntimeCapabilityId::ModelCustomV1),
            caps.entry(RuntimeCapabilityId::ModelSdkGateway),
            caps.entry(RuntimeCapabilityId::ModelAccountBridge),
        );
        control.auto_evaluated.set(true);
        if should_open {
            control.step.set(OnboardingStep::Account);
            control.open.set(true);
        }
    });

    view! {
        <Dialog
            id="onboarding-dialog"
            open=control.open
            on_close=UnsyncCallback::new(move |()| control.dismiss())
        >
            <DialogContent
                title=move || t_string!(i18n, onboarding.title).to_owned()
                description=move || t_string!(i18n, onboarding.description).to_owned()
            >
                <Show when=move || control.open.get()>
                    <OnboardingBody control />
                </Show>
            </DialogContent>
        </Dialog>
    }
}

#[component]
fn OnboardingBody(control: OnboardingControl) -> impl IntoView {
    let i18n = use_i18n();
    let caps = use_context::<RuntimeCapabilitiesDirectory>();
    #[cfg(target_arch = "wasm32")]
    let local_confirmation = use_context::<LocalConfirmationControl>();
    #[cfg(target_arch = "wasm32")]
    let desktop = is_tauri_host();
    #[cfg(not(target_arch = "wasm32"))]
    let desktop = false;

    let steps = onboarding_steps_for_host(desktop);

    // Step 1 SDK gateway state (on-demand only while modal is open).
    #[cfg(target_arch = "wasm32")]
    let gateway_connections = RwSignal::new(Vec::<SdkGatewayConnectionSummary>::new());
    #[cfg(target_arch = "wasm32")]
    let login_busy = RwSignal::new(false);
    #[cfg(target_arch = "wasm32")]
    let active_login = RwSignal::new(None::<SdkGatewayLogin>);
    #[cfg(target_arch = "wasm32")]
    let login_notice = RwSignal::new(None::<CardLoginNotice>);
    #[cfg(target_arch = "wasm32")]
    let poll_epoch = RwSignal::new(0_u64);
    #[cfg(target_arch = "wasm32")]
    let poll_gate = LoginPollGate::new();

    // Step 3 Desktop on-demand Accessibility request state (NEVER triggered automatically).
    let permission_busy = RwSignal::new(false);
    let permission_feedback = RwSignal::new(None::<(NoticeTone, String)>);

    #[cfg(target_arch = "wasm32")]
    on_cleanup(move || {
        poll_epoch.try_update(|epoch| *epoch = epoch.saturating_add(1));
        poll_gate.reset();
    });

    let sdk_policy = Signal::derive(move || {
        caps.map_or(SourceSurfacePolicy::Loading, |dir| {
            source_surface_policy(
                dir.status.get(),
                dir.entry(RuntimeCapabilityId::ModelSdkGateway),
            )
        })
    });

    #[cfg(target_arch = "wasm32")]
    {
        let read_epoch = RwSignal::new(0_u64);
        Effect::new(move |_| {
            let interactive = matches!(sdk_policy.get(), SourceSurfacePolicy::Interactive { .. });
            let _catalog_epoch = caps.map(|dir| dir.v2_catalog_epoch.get());
            if !interactive {
                _ = gateway_connections.try_set(Vec::new());
                return;
            }
            let Some(epoch) = read_epoch
                .try_get_untracked()
                .map(|val| val.saturating_add(1))
            else {
                return;
            };
            _ = read_epoch.try_set(epoch);
            leptos::task::spawn_local(async move {
                if let Ok(list) = list_sdk_gateway_connections().await
                    && read_epoch.try_get_untracked() == Some(epoch)
                {
                    if desktop
                        && primary_gateway_connection(&list.connections)
                            .is_none_or(|row| !gateway_connection_operable(row))
                    {
                        trigger_sdk_gateway_prewarm();
                    }
                    _ = gateway_connections.try_set(list.connections);
                }
            });
        });
    }

    // Use `spawn_local` (with fallible `try_set` on modal-local signals) so closing the modal
    // mid-enrollment never panics on disposed signals and delegates catalog suppression & bounded
    // read-only convergence directly to session-scoped `RuntimeCapabilitiesDirectory` (zero
    // detached `UnsyncCallback` arena allocations).
    #[cfg(target_arch = "wasm32")]
    let finalize_enrolled = UnsyncCallback::new(move |enrolled_id: String| {
        leptos::task::spawn_local(async move {
            let mut enrolled_rev = None;
            if let Ok(list) = list_sdk_gateway_connections().await {
                enrolled_rev = list
                    .connections
                    .iter()
                    .find(|row| {
                        row.connection_id.eq_ignore_ascii_case(&enrolled_id)
                            && gateway_connection_operable(row)
                    })
                    .map(|row| row.revision);
                _ = gateway_connections.try_set(list.connections);
            }
            if let Some(dir) = caps {
                dir.record_sdk_gateway_enrolled_syncing(enrolled_id, enrolled_rev);
            }
        });
    });

    #[cfg(target_arch = "wasm32")]
    #[allow(clippy::too_many_arguments)]
    fn schedule_onboarding_poll(
        delay_ms: i32,
        login_id: String,
        expected_epoch: u64,
        poll_epoch: RwSignal<u64>,
        poll_gate: LoginPollGate,
        active_login: RwSignal<Option<SdkGatewayLogin>>,
        login_notice: RwSignal<Option<CardLoginNotice>>,
        caps: Option<RuntimeCapabilitiesDirectory>,
        finalize_enrolled: UnsyncCallback<String>,
    ) {
        let Some(timer_gen) = poll_gate.next_timer_generation() else {
            return;
        };
        schedule_timeout(delay_ms, move || {
            if !poll_gate.is_timer_current(timer_gen) {
                return;
            }
            poll_onboarding_login(
                login_id,
                expected_epoch,
                false,
                poll_epoch,
                poll_gate,
                active_login,
                login_notice,
                caps,
                finalize_enrolled,
            );
        });
    }

    #[cfg(target_arch = "wasm32")]
    #[allow(clippy::too_many_arguments)]
    fn poll_onboarding_login(
        login_id: String,
        expected_epoch: u64,
        final_poll_done: bool,
        poll_epoch: RwSignal<u64>,
        poll_gate: LoginPollGate,
        active_login: RwSignal<Option<SdkGatewayLogin>>,
        login_notice: RwSignal<Option<CardLoginNotice>>,
        caps: Option<RuntimeCapabilitiesDirectory>,
        finalize_enrolled: UnsyncCallback<String>,
    ) {
        if poll_epoch.try_get_untracked() != Some(expected_epoch) {
            return;
        }
        let still_active = active_login
            .try_get_untracked()
            .flatten()
            .is_some_and(|cur| cur.login_id == login_id && !cur.state.is_terminal());
        if !still_active || !poll_gate.try_begin() {
            return;
        }
        leptos::task::spawn_local(async move {
            let result = get_sdk_gateway_login(&login_id).await;
            let wake_again = poll_gate.finish_and_take_wake();
            if poll_epoch.try_get_untracked() != Some(expected_epoch) {
                return;
            }
            match result {
                Ok(snapshot) => {
                    let now_ms = js_sys::Date::now();
                    match poll_step_decision(&snapshot, now_ms, final_poll_done) {
                        PollDecision::ScheduleNext(delay_ms) => {
                            _ = active_login.try_set(Some(snapshot));
                            if poll_epoch.try_get_untracked() == Some(expected_epoch) {
                                if wake_again {
                                    poll_onboarding_login(
                                        login_id,
                                        expected_epoch,
                                        false,
                                        poll_epoch,
                                        poll_gate,
                                        active_login,
                                        login_notice,
                                        caps,
                                        finalize_enrolled,
                                    );
                                } else {
                                    schedule_onboarding_poll(
                                        delay_ms,
                                        login_id,
                                        expected_epoch,
                                        poll_epoch,
                                        poll_gate,
                                        active_login,
                                        login_notice,
                                        caps,
                                        finalize_enrolled,
                                    );
                                }
                            }
                        }
                        PollDecision::FinalPoll => {
                            _ = active_login.try_set(Some(snapshot));
                            poll_onboarding_login(
                                login_id,
                                expected_epoch,
                                true,
                                poll_epoch,
                                poll_gate,
                                active_login,
                                login_notice,
                                caps,
                                finalize_enrolled,
                            );
                        }
                        PollDecision::StopTimedOut => {
                            poll_epoch.try_update(|e| *e = e.saturating_add(1));
                            poll_gate.reset();
                            _ = active_login.try_set(None);
                            _ = login_notice.try_set(Some(CardLoginNotice::State(
                                SdkGatewayLoginState::Expired,
                            )));
                            if let Some(dir) = caps {
                                dir.reload();
                            }
                        }
                        PollDecision::Stop(terminal) => {
                            poll_epoch.try_update(|e| *e = e.saturating_add(1));
                            poll_gate.reset();
                            _ = active_login.try_set(None);
                            if terminal == SdkGatewayLoginState::Enrolled {
                                if let Some(conn_id) = snapshot.connection_id {
                                    finalize_enrolled.run(conn_id);
                                } else if let Some(dir) = caps {
                                    dir.bump_v2_catalog();
                                    dir.reload();
                                }
                            } else {
                                _ = login_notice.try_set(Some(CardLoginNotice::State(terminal)));
                                if let Some(dir) = caps {
                                    dir.reload();
                                }
                            }
                        }
                    }
                }
                Err(_) => {
                    poll_epoch.try_update(|e| *e = e.saturating_add(1));
                    poll_gate.reset();
                    _ = active_login.try_set(None);
                    _ = login_notice.try_set(Some(CardLoginNotice::Failed));
                }
            }
        });
    }

    #[cfg(target_arch = "wasm32")]
    install_login_resume_wake(
        Signal::derive(move || active_login.get().is_some()),
        UnsyncCallback::new(move |()| {
            let Some(login) = active_login.try_get_untracked().flatten() else {
                return;
            };
            let Some(epoch) = poll_epoch.try_get_untracked() else {
                return;
            };
            poll_onboarding_login(
                login.login_id,
                epoch,
                false,
                poll_epoch,
                poll_gate,
                active_login,
                login_notice,
                caps,
                finalize_enrolled,
            );
        }),
    );

    #[cfg(target_arch = "wasm32")]
    let start_login = UnsyncCallback::new(move |()| {
        if login_busy.try_get_untracked().unwrap_or(true)
            || active_login
                .try_get_untracked()
                .is_none_or(|opt| opt.is_some())
        {
            return;
        }
        _ = login_busy.try_set(true);
        _ = login_notice.try_set(None);
        leptos::task::spawn_local(async move {
            let result = begin_sdk_gateway_login("").await;
            _ = login_busy.try_set(false);
            match result {
                Ok(login) => {
                    poll_gate.reset();
                    let Some(next_epoch) = poll_epoch
                        .try_get_untracked()
                        .map(|epoch| epoch.saturating_add(1))
                    else {
                        return;
                    };
                    _ = poll_epoch.try_set(next_epoch);
                    let login_id = login.login_id.clone();
                    if login.state.is_terminal() {
                        _ = active_login.try_set(None);
                        if login.state == SdkGatewayLoginState::Enrolled
                            && let Some(conn_id) = login.connection_id
                        {
                            finalize_enrolled.run(conn_id);
                        } else {
                            _ = login_notice.try_set(Some(CardLoginNotice::State(login.state)));
                        }
                    } else {
                        _ = active_login.try_set(Some(login));
                        if poll_epoch.try_get_untracked() == Some(next_epoch) {
                            schedule_onboarding_poll(
                                LOGIN_POLL_FAST_MS,
                                login_id,
                                next_epoch,
                                poll_epoch,
                                poll_gate,
                                active_login,
                                login_notice,
                                caps,
                                finalize_enrolled,
                            );
                        }
                    }
                }
                Err(error) => {
                    crate::local_confirmation::prompt_if_required(local_confirmation, error);
                    _ = login_notice.try_set(Some(card_login_error_notice(error)));
                }
            }
        });
    });

    #[cfg(target_arch = "wasm32")]
    let cancel_login = UnsyncCallback::new(move |()| {
        let Some(current) = active_login.try_get_untracked().flatten() else {
            return;
        };
        if login_busy.try_get_untracked().unwrap_or(true) {
            return;
        }
        let Some(cancel_epoch) = poll_epoch
            .try_get_untracked()
            .map(|epoch| epoch.saturating_add(1))
        else {
            return;
        };
        _ = login_busy.try_set(true);
        _ = poll_epoch.try_set(cancel_epoch);
        leptos::task::spawn_local(async move {
            let result = cancel_sdk_gateway_login(&current.login_id).await;
            if poll_epoch.try_get_untracked() != Some(cancel_epoch) {
                if let Ok(login) = &result
                    && login.state == SdkGatewayLoginState::Enrolled
                    && let Some(dir) = caps
                {
                    dir.bump_v2_catalog();
                    dir.reload();
                }
                return;
            }
            _ = login_busy.try_set(false);
            if should_clear_card_login_on_cancel(&result) {
                _ = active_login.try_set(None);
            }
            match result {
                Ok(login) => {
                    if login.state == SdkGatewayLoginState::Enrolled
                        && let Some(conn_id) = login.connection_id
                    {
                        finalize_enrolled.run(conn_id);
                    } else {
                        _ = login_notice.try_set(Some(CardLoginNotice::State(login.state)));
                    }
                }
                Err(error) => {
                    crate::local_confirmation::prompt_if_required(local_confirmation, error);
                    _ = login_notice.try_set(Some(card_login_error_notice(error)));
                    if error != crate::api::ApiError::NotFound
                        && !current.state.is_terminal()
                        && poll_epoch.try_get_untracked() == Some(cancel_epoch)
                    {
                        poll_gate.reset();
                        schedule_onboarding_poll(
                            LOGIN_POLL_WAITING_MS,
                            current.login_id,
                            cancel_epoch,
                            poll_epoch,
                            poll_gate,
                            active_login,
                            login_notice,
                            caps,
                            finalize_enrolled,
                        );
                    }
                }
            }
        });
    });

    let request_accessibility = move |_| {
        if permission_busy.try_get_untracked().unwrap_or(true) {
            return;
        }
        _ = permission_busy.try_set(true);
        _ = permission_feedback.try_set(None);
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local(async move {
            let result = crate::api::native_control::request_accessibility_permission().await;
            _ = permission_busy.try_set(false);
            match result {
                Ok(resp) => {
                    if resp.permissions.accessibility == NativeAccessibilityPermissionState::Granted
                    {
                        _ = permission_feedback.try_set(None);
                    } else {
                        _ = permission_feedback.try_set(Some((
                            NoticeTone::Status,
                            t_string!(i18n, onboarding.step3_permission_requested).to_owned(),
                        )));
                    }
                    if let Some(dir) = caps {
                        dir.reload();
                    }
                }
                Err(error) => {
                    crate::local_confirmation::prompt_if_required(local_confirmation, error);
                    let text = if error == crate::api::ApiError::LocalConfirmationRequired {
                        t_string!(i18n, models.gateway_write_forbidden).to_owned()
                    } else {
                        t_string!(i18n, onboarding.step3_permission_failed).to_owned()
                    };
                    _ = permission_feedback.try_set(Some((NoticeTone::Error, text)));
                }
            }
        });
        #[cfg(not(target_arch = "wasm32"))]
        {
            _ = permission_busy.try_set(false);
            _ = permission_feedback.try_set(Some((
                NoticeTone::Error,
                t_string!(i18n, onboarding.step3_permission_failed).to_owned(),
            )));
        }
    };

    let current_index = Signal::derive(move || {
        let current = control.step.get();
        steps.iter().position(|step| *step == current).unwrap_or(0)
    });
    let has_prev = Signal::derive(move || current_index.get() > 0);
    let has_next = Signal::derive(move || current_index.get() + 1 < steps.len());

    let go_prev = move |_| {
        let idx = current_index.get_untracked();
        if idx > 0 {
            control.step.set(steps[idx - 1]);
        }
    };
    let go_next = move |_| {
        let idx = current_index.get_untracked();
        if idx + 1 < steps.len() {
            control.step.set(steps[idx + 1]);
        }
    };

    let on_tablist_keydown = move |event: leptos::ev::KeyboardEvent| {
        let idx = current_index.get_untracked();
        let next = match event.key().as_str() {
            "ArrowRight" => Some((idx + 1) % steps.len()),
            "ArrowLeft" => Some((idx + steps.len() - 1) % steps.len()),
            "Home" => Some(0),
            "End" => Some(steps.len() - 1),
            _ => None,
        };
        if let Some(target_idx) = next {
            event.prevent_default();
            let target_step = steps[target_idx];
            control.step.set(target_step);
            #[cfg(target_arch = "wasm32")]
            {
                use wasm_bindgen::JsCast as _;
                if let Some(el) = web_sys::window()
                    .and_then(|w| w.document())
                    .and_then(|d| d.get_element_by_id(target_step.tab_id()))
                    .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok())
                {
                    let _ = el.focus();
                }
            }
        }
    };

    let native_policy = Signal::derive(move || {
        caps.map_or(NativeSurfacePolicy::Loading, |dir| {
            native_surface_policy(
                desktop,
                dir.status.get(),
                dir.entry(RuntimeCapabilityId::NativeControl),
            )
        })
    });

    #[cfg(target_arch = "wasm32")]
    let render_login_notice = move |notice: CardLoginNotice| {
        let (tone, text) = match notice {
            CardLoginNotice::ConfirmRefresh => (
                NoticeTone::Status,
                t_string!(i18n, models.gateway_login_enrolled_confirm_refresh),
            ),
            CardLoginNotice::LocalConfirmationNeeded => (
                NoticeTone::Status,
                t_string!(i18n, local_confirmation.required_action_hint),
            ),
            CardLoginNotice::FreshAuthRequired => (
                NoticeTone::Error,
                t_string!(i18n, models.gateway_write_forbidden),
            ),
            CardLoginNotice::State(SdkGatewayLoginState::Cancelled) => (
                NoticeTone::Status,
                t_string!(i18n, models.gateway_login_cancelled),
            ),
            CardLoginNotice::State(SdkGatewayLoginState::Expired) => (
                NoticeTone::Caution,
                t_string!(i18n, models.gateway_login_expired),
            ),
            CardLoginNotice::State(SdkGatewayLoginState::Denied) => (
                NoticeTone::Caution,
                t_string!(i18n, models.gateway_login_denied),
            ),
            CardLoginNotice::State(SdkGatewayLoginState::Unknown) => (
                NoticeTone::Error,
                t_string!(i18n, models.gateway_login_unknown),
            ),
            CardLoginNotice::State(_) | CardLoginNotice::Failed => (
                NoticeTone::Error,
                t_string!(i18n, models.gateway_login_failed),
            ),
        };
        view! {
            <Notice tone=tone presentation=NoticePresentation::Inline>
                {text}
            </Notice>
        }
    };

    let source_badge = move |status: RuntimeCapabilitiesStatus,
                             entry: Option<RuntimeCapabilityEntry>| {
        let Some(entry) = entry else {
            return match status {
                RuntimeCapabilitiesStatus::Failed | RuntimeCapabilitiesStatus::Ready => (
                    BadgeTone::Caution,
                    t_string!(i18n, onboarding.status_attention).to_owned(),
                ),
                RuntimeCapabilitiesStatus::Idle | RuntimeCapabilitiesStatus::Loading => (
                    BadgeTone::Neutral,
                    t_string!(i18n, common.loading).to_owned(),
                ),
            };
        };
        match (entry.state(), entry.reason_code()) {
            (RuntimeCapabilityState::Ready, _) => (
                BadgeTone::Success,
                t_string!(i18n, onboarding.status_ready).to_owned(),
            ),
            (
                RuntimeCapabilityState::Unavailable,
                RuntimeCapabilityReasonCode::AccountBridgeSourceUnproven,
            ) => (
                BadgeTone::Caution,
                t_string!(i18n, models.bridge_unproven_candidate_badge).to_owned(),
            ),
            (
                RuntimeCapabilityState::Unconfigured,
                RuntimeCapabilityReasonCode::ModelKeyMissing,
            ) => (
                BadgeTone::Neutral,
                t_string!(i18n, onboarding.status_unconfigured).to_owned(),
            ),
            (RuntimeCapabilityState::Unsupported, _) => (
                BadgeTone::Neutral,
                t_string!(i18n, onboarding.status_unsupported).to_owned(),
            ),
            _ => (
                BadgeTone::Caution,
                t_string!(i18n, onboarding.status_attention).to_owned(),
            ),
        }
    };

    view! {
        <DialogBody>
            <div
                class="ob-onboarding-steps"
                role="tablist"
                aria-label=move || t_string!(i18n, onboarding.steps_label).to_owned()
                on:keydown=on_tablist_keydown
            >
                {steps
                    .iter()
                    .enumerate()
                    .map(|(index, &step_item)| {
                        let label = move || match step_item {
                            OnboardingStep::Account => t_string!(i18n, onboarding.step1_tab),
                            OnboardingStep::Models => t_string!(i18n, onboarding.step2_tab),
                            OnboardingStep::Computer => t_string!(i18n, onboarding.step3_tab),
                        };
                        view! {
                            <button
                                id=step_item.tab_id()
                                type="button"
                                role="tab"
                                class="ob-onboarding-step"
                                aria-controls="onboarding-step-panel"
                                aria-selected=move || (control.step.get() == step_item).to_string()
                                tabindex=move || if control.step.get() == step_item { "0" } else { "-1" }
                                on:click=move |_| control.step.set(step_item)
                            >
                                <span>{format!("{}. ", index + 1)}</span>
                                <span>{label}</span>
                            </button>
                        }
                    })
                    .collect_view()}
            </div>

            {move || match control.step.get() {
                OnboardingStep::Account => view! {
                    <div
                        id="onboarding-step-panel"
                        class="ob-onboarding-panel"
                        role="tabpanel"
                        aria-labelledby=OnboardingStep::Account.tab_id()
                    >
                        <h3 class="text-base font-semibold text-fg m-0">
                            {move || t!(i18n, onboarding.step1_title)}
                        </h3>
                        <p class="text-sm text-fg-muted m-0">
                            {move || t!(i18n, onboarding.step1_body)}
                        </p>
                        {move || match sdk_policy.get() {
                            SourceSurfacePolicy::Loading => view! {
                                <p class="ob-loading" role="status">{move || t!(i18n, common.loading)}</p>
                            }.into_any(),
                            SourceSurfacePolicy::LoadFailed => view! {
                                <Notice tone=NoticeTone::Error presentation=NoticePresentation::Inline>
                                    {move || t!(i18n, models.capability_load_failed)}
                                </Notice>
                            }.into_any(),
                            SourceSurfacePolicy::ReadOnlyBlocked(reason) => view! {
                                <Notice tone=NoticeTone::Status presentation=NoticePresentation::Inline>
                                    {move || capability_reason_text(i18n.get_locale(), reason)}
                                </Notice>
                            }.into_any(),
                            SourceSurfacePolicy::Interactive { .. } => {
                                #[cfg(target_arch = "wasm32")]
                                {
                                    view! {
                                        {move || {
                                            let primary = gateway_connections
                                                .with(|rows| primary_gateway_connection(rows).cloned());
                                            let state = step1_connection_state(primary.as_ref());
                                            let in_flight = Signal::derive(move || active_login.get().is_some());
                                            let conn_row = primary.map(|conn| {
                                                let (primary_name, secondary) = split_profile_summary(&conn.name);
                                                let primary_name = primary_name.to_owned();
                                                let secondary = secondary.map(str::to_owned);
                                                let is_connected = state == Step1ConnectionState::Connected;
                                                view! {
                                                    <div class="ob-onboarding-row">
                                                        <div class="ob-compact-row-main">
                                                            <strong class="text-sm font-semibold text-fg">{primary_name}</strong>
                                                            {secondary.map(|sub| view! {
                                                                <span class="text-xs text-fg-muted">{sub}</span>
                                                            })}
                                                        </div>
                                                        <Badge tone=if is_connected { BadgeTone::Success } else { BadgeTone::Caution }>
                                                            {move || if is_connected {
                                                                t_string!(i18n, shell.account_connected).to_owned()
                                                            } else {
                                                                t_string!(i18n, shell.account_relogin_needed).to_owned()
                                                            }}
                                                        </Badge>
                                                    </div>
                                                }
                                            });
                                            let show_signin_cta = state != Step1ConnectionState::Connected;
                                            view! {
                                                {conn_row}
                                                {show_signin_cta.then(|| view! {
                                                    <div class="ob-onboarding-actions">
                                                        <Button
                                                            id="onboarding-acosmi-login"
                                                            variant=ButtonVariant::Primary
                                                            size=ButtonSize::Medium
                                                            disabled=Signal::derive(move || login_busy.get() || in_flight.get())
                                                            loading=Signal::derive(move || login_busy.get() && !in_flight.get())
                                                            on_activate=move |_| start_login.run(())
                                                        >
                                                            <IconView icon=Icon::LogIn size=IconSize::Inline />
                                                            <span>{move || t!(i18n, models.gateway_signin_acosmi)}</span>
                                                        </Button>
                                                        <Show when=move || in_flight.get()>
                                                            <Button
                                                                variant=ButtonVariant::DangerText
                                                                size=ButtonSize::Small
                                                                disabled=Signal::derive(move || login_busy.get())
                                                                on_activate=move |_| cancel_login.run(())
                                                            >
                                                                {move || t!(i18n, models.gateway_login_cancel)}
                                                            </Button>
                                                        </Show>
                                                    </div>
                                                    <Show when=move || in_flight.get()>
                                                        <p class="text-xs text-fg-muted m-0" role="status">
                                                            {move || t!(i18n, models.gateway_login_waiting)}
                                                        </p>
                                                    </Show>
                                                })}
                                            }.into_any()
                                        }}
                                        <Show when=move || login_notice.get().is_some()>
                                            {move || login_notice.get().map(render_login_notice)}
                                        </Show>
                                    }.into_any()
                                }
                                #[cfg(not(target_arch = "wasm32"))]
                                {
                                    view! {
                                        <a class="ob-onboarding-link" href="/settings/models">
                                            {move || t!(i18n, models.gateway_signin_acosmi)}
                                        </a>
                                    }.into_any()
                                }
                            }
                        }}
                    </div>
                }.into_any(),

                OnboardingStep::Models => view! {
                    <div
                        id="onboarding-step-panel"
                        class="ob-onboarding-panel"
                        role="tabpanel"
                        aria-labelledby=OnboardingStep::Models.tab_id()
                    >
                        <h3 class="text-base font-semibold text-fg m-0">
                            {move || t!(i18n, onboarding.step2_title)}
                        </h3>
                        <p class="text-sm text-fg-muted m-0">
                            {move || t!(i18n, onboarding.step2_body)}
                        </p>
                        {move || match caps.map_or(HomeModelReadiness::Hidden, RuntimeCapabilitiesDirectory::home_readiness) {
                            HomeModelReadiness::Ready => view! {
                                <Notice tone=NoticeTone::Success presentation=NoticePresentation::Inline>
                                    {move || t!(i18n, onboarding.step2_ready_note)}
                                </Notice>
                            }.into_any(),
                            HomeModelReadiness::Unconfigured => view! {
                                <Notice tone=NoticeTone::Status presentation=NoticePresentation::Inline>
                                    {move || t!(i18n, onboarding.step2_unconfigured_note)}
                                </Notice>
                            }.into_any(),
                            HomeModelReadiness::Hidden => ().into_any(),
                        }}
                        <div class="ob-onboarding-row">
                            <span class="text-sm font-medium text-fg">{move || t!(i18n, models.sdk_gateway_source)}</span>
                            {move || {
                                let status = caps.map_or(RuntimeCapabilitiesStatus::Loading, |dir| dir.status.get());
                                let (tone, text) = source_badge(
                                    status,
                                    caps.and_then(|dir| dir.entry(RuntimeCapabilityId::ModelSdkGateway)),
                                );
                                view! { <Badge tone=tone>{text}</Badge> }
                            }}
                        </div>
                        <div class="ob-onboarding-row">
                            <span class="text-sm font-medium text-fg">{move || t!(i18n, models.custom_source)}</span>
                            {move || {
                                let status = caps.map_or(RuntimeCapabilitiesStatus::Loading, |dir| dir.status.get());
                                let (tone, text) = source_badge(
                                    status,
                                    caps.and_then(|dir| dir.entry(RuntimeCapabilityId::ModelCustomV1)),
                                );
                                view! { <Badge tone=tone>{text}</Badge> }
                            }}
                        </div>
                        <div class="ob-onboarding-row">
                            <span class="text-sm font-medium text-fg">{move || t!(i18n, models.account_bridge_source)}</span>
                            {move || {
                                let status = caps.map_or(RuntimeCapabilitiesStatus::Loading, |dir| dir.status.get());
                                let (tone, text) = source_badge(
                                    status,
                                    caps.and_then(|dir| dir.entry(RuntimeCapabilityId::ModelAccountBridge)),
                                );
                                view! { <Badge tone=tone>{text}</Badge> }
                            }}
                        </div>
                        <div class="ob-onboarding-actions">
                            <a
                                class="ob-onboarding-link"
                                href="/settings/models"
                                on:click=move |_| control.dismiss()
                            >
                                <IconView icon=Icon::Box size=IconSize::Inline />
                                <span>{move || t!(i18n, onboarding.step2_open_models)}</span>
                            </a>
                            <Button
                                variant=ButtonVariant::Chip
                                size=ButtonSize::Small
                                on_activate=move |_| {
                                    if let Some(dir) = caps {
                                        dir.reload();
                                    }
                                }
                            >
                                <IconView icon=Icon::RefreshCw size=IconSize::Inline />
                                <span>{move || t!(i18n, onboarding.recheck)}</span>
                            </Button>
                        </div>
                    </div>
                }.into_any(),

                OnboardingStep::Computer => view! {
                    <div
                        id="onboarding-step-panel"
                        class="ob-onboarding-panel"
                        role="tabpanel"
                        aria-labelledby=OnboardingStep::Computer.tab_id()
                    >
                        <h3 class="text-base font-semibold text-fg m-0">
                            {move || t!(i18n, onboarding.step3_title)}
                        </h3>
                        <p class="text-sm text-fg-muted m-0">
                            {move || t!(i18n, onboarding.step3_body)}
                        </p>
                        {move || match native_policy.get() {
                            NativeSurfacePolicy::Hidden => ().into_any(),
                            NativeSurfacePolicy::Loading => view! {
                                <p class="ob-loading" role="status">{move || t!(i18n, common.loading)}</p>
                            }.into_any(),
                            NativeSurfacePolicy::LoadFailed => view! {
                                <Notice tone=NoticeTone::Error presentation=NoticePresentation::Inline>
                                    {move || t!(i18n, models.capability_load_failed)}
                                </Notice>
                            }.into_any(),
                            NativeSurfacePolicy::Interactive => view! {
                                <div class="ob-onboarding-row">
                                    <span class="text-sm font-medium text-fg">
                                        {move || t!(i18n, onboarding.step3_accessibility_label)}
                                    </span>
                                    <Badge tone=BadgeTone::Success>
                                        {move || t!(i18n, onboarding.status_ready)}
                                    </Badge>
                                </div>
                            }.into_any(),
                            NativeSurfacePolicy::RequestAccessibilityPermission => view! {
                                <div class="ob-onboarding-row">
                                    <span class="text-sm font-medium text-fg">
                                        {move || t!(i18n, onboarding.step3_accessibility_label)}
                                    </span>
                                    <Badge tone=BadgeTone::Caution>
                                        {move || t!(i18n, onboarding.step3_permission_needed)}
                                    </Badge>
                                </div>
                                <div class="ob-onboarding-actions">
                                    <Button
                                        id="onboarding-request-accessibility"
                                        variant=ButtonVariant::Primary
                                        size=ButtonSize::Medium
                                        loading=permission_busy
                                        disabled=permission_busy
                                        on_activate=request_accessibility
                                    >
                                        <IconView icon=Icon::ShieldCheck size=IconSize::Inline />
                                        <span>{move || t!(i18n, onboarding.step3_open_accessibility)}</span>
                                    </Button>
                                    <Button
                                        variant=ButtonVariant::Chip
                                        size=ButtonSize::Small
                                        disabled=permission_busy
                                        on_activate=move |_| {
                                            _ = permission_feedback.try_set(None);
                                            if let Some(dir) = caps {
                                                dir.reload();
                                            }
                                        }
                                    >
                                        <IconView icon=Icon::RefreshCw size=IconSize::Inline />
                                        <span>{move || t!(i18n, onboarding.recheck)}</span>
                                    </Button>
                                </div>
                            }.into_any(),
                            NativeSurfacePolicy::SourceUnprovenReadOnly => view! {
                                <Notice tone=NoticeTone::Caution presentation=NoticePresentation::Inline>
                                    {move || t!(i18n, onboarding.step3_source_unproven)}
                                </Notice>
                            }.into_any(),
                            NativeSurfacePolicy::ReadOnlyBlocked(reason) => view! {
                                <Notice tone=NoticeTone::Status presentation=NoticePresentation::Inline>
                                    {move || native_capability_reason_text(i18n.get_locale(), reason)}
                                </Notice>
                            }.into_any(),
                        }}
                        <Show when=move || {
                            native_policy.get() != NativeSurfacePolicy::Interactive
                                && permission_feedback.get().is_some()
                        }>
                            {move || permission_feedback.get().map(|(tone, text)| view! {
                                <Notice tone=tone presentation=NoticePresentation::Inline>
                                    {text}
                                </Notice>
                            })}
                        </Show>
                        <div class="ob-onboarding-row">
                            <span class="text-sm font-medium text-fg">
                                {move || t!(i18n, onboarding.step3_browser_label)}
                            </span>
                            {move || {
                                let ready = caps
                                    .and_then(|dir| dir.entry(RuntimeCapabilityId::BrowserControl))
                                    .is_some_and(|e| e.state() == RuntimeCapabilityState::Ready);
                                if ready {
                                    view! {
                                        <Badge tone=BadgeTone::Success>
                                            {move || t!(i18n, onboarding.status_ready)}
                                        </Badge>
                                    }
                                } else {
                                    view! {
                                        <Badge tone=BadgeTone::Neutral>
                                            {move || t!(i18n, onboarding.step3_browser_not_enabled)}
                                        </Badge>
                                    }
                                }
                            }}
                        </div>
                    </div>
                }.into_any(),
            }}
        </DialogBody>
        <DialogFooter>
            <Button
                id="onboarding-skip"
                variant=ButtonVariant::Ghost
                size=ButtonSize::Medium
                on_activate=move |_| control.dismiss()
            >
                {move || t!(i18n, onboarding.skip)}
            </Button>
            <div class="ob-onboarding-footer-end">
                <Show when=move || has_prev.get()>
                    <Button
                        variant=ButtonVariant::Chip
                        size=ButtonSize::Medium
                        on_activate=go_prev
                    >
                        {move || t!(i18n, onboarding.back)}
                    </Button>
                </Show>
                <Show
                    when=move || has_next.get()
                    fallback=move || view! {
                        <Button
                            id="onboarding-finish"
                            variant=ButtonVariant::Primary
                            size=ButtonSize::Medium
                            on_activate=move |_| control.dismiss()
                        >
                            {move || t!(i18n, onboarding.finish)}
                        </Button>
                    }
                >
                    <Button
                        id="onboarding-next"
                        variant=ButtonVariant::Primary
                        size=ButtonSize::Medium
                        on_activate=go_next
                    >
                        {move || t!(i18n, onboarding.next)}
                    </Button>
                </Show>
            </div>
        </DialogFooter>
    }
}

#[cfg(test)]
mod tests {
    use openmybot_contracts::sdk_gateway_login::SdkGatewayConnectionState;

    use super::*;

    fn cap(id: RuntimeCapabilityId, reason: RuntimeCapabilityReasonCode) -> RuntimeCapabilityEntry {
        RuntimeCapabilityEntry::try_new(id, reason.state(), reason).expect("closed capability")
    }

    #[test]
    fn host_steps_skip_desktop_computer_step_on_web_and_server() {
        assert_eq!(
            onboarding_steps_for_host(true),
            &[
                OnboardingStep::Account,
                OnboardingStep::Models,
                OnboardingStep::Computer
            ]
        );
        assert_eq!(
            onboarding_steps_for_host(false),
            &[OnboardingStep::Account, OnboardingStep::Models]
        );
    }

    #[test]
    fn step1_connection_state_never_claims_connected_for_inoperable_connections() {
        let ready = SdkGatewayConnectionSummary {
            connection_id: "01234567-89ab-4def-8123-456789abcdef".to_owned(),
            revision: 1,
            name: "Alice · alice@example.com".to_owned(),
            state: SdkGatewayConnectionState::Ready,
            enabled: true,
            needs_login: false,
        };
        let auth_required = SdkGatewayConnectionSummary {
            state: SdkGatewayConnectionState::AuthRequired,
            needs_login: true,
            ..ready.clone()
        };
        let disabled = SdkGatewayConnectionSummary {
            enabled: false,
            ..ready.clone()
        };

        assert_eq!(
            step1_connection_state(None),
            Step1ConnectionState::Disconnected
        );
        assert_eq!(
            step1_connection_state(Some(&ready)),
            Step1ConnectionState::Connected
        );
        assert_eq!(
            step1_connection_state(Some(&auth_required)),
            Step1ConnectionState::ReauthRequired
        );
        assert_eq!(
            step1_connection_state(Some(&disabled)),
            Step1ConnectionState::ReauthRequired
        );
    }

    #[test]
    fn auto_open_triggers_only_on_fresh_empty_unconfigured_workspaces_and_never_after_setup() {
        let custom_unconf = cap(
            RuntimeCapabilityId::ModelCustomV1,
            RuntimeCapabilityReasonCode::ModelKeyMissing,
        );
        let sdk_unconf = cap(
            RuntimeCapabilityId::ModelSdkGateway,
            RuntimeCapabilityReasonCode::ModelKeyMissing,
        );
        let bridge_unproven = cap(
            RuntimeCapabilityId::ModelAccountBridge,
            RuntimeCapabilityReasonCode::AccountBridgeSourceUnproven,
        );
        let bridge_blocked = cap(
            RuntimeCapabilityId::ModelAccountBridge,
            RuntimeCapabilityReasonCode::AccountBridgeSourceBlocked,
        );
        let sdk_unsupported = cap(
            RuntimeCapabilityId::ModelSdkGateway,
            RuntimeCapabilityReasonCode::PlatformUnimplemented,
        );
        let bridge_unsupported = cap(
            RuntimeCapabilityId::ModelAccountBridge,
            RuntimeCapabilityReasonCode::PlatformUnimplemented,
        );

        // Fresh Desktop Local (custom+sdk unconfigured, verified unproven bridge, no channels) -> auto-open
        assert!(should_auto_open_onboarding(
            false,
            false,
            RuntimeCapabilitiesStatus::Ready,
            OnboardingHistoryStatus::Empty,
            Some(custom_unconf),
            Some(sdk_unconf),
            Some(bridge_unproven),
        ));

        // Fresh Server (custom unconfigured, sdk/bridge unsupported, no channels) -> auto-open
        assert!(should_auto_open_onboarding(
            false,
            false,
            RuntimeCapabilitiesStatus::Ready,
            OnboardingHistoryStatus::Empty,
            Some(custom_unconf),
            Some(sdk_unsupported),
            Some(bridge_unsupported),
        ));

        // Dismissed or already evaluated -> suppressed
        assert!(!should_auto_open_onboarding(
            true,
            false,
            RuntimeCapabilitiesStatus::Ready,
            OnboardingHistoryStatus::Empty,
            Some(custom_unconf),
            Some(sdk_unconf),
            Some(bridge_unproven),
        ));
        assert!(!should_auto_open_onboarding(
            false,
            true,
            RuntimeCapabilitiesStatus::Ready,
            OnboardingHistoryStatus::Empty,
            Some(custom_unconf),
            Some(sdk_unconf),
            Some(bridge_unproven),
        ));

        // Existing conversation history or failed/loading reads -> suppressed
        for history in [
            OnboardingHistoryStatus::Loading,
            OnboardingHistoryStatus::HasHistory,
            OnboardingHistoryStatus::Failed,
        ] {
            assert!(!should_auto_open_onboarding(
                false,
                false,
                RuntimeCapabilitiesStatus::Ready,
                history,
                Some(custom_unconf),
                Some(sdk_unconf),
                Some(bridge_unproven),
            ));
        }

        // Any configured/connected model source (Ready, Provider*, ModelKeyUnproven, ConfigurationInvalid) -> permanently suppressed
        for reason in [
            RuntimeCapabilityReasonCode::CurrentChecksAvailable,
            RuntimeCapabilityReasonCode::ProviderUnproven,
            RuntimeCapabilityReasonCode::ProviderExpired,
            RuntimeCapabilityReasonCode::ProviderDisconnected,
            RuntimeCapabilityReasonCode::ModelKeyUnproven,
            RuntimeCapabilityReasonCode::ConfigurationInvalid,
        ] {
            let sdk_configured = cap(RuntimeCapabilityId::ModelSdkGateway, reason);
            assert!(!should_auto_open_onboarding(
                false,
                false,
                RuntimeCapabilitiesStatus::Ready,
                OnboardingHistoryStatus::Empty,
                Some(custom_unconf),
                Some(sdk_configured),
                Some(bridge_unproven),
            ));
        }

        // Host with zero genuinely configurable model sources (even with AccountBridgeSourceBlocked) -> never auto-pops
        assert!(!should_auto_open_onboarding(
            false,
            false,
            RuntimeCapabilitiesStatus::Ready,
            OnboardingHistoryStatus::Empty,
            Some(cap(
                RuntimeCapabilityId::ModelCustomV1,
                RuntimeCapabilityReasonCode::PlatformUnimplemented,
            )),
            Some(sdk_unsupported),
            Some(bridge_blocked),
        ));
        assert!(!should_auto_open_onboarding(
            false,
            false,
            RuntimeCapabilitiesStatus::Ready,
            OnboardingHistoryStatus::Empty,
            Some(cap(
                RuntimeCapabilityId::ModelCustomV1,
                RuntimeCapabilityReasonCode::PlatformUnimplemented,
            )),
            Some(sdk_unsupported),
            Some(bridge_unsupported),
        ));

        assert_eq!(
            ONBOARDING_DISMISSED_STORAGE_KEY,
            "wrokbot.onboarding.dismissed.v1"
        );
        Owner::new().with(|| {
            OnboardingControl::provide();
            let control = use_onboarding();
            control.set_history_status(OnboardingHistoryStatus::Empty);
            assert_eq!(
                control.history_status.get_untracked(),
                OnboardingHistoryStatus::Empty
            );
            control.open_guide();
            assert!(control.open.get_untracked());
            control.dismiss();
            assert!(!control.open.get_untracked());
        });
    }
}
