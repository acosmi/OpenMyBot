//! Authenticated account state shared by Zone 2 Account Card, Zone 1 rail fallback, and mobile
//! Sheet footer (`UI v5.3 V53-12`).
//!
//! Desktop Local keeps model-gateway account summary strictly separate from host OS `AuthContext`:
//! the Zone 2 card shows the enrolled Acosmi SDK gateway connection (or a 1-click sign-in CTA) and
//! fetches `GET /api/me/sdk-gateway-connections/{id}/quota-summary` strictly on demand when the
//! user opens the popover (zero background polling). Server mode renders `CurrentUser`.

use leptos::prelude::*;
use openmybot_contracts::people::CurrentUser;
use openmybot_contracts::runtime_capabilities::RuntimeCapabilityId;
#[cfg(any(target_arch = "wasm32", test))]
use openmybot_contracts::sdk_gateway_login::{
    SdkGatewayConnectionState, SdkGatewayConnectionSummary, SdkGatewayLogin, SdkGatewayLoginState,
};
#[cfg(target_arch = "wasm32")]
use openmybot_contracts::sdk_gateway_model_catalog::SdkGatewayQuotaSummaryResponse;

#[cfg(target_arch = "wasm32")]
use crate::api::desktop_transport::is_tauri_host;
#[cfg(target_arch = "wasm32")]
use crate::api::{
    begin_sdk_gateway_login, cancel_sdk_gateway_login, get_sdk_gateway_login,
    get_sdk_gateway_quota_summary, list_sdk_gateway_connections, load_current_user,
    load_session_status, require_admin_status, sign_out_current_session,
};
#[cfg(target_arch = "wasm32")]
use crate::features::settings::models::sdk_gateway::{
    LOGIN_POLL_FAST_MS, LOGIN_POLL_WAITING_MS, LoginPollGate, PollDecision,
    install_login_resume_wake, poll_step_decision, render_quota_summary_card,
    trigger_sdk_gateway_prewarm,
};
use crate::i18n::{t, t_string, use_i18n};
use crate::icons::Icon;
use crate::local_confirmation::{LocalConfirmationControl, account_menu_shows_local_confirmation};
use crate::preferences::PreferenceSaveStatus;
#[cfg(target_arch = "wasm32")]
use crate::primitives::timing::schedule_timeout;
use crate::primitives::{
    Avatar, AvatarSize, Button, ButtonSize, ButtonVariant, IconSize, IconView, LocaleSwitch,
    Notice, NoticePresentation, NoticeTone, ThemeToggle,
};
use crate::runtime_capabilities::RuntimeCapabilitiesDirectory;
#[cfg(target_arch = "wasm32")]
use crate::runtime_capabilities::{SourceSurfacePolicy, source_surface_policy};

/// Mount-scoped account and admin visibility projection owned by `AppLayout`.
#[derive(Clone, Copy)]
pub(crate) struct ShellAccount {
    pub(crate) current_user: RwSignal<Option<CurrentUser>>,
    pub(crate) revocable: RwSignal<bool>,
    pub(crate) account_error: RwSignal<bool>,
    pub(crate) admin_visible: RwSignal<bool>,
    pub(crate) sign_out_pending: RwSignal<bool>,
    pub(crate) sign_out_error: RwSignal<bool>,
}

impl ShellAccount {
    /// Load user, session revocability, and admin visibility once for the authenticated mount.
    pub(crate) fn provide() {
        let account = Self {
            current_user: RwSignal::new(None),
            revocable: RwSignal::new(false),
            account_error: RwSignal::new(false),
            admin_visible: RwSignal::new(false),
            sign_out_pending: RwSignal::new(false),
            sign_out_error: RwSignal::new(false),
        };
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let (user, session, admin) = futures_util::join!(
                load_current_user(),
                load_session_status(),
                require_admin_status()
            );
            match user {
                Ok(user) => account.current_user.set(Some(user)),
                Err(_) => account.account_error.set(true),
            }
            match session {
                Ok(session) => account.revocable.set(session.revocable),
                Err(_) => account.account_error.set(true),
            }
            account.admin_visible.set(admin.is_ok());
        });
        provide_context(account);
    }

    pub(crate) fn sign_out(self) {
        if self.sign_out_pending.get_untracked() {
            return;
        }
        self.sign_out_pending.set(true);
        self.sign_out_error.set(false);
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            match sign_out_current_session().await {
                Ok(()) => {
                    if let Some(window) = web_sys::window() {
                        _ = window.location().set_href("/sign");
                    }
                }
                Err(_) => {
                    self.sign_out_pending.set(false);
                    self.sign_out_error.set(true);
                }
            }
        });
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.sign_out_pending.set(false);
            self.sign_out_error.set(true);
        }
    }
}

pub(crate) fn use_shell_account() -> ShellAccount {
    expect_context::<ShellAccount>()
}

/// Split a sanitized `"Display · email@example.com"` profile summary backfilled by `R494` into
/// primary and secondary display lines without mutating single-field names.
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn split_profile_summary(raw: &str) -> (&str, Option<&str>) {
    if let Some((left, right)) = raw.split_once(" · ") {
        let primary = left.trim();
        let secondary = right.trim();
        if !primary.is_empty() && !secondary.is_empty() {
            return (primary, Some(secondary));
        }
    }
    (raw.trim(), None)
}

/// True iff an SDK gateway connection is operable for on-demand quota summary reads.
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn gateway_connection_operable(conn: &SdkGatewayConnectionSummary) -> bool {
    conn.state == SdkGatewayConnectionState::Ready && conn.enabled && !conn.needs_login
}

/// Choose the primary SDK gateway connection for the Zone 2 Account Card: prefers the first
/// operable ready connection, falling back to the first persisted connection if re-login is needed.
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn primary_gateway_connection(
    connections: &[SdkGatewayConnectionSummary],
) -> Option<&SdkGatewayConnectionSummary> {
    connections
        .iter()
        .find(|row| gateway_connection_operable(row))
        .or_else(|| connections.first())
}

#[cfg(target_arch = "wasm32")]
#[derive(Clone, Debug, PartialEq, Eq)]
enum CardQuotaState {
    Idle,
    Loading,
    Ready(Box<SdkGatewayQuotaSummaryResponse>),
    Failed,
}

#[cfg(any(target_arch = "wasm32", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CardLoginNotice {
    State(SdkGatewayLoginState),
    #[cfg_attr(not(test), allow(dead_code))]
    ConfirmRefresh,
    FreshAuthRequired,
    Failed,
}

#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) const fn card_login_error_notice(error: crate::api::ApiError) -> CardLoginNotice {
    match error {
        crate::api::ApiError::LocalConfirmationRequired
        | crate::api::ApiError::Forbidden
        | crate::api::ApiError::Unauthorized => CardLoginNotice::FreshAuthRequired,
        _ => CardLoginNotice::Failed,
    }
}

#[cfg(test)]
#[must_use]
pub(crate) fn card_login_refresh_notice<T>(
    result: &Result<T, crate::api::ApiError>,
) -> Option<CardLoginNotice> {
    match result {
        Err(crate::api::ApiError::LocalConfirmationRequired) => {
            Some(CardLoginNotice::ConfirmRefresh)
        }
        Ok(_) | Err(_) => None,
    }
}

#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn should_clear_card_login_on_cancel(
    result: &Result<SdkGatewayLogin, crate::api::ApiError>,
) -> bool {
    matches!(result, Ok(_) | Err(crate::api::ApiError::NotFound))
}

/// Zone 2 full-width Account Card (`compact_rail = false`) or Zone 1 rail-collapsed fallback
/// (`compact_rail = true`).
#[component]
pub(crate) fn AccountMenu(#[prop(optional)] compact_rail: bool) -> impl IntoView {
    let i18n = use_i18n();
    let account = use_shell_account();
    let caps = use_context::<RuntimeCapabilitiesDirectory>();
    let local_confirmation = use_context::<LocalConfirmationControl>();
    #[cfg(target_arch = "wasm32")]
    let desktop = is_tauri_host();
    #[cfg(not(target_arch = "wasm32"))]
    let desktop = false;

    let show_local_confirmation = Signal::derive(move || {
        account_menu_shows_local_confirmation(
            desktop,
            caps.and_then(|dir| dir.entry(RuntimeCapabilityId::LocalConfirmation)),
        )
    });
    let locale_id = if compact_rail {
        "rail-locale-switch"
    } else {
        "sidebar-locale-switch"
    };
    let pref_prefix = if compact_rail {
        "rail-preferences-editor"
    } else {
        "sidebar-preferences-editor"
    };

    #[cfg(target_arch = "wasm32")]
    let gateway_connections = RwSignal::new(Vec::<SdkGatewayConnectionSummary>::new());
    #[cfg(target_arch = "wasm32")]
    let quota_state = RwSignal::new(CardQuotaState::Idle);
    #[cfg(target_arch = "wasm32")]
    let quota_connection_id = RwSignal::new(None::<String>);
    #[cfg(target_arch = "wasm32")]
    let quota_epoch = RwSignal::new(0_u64);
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

    #[cfg(target_arch = "wasm32")]
    on_cleanup(move || {
        poll_epoch.try_update(|epoch| *epoch = epoch.saturating_add(1));
        poll_gate.reset();
        quota_epoch.try_update(|epoch| *epoch = epoch.saturating_add(1));
    });

    #[cfg(target_arch = "wasm32")]
    let sdk_interactive = Signal::derive(move || {
        desktop
            && caps.is_some_and(|dir| {
                matches!(
                    source_surface_policy(
                        dir.status.get(),
                        dir.entry(RuntimeCapabilityId::ModelSdkGateway),
                    ),
                    SourceSurfacePolicy::Interactive { .. }
                )
            })
    });

    #[cfg(target_arch = "wasm32")]
    {
        let read_epoch = RwSignal::new(0_u64);
        Effect::new(move |_| {
            let interactive = sdk_interactive.get();
            let _catalog_epoch = caps.map(|dir| dir.v2_catalog_epoch.get());
            if !interactive {
                gateway_connections.set(Vec::new());
                quota_connection_id.set(None);
                quota_epoch.update(|e| *e = e.saturating_add(1));
                quota_state.set(CardQuotaState::Idle);
                return;
            }
            let epoch = read_epoch.get_untracked().saturating_add(1);
            read_epoch.set(epoch);
            leptos::task::spawn_local_scoped_with_cancellation(async move {
                if let Ok(list) = list_sdk_gateway_connections().await
                    && read_epoch.try_get_untracked() == Some(epoch)
                {
                    let next_operable_id = primary_gateway_connection(&list.connections)
                        .filter(|row| gateway_connection_operable(row))
                        .map(|row| row.connection_id.clone());
                    let needs_prewarm = next_operable_id.is_none();
                    if quota_connection_id.get_untracked() != next_operable_id {
                        quota_connection_id.set(next_operable_id);
                        quota_epoch.update(|e| *e = e.saturating_add(1));
                        quota_state.set(CardQuotaState::Idle);
                    }
                    if needs_prewarm {
                        trigger_sdk_gateway_prewarm();
                    }
                    gateway_connections.set(list.connections);
                }
            });
        });
    }

    #[cfg(target_arch = "wasm32")]
    let load_quota_on_open = move |event: leptos::ev::Event| {
        use wasm_bindgen::JsCast as _;
        if !desktop {
            return;
        }
        let opened = event
            .target()
            .and_then(|target| target.dyn_into::<web_sys::HtmlDetailsElement>().ok())
            .is_some_and(|details| details.open());
        if !opened {
            return;
        }
        if login_notice.get_untracked() == Some(CardLoginNotice::ConfirmRefresh) {
            login_notice.set(None);
        }
        let Some(conn_id) = gateway_connections.with_untracked(|rows| {
            primary_gateway_connection(rows)
                .filter(|row| gateway_connection_operable(row))
                .map(|row| row.connection_id.clone())
        }) else {
            quota_connection_id.set(None);
            quota_state.set(CardQuotaState::Idle);
            return;
        };
        quota_connection_id.set(Some(conn_id.clone()));
        let epoch = quota_epoch.get_untracked().saturating_add(1);
        quota_epoch.set(epoch);
        quota_state.set(CardQuotaState::Loading);
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let result = get_sdk_gateway_quota_summary(&conn_id).await;
            if quota_epoch.try_get_untracked() != Some(epoch) {
                return;
            }
            match result {
                Ok(summary) => _ = quota_state.try_set(CardQuotaState::Ready(Box::new(summary))),
                Err(_) => _ = quota_state.try_set(CardQuotaState::Failed),
            }
        });
    };

    #[cfg(target_arch = "wasm32")]
    let finalize_card_enrolled = UnsyncCallback::new(move |enrolled_id: String| {
        leptos::task::spawn_local_scoped_with_cancellation(async move {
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
                gateway_connections.set(list.connections);
            }
            if let Some(dir) = caps {
                dir.record_sdk_gateway_enrolled_syncing(enrolled_id, enrolled_rev);
            }
        });
    });

    #[cfg(target_arch = "wasm32")]
    #[allow(clippy::too_many_arguments)]
    fn schedule_card_poll(
        delay_ms: i32,
        login_id: String,
        expected_epoch: u64,
        poll_epoch: RwSignal<u64>,
        poll_gate: LoginPollGate,
        active_login: RwSignal<Option<SdkGatewayLogin>>,
        login_notice: RwSignal<Option<CardLoginNotice>>,
        caps: Option<RuntimeCapabilitiesDirectory>,
        finalize_card_enrolled: UnsyncCallback<String>,
    ) {
        let Some(timer_gen) = poll_gate.next_timer_generation() else {
            return;
        };
        schedule_timeout(delay_ms, move || {
            if !poll_gate.is_timer_current(timer_gen) {
                return;
            }
            poll_card_login(
                login_id,
                expected_epoch,
                false,
                poll_epoch,
                poll_gate,
                active_login,
                login_notice,
                caps,
                finalize_card_enrolled,
            );
        });
    }

    #[cfg(target_arch = "wasm32")]
    #[allow(clippy::too_many_arguments)]
    fn poll_card_login(
        login_id: String,
        expected_epoch: u64,
        final_poll_done: bool,
        poll_epoch: RwSignal<u64>,
        poll_gate: LoginPollGate,
        active_login: RwSignal<Option<SdkGatewayLogin>>,
        login_notice: RwSignal<Option<CardLoginNotice>>,
        caps: Option<RuntimeCapabilitiesDirectory>,
        finalize_card_enrolled: UnsyncCallback<String>,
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
                            active_login.set(Some(snapshot));
                            if wake_again {
                                poll_card_login(
                                    login_id,
                                    expected_epoch,
                                    false,
                                    poll_epoch,
                                    poll_gate,
                                    active_login,
                                    login_notice,
                                    caps,
                                    finalize_card_enrolled,
                                );
                            } else {
                                schedule_card_poll(
                                    delay_ms,
                                    login_id,
                                    expected_epoch,
                                    poll_epoch,
                                    poll_gate,
                                    active_login,
                                    login_notice,
                                    caps,
                                    finalize_card_enrolled,
                                );
                            }
                        }
                        PollDecision::FinalPoll => {
                            active_login.set(Some(snapshot));
                            poll_card_login(
                                login_id,
                                expected_epoch,
                                true,
                                poll_epoch,
                                poll_gate,
                                active_login,
                                login_notice,
                                caps,
                                finalize_card_enrolled,
                            );
                        }
                        PollDecision::StopTimedOut => {
                            poll_epoch.try_update(|e| *e = e.saturating_add(1));
                            poll_gate.reset();
                            active_login.set(None);
                            login_notice
                                .set(Some(CardLoginNotice::State(SdkGatewayLoginState::Expired)));
                            if let Some(dir) = caps {
                                dir.reload();
                            }
                        }
                        PollDecision::Stop(terminal) => {
                            poll_epoch.try_update(|e| *e = e.saturating_add(1));
                            poll_gate.reset();
                            active_login.set(None);
                            if terminal == SdkGatewayLoginState::Enrolled {
                                if let Some(conn_id) = snapshot.connection_id {
                                    finalize_card_enrolled.run(conn_id);
                                } else if let Some(dir) = caps {
                                    dir.bump_v2_catalog();
                                    dir.reload();
                                }
                            } else {
                                login_notice.set(Some(CardLoginNotice::State(terminal)));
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
                    active_login.set(None);
                    login_notice.set(Some(CardLoginNotice::Failed));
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
            poll_card_login(
                login.login_id,
                epoch,
                false,
                poll_epoch,
                poll_gate,
                active_login,
                login_notice,
                caps,
                finalize_card_enrolled,
            );
        }),
    );

    #[cfg(target_arch = "wasm32")]
    let start_acosmi_login = UnsyncCallback::new(move |()| {
        if login_busy.get_untracked() || active_login.get_untracked().is_some() {
            return;
        }
        login_busy.set(true);
        login_notice.set(None);
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let result = begin_sdk_gateway_login("").await;
            login_busy.set(false);
            match result {
                Ok(login) => {
                    poll_gate.reset();
                    let next_epoch = poll_epoch.get_untracked().saturating_add(1);
                    poll_epoch.set(next_epoch);
                    let login_id = login.login_id.clone();
                    if login.state.is_terminal() {
                        active_login.set(None);
                        if login.state == SdkGatewayLoginState::Enrolled
                            && let Some(conn_id) = login.connection_id
                        {
                            finalize_card_enrolled.run(conn_id);
                        } else {
                            login_notice.set(Some(CardLoginNotice::State(login.state)));
                        }
                    } else {
                        active_login.set(Some(login));
                        schedule_card_poll(
                            LOGIN_POLL_FAST_MS,
                            login_id,
                            next_epoch,
                            poll_epoch,
                            poll_gate,
                            active_login,
                            login_notice,
                            caps,
                            finalize_card_enrolled,
                        );
                    }
                }
                Err(error) => {
                    crate::local_confirmation::prompt_if_required(local_confirmation, error);
                    login_notice.set(Some(card_login_error_notice(error)));
                }
            }
        });
    });

    #[cfg(target_arch = "wasm32")]
    let cancel_acosmi_login = UnsyncCallback::new(move |()| {
        let Some(current) = active_login.get_untracked() else {
            return;
        };
        if login_busy.get_untracked() {
            return;
        }
        login_busy.set(true);
        let cancel_epoch = poll_epoch.get_untracked().saturating_add(1);
        poll_epoch.set(cancel_epoch);
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let result = cancel_sdk_gateway_login(&current.login_id).await;
            login_busy.set(false);
            if should_clear_card_login_on_cancel(&result) {
                active_login.set(None);
            }
            match result {
                Ok(login) => {
                    if login.state == SdkGatewayLoginState::Enrolled
                        && let Some(conn_id) = login.connection_id
                    {
                        finalize_card_enrolled.run(conn_id);
                    } else {
                        login_notice.set(Some(CardLoginNotice::State(login.state)));
                    }
                }
                Err(error) => {
                    crate::local_confirmation::prompt_if_required(local_confirmation, error);
                    login_notice.set(Some(card_login_error_notice(error)));
                    if error != crate::api::ApiError::NotFound && !current.state.is_terminal() {
                        poll_gate.reset();
                        schedule_card_poll(
                            LOGIN_POLL_WAITING_MS,
                            current.login_id,
                            cancel_epoch,
                            poll_epoch,
                            poll_gate,
                            active_login,
                            login_notice,
                            caps,
                            finalize_card_enrolled,
                        );
                    }
                }
            }
        });
    });

    let render_panel_body = move || {
        view! {
            <div class="ob-account-panel">
                {#[cfg(target_arch = "wasm32")]
                {
                    move || {
                        if !desktop {
                            return ().into_any();
                        }
                        let Some(conn) = gateway_connections
                            .with(|rows| primary_gateway_connection(rows).cloned())
                        else {
                            return ().into_any();
                        };
                        let (primary_name, secondary_opt) = split_profile_summary(&conn.name);
                        let primary_name = primary_name.to_owned();
                        let secondary_text = secondary_opt.map(str::to_owned);
                        view! {
                            <div class="ob-account-quota">
                                <strong class="text-sm font-semibold text-fg truncate">{primary_name}</strong>
                                {secondary_text.map(|sub| view! {
                                    <span class="text-xs text-fg-muted truncate">{sub}</span>
                                })}
                                {move || match quota_state.get() {
                                    CardQuotaState::Idle => ().into_any(),
                                    CardQuotaState::Loading => view! {
                                        <p class="text-xs text-fg-muted m-0" role="status">
                                            {move || t!(i18n, common.loading)}
                                        </p>
                                    }.into_any(),
                                    CardQuotaState::Failed => view! {
                                        <Notice tone=NoticeTone::Caution presentation=NoticePresentation::Inline>
                                            {move || t!(i18n, models.gateway_quota_load_failed)}
                                        </Notice>
                                    }.into_any(),
                                    CardQuotaState::Ready(summary) => {
                                        render_quota_summary_card(i18n.get_locale(), &summary)
                                    }
                                }}
                            </div>
                        }
                        .into_any()
                    }
                }}
                <a class="ob-account-link" href="/settings/models">
                    <IconView icon=Icon::Box size=IconSize::Inline />
                    <span>{move || t!(i18n, shell.manage_models)}</span>
                </a>
                <div class="ob-sidebar-preferences">
                    <ThemeToggle />
                    <LocaleSwitch id=locale_id />
                    <PreferenceSaveStatus id_prefix=pref_prefix />
                </div>
                <Show when=move || show_local_confirmation.get()>
                    <Button
                        variant=ButtonVariant::Chip
                        size=ButtonSize::Medium
                        on_activate=move |_| {
                            if let Some(control) = local_confirmation {
                                control.prompt();
                            }
                        }
                    >
                        <IconView icon=Icon::ShieldCheck size=IconSize::Inline />
                        <span>{move || t!(i18n, local_confirmation.account_action)}</span>
                    </Button>
                </Show>
                <Show when=move || account.revocable.get()>
                    <Button
                        variant=ButtonVariant::DangerText
                        size=ButtonSize::Medium
                        loading=account.sign_out_pending
                        on_activate=move |_| account.sign_out()
                    >
                        <IconView icon=Icon::LogOut size=IconSize::Inline />
                        <span>{move || t!(i18n, auth.sign_out)}</span>
                    </Button>
                </Show>
                <Show when=move || account.sign_out_error.get()>
                    <Notice tone=NoticeTone::Error presentation=NoticePresentation::Inline>
                        {move || t!(i18n, auth.sign_out_error)}
                    </Notice>
                </Show>
                <Show when=move || account.account_error.get()>
                    <Notice tone=NoticeTone::Error presentation=NoticePresentation::Inline>
                        {move || t!(i18n, account.load_failed)}
                    </Notice>
                </Show>
            </div>
        }
    };

    #[cfg(target_arch = "wasm32")]
    let show_desktop_signin_card = Signal::derive(move || {
        !compact_rail
            && sdk_interactive.get()
            && gateway_connections.with(|rows| primary_gateway_connection(rows).is_none())
    });
    #[cfg(not(target_arch = "wasm32"))]
    let show_desktop_signin_card = Signal::derive(|| false);

    let panel_unauth = render_panel_body;
    let panel_card = render_panel_body;

    #[cfg(target_arch = "wasm32")]
    let render_login_notice = move |notice: CardLoginNotice| {
        let (tone, text) = match notice {
            CardLoginNotice::ConfirmRefresh => (
                NoticeTone::Status,
                t_string!(i18n, models.gateway_login_enrolled_confirm_refresh),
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

    view! {
        <Show
            when=move || show_desktop_signin_card.get()
            fallback=move || {
                view! {
                    <div class="ob-account-card-wrap">
                        {#[cfg(target_arch = "wasm32")]
                        {
                            move || {
                                (!compact_rail
                                    && login_notice.get() == Some(CardLoginNotice::ConfirmRefresh))
                                .then(|| render_login_notice(CardLoginNotice::ConfirmRefresh))
                            }
                        }}
                        <details
                            class="ob-account-disclosure"
                            data-card=(!compact_rail).then_some("true")
                            on:keydown=crate::primitives::dismiss_disclosure
                            on:click=crate::primitives::dismiss_disclosure_link
                            on:toggle=move |_event| {
                                #[cfg(target_arch = "wasm32")]
                                load_quota_on_open(_event);
                            }
                        >
                        <summary
                            aria-label=move || t_string!(i18n, shell.account_menu).to_owned()
                            title=move || t_string!(i18n, shell.account_menu).to_owned()
                        >
                            {move || {
                                #[cfg(target_arch = "wasm32")]
                                if desktop
                                    && let Some(conn) = gateway_connections
                                        .with(|rows| primary_gateway_connection(rows).cloned())
                                {
                                    let (primary_name, secondary_opt) = split_profile_summary(&conn.name);
                                    let primary_owned = primary_name.to_owned();
                                    let secondary_owned = secondary_opt.map_or_else(
                                        || {
                                            if gateway_connection_operable(&conn) {
                                                t_string!(i18n, shell.account_connected).to_owned()
                                            } else {
                                                t_string!(i18n, shell.account_relogin_needed).to_owned()
                                            }
                                        },
                                        str::to_owned,
                                    );
                                    let size = if compact_rail {
                                        AvatarSize::Small
                                    } else {
                                        AvatarSize::Medium
                                    };
                                    return view! {
                                        <Avatar
                                            principal_id=conn.connection_id
                                            name=primary_owned.clone()
                                            size
                                        />
                                        {(!compact_rail).then(|| view! {
                                            <span class="ob-account-copy">
                                                <span class="ob-account-primary">{primary_owned}</span>
                                                <span class="ob-account-secondary">{secondary_owned}</span>
                                            </span>
                                        })}
                                    }
                                    .into_any();
                                }
                                if let Some(user) = account.current_user.get() {
                                    let primary = user.name.clone().unwrap_or_else(|| user.email.clone());
                                    let secondary = user.name.as_ref().map(|_| user.email.clone());
                                    let size = if compact_rail {
                                        AvatarSize::Small
                                    } else {
                                        AvatarSize::Medium
                                    };
                                    view! {
                                        <Avatar
                                            principal_id=user.id.as_str().to_owned()
                                            name=primary.clone()
                                            size
                                        />
                                        {(!compact_rail).then(|| view! {
                                            <span class="ob-account-copy">
                                                <span class="ob-account-primary">{primary}</span>
                                                {secondary.map(|email| view! {
                                                    <span class="ob-account-secondary">{email}</span>
                                                })}
                                            </span>
                                        })}
                                    }
                                    .into_any()
                                } else {
                                    view! {
                                        <IconView icon=Icon::User size=IconSize::Inline />
                                        {(!compact_rail).then(|| view! {
                                            <span class="ob-account-copy">
                                                <span class="ob-account-primary">{move || t!(i18n, shell.account)}</span>
                                            </span>
                                        })}
                                    }
                                    .into_any()
                                }
                            }}
                            {(!compact_rail).then(|| view! {
                                <span class="ob-account-chevron">
                                    <IconView icon=Icon::ChevronUp size=IconSize::Inline />
                                </span>
                            })}
                        </summary>
                        {panel_card()}
                        </details>
                    </div>
                }
            }
        >
            <div class="ob-account-card-unauth">
                <div class="ob-account-card-unauth-row">
                    {#[cfg(target_arch = "wasm32")]
                    {
                        let in_flight = Signal::derive(move || active_login.get().is_some());
                        view! {
                            <Button
                                id="sidebar-acosmi-login"
                                variant=ButtonVariant::Primary
                                size=ButtonSize::Medium
                                disabled=Signal::derive(move || login_busy.get() || in_flight.get())
                                loading=Signal::derive(move || login_busy.get() && !in_flight.get())
                                on_activate=move |_| start_acosmi_login.run(())
                            >
                                <IconView icon=Icon::LogIn size=IconSize::Inline />
                                <span>{move || t!(i18n, shell.account_signin_acosmi)}</span>
                            </Button>
                        }
                    }}
                    {#[cfg(not(target_arch = "wasm32"))]
                    {
                        view! {
                            <a class="ob-button" data-variant="primary" data-size="md" href="/settings/models">
                                <IconView icon=Icon::LogIn size=IconSize::Inline />
                                <span>{move || t!(i18n, shell.account_signin_acosmi)}</span>
                            </a>
                        }
                    }}
                    <details
                        class="ob-account-disclosure ob-account-card-more"
                        on:keydown=crate::primitives::dismiss_disclosure
                        on:click=crate::primitives::dismiss_disclosure_link
                    >
                        <summary
                            aria-label=move || t_string!(i18n, shell.account_menu).to_owned()
                            title=move || t_string!(i18n, shell.account_menu).to_owned()
                        >
                            <IconView icon=Icon::ChevronUp size=IconSize::Inline />
                        </summary>
                        {panel_unauth()}
                    </details>
                </div>
                {#[cfg(target_arch = "wasm32")]
                {
                    view! {
                        <Show when=move || active_login.get().is_some()>
                            <div class="ob-account-login-status" role="status">
                                <span>{move || t!(i18n, models.gateway_login_waiting)}</span>
                                <Button
                                    variant=ButtonVariant::DangerText
                                    size=ButtonSize::Small
                                    disabled=Signal::derive(move || login_busy.get())
                                    on_activate=move |_| cancel_acosmi_login.run(())
                                >
                                    {move || t!(i18n, models.gateway_login_cancel)}
                                </Button>
                            </div>
                        </Show>
                        <Show when=move || login_notice.get().is_some()>
                            {move || login_notice.get().map(render_login_notice)}
                        </Show>
                    }
                }}
            </div>
        </Show>
    }
    .into_any()
}

/// The section root itself or any page beneath it, never a sibling that only shares the prefix.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn is_section_path(pathname: &str, root: &str) -> bool {
    pathname == root
        || pathname
            .strip_prefix(root)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use openmybot_contracts::sdk_gateway_login::{
        SdkGatewayConnectionState, SdkGatewayConnectionSummary,
    };

    use super::{
        CardLoginNotice, card_login_error_notice, card_login_refresh_notice,
        gateway_connection_operable, is_section_path, primary_gateway_connection,
        should_clear_card_login_on_cancel, split_profile_summary,
    };
    use crate::api::ApiError;
    use openmybot_contracts::sdk_gateway_login::{SdkGatewayLogin, SdkGatewayLoginState};
    use time::OffsetDateTime;

    #[test]
    fn a_section_is_current_on_its_root_and_pages_beneath_it_only() {
        assert!(is_section_path("/admin", "/admin"));
        assert!(is_section_path("/admin/audit", "/admin"));
        assert!(!is_section_path("/admin-old", "/admin"));
        assert!(!is_section_path("/settings", "/admin"));
        assert!(is_section_path("/settings/memory", "/settings"));
    }

    #[test]
    fn profile_summary_splitter_handles_combined_and_single_names() {
        assert_eq!(
            split_profile_summary("Alice · alice@example.com"),
            ("Alice", Some("alice@example.com"))
        );
        assert_eq!(split_profile_summary("Acosmi"), ("Acosmi", None));
        assert_eq!(
            split_profile_summary("alice@example.com"),
            ("alice@example.com", None)
        );
        assert_eq!(split_profile_summary(" · "), ("·", None));
    }

    #[test]
    fn primary_gateway_connection_prefers_operable_ready_connection() {
        let auth_required = SdkGatewayConnectionSummary {
            connection_id: "01234567-89ab-4def-8123-456789abcdef".to_owned(),
            revision: 1,
            name: "Expired".to_owned(),
            state: SdkGatewayConnectionState::AuthRequired,
            enabled: true,
            needs_login: true,
        };
        let ready = SdkGatewayConnectionSummary {
            connection_id: "11234567-89ab-4def-8123-456789abcdef".to_owned(),
            revision: 2,
            name: "Alice · alice@example.com".to_owned(),
            state: SdkGatewayConnectionState::Ready,
            enabled: true,
            needs_login: false,
        };
        assert!(!gateway_connection_operable(&auth_required));
        assert!(gateway_connection_operable(&ready));
        assert_eq!(
            primary_gateway_connection(&[auth_required.clone(), ready.clone()])
                .map(|c| c.connection_id.as_str()),
            Some(ready.connection_id.as_str())
        );
        assert_eq!(
            primary_gateway_connection(std::slice::from_ref(&auth_required))
                .map(|c| c.connection_id.as_str()),
            Some(auth_required.connection_id.as_str())
        );
        assert!(primary_gateway_connection(&[]).is_none());
    }

    #[test]
    fn card_login_error_and_cancel_helpers_preserve_focus_loss_confirmation_flow() {
        assert_eq!(
            card_login_error_notice(ApiError::LocalConfirmationRequired),
            CardLoginNotice::FreshAuthRequired
        );
        assert_eq!(
            card_login_error_notice(ApiError::Forbidden),
            CardLoginNotice::FreshAuthRequired
        );
        assert_eq!(
            card_login_error_notice(ApiError::Unauthorized),
            CardLoginNotice::FreshAuthRequired
        );
        assert_eq!(
            card_login_error_notice(ApiError::Network),
            CardLoginNotice::Failed
        );

        let cancelled = SdkGatewayLogin {
            login_id: "01234567-89ab-4def-8123-456789abcdef".to_owned(),
            state: SdkGatewayLoginState::Cancelled,
            expires_at: OffsetDateTime::UNIX_EPOCH,
            connection_id: None,
        };
        assert!(should_clear_card_login_on_cancel(&Ok(cancelled)));
        assert!(should_clear_card_login_on_cancel(&Err(ApiError::NotFound)));
        assert!(!should_clear_card_login_on_cancel(&Err(
            ApiError::LocalConfirmationRequired
        )));
        assert!(!should_clear_card_login_on_cancel(&Err(ApiError::Network)));
        assert_eq!(
            card_login_refresh_notice::<()>(&Err(ApiError::LocalConfirmationRequired)),
            Some(CardLoginNotice::ConfirmRefresh)
        );
        assert_eq!(card_login_refresh_notice(&Ok(())), None);
        assert_eq!(
            CardLoginNotice::State(SdkGatewayLoginState::Expired),
            CardLoginNotice::State(SdkGatewayLoginState::Expired)
        );
    }
}
