//! Authenticated account state shared by Zone 2 Account Card, Zone 1 rail fallback, and mobile
//! Sheet footer (`UI v5.3 V53-12`).
//!
//! Desktop Local keeps model-gateway account summary strictly separate from host OS `AuthContext`:
//! the Zone 2 card shows the enrolled Acosmi SDK gateway connection (or a 1-click sign-in CTA) and
//! fetches `GET /api/me/sdk-gateway-connections/{id}/quota-summary` strictly on demand when the
//! user opens the popover (zero background polling). Server mode renders `CurrentUser`.

use leptos::prelude::*;
#[cfg(target_arch = "wasm32")]
use openmybot_contracts::account_bridge::AccountBridgeUsageState;
use openmybot_contracts::account_bridge::{
    AccountBridgeConnection, AccountBridgeConnectionState, AccountBridgeUsageSummaryResponse,
};
use openmybot_contracts::people::CurrentUser;
use openmybot_contracts::runtime_capabilities::{RuntimeCapabilityEntry, RuntimeCapabilityId};
#[cfg(any(target_arch = "wasm32", test))]
use openmybot_contracts::sdk_gateway_login::{
    SdkGatewayConnectionState, SdkGatewayConnectionSummary, SdkGatewayLogin, SdkGatewayLoginState,
};
#[cfg(any(target_arch = "wasm32", test))]
use openmybot_contracts::sdk_gateway_model_catalog::SdkGatewayQuotaSummaryResponse;

#[cfg(target_arch = "wasm32")]
use crate::api::desktop_transport::is_tauri_host;
#[cfg(target_arch = "wasm32")]
use crate::api::{
    begin_sdk_gateway_login, cancel_sdk_gateway_login, get_account_bridge_usage_summary,
    get_sdk_gateway_login, get_sdk_gateway_quota_summary, list_account_bridge_connections,
    list_sdk_gateway_connections, load_current_user, load_session_status, require_admin_status,
    set_sdk_gateway_window_continue_preference, sign_out_current_session,
};
#[cfg(target_arch = "wasm32")]
use crate::features::settings::models::sdk_gateway::{
    LOGIN_POLL_FAST_MS, LOGIN_POLL_WAITING_MS, LoginPollGate, PollDecision, format_local_hms,
    format_short_reset_time, install_login_resume_wake, poll_step_decision,
    quota_remaining_percent, trigger_sdk_gateway_prewarm,
};
use crate::i18n::{Locale, t, t_string, td_string, use_i18n};
use crate::icons::Icon;
use crate::local_confirmation::{LocalConfirmationControl, account_menu_shows_local_confirmation};
use crate::preferences::{PreferenceSaveStatus, use_ui_preferences};
#[cfg(target_arch = "wasm32")]
use crate::primitives::timing::schedule_timeout;
use crate::primitives::{
    Avatar, AvatarSize, Button, ButtonSize, ButtonVariant, IconSize, IconView, Notice,
    NoticePresentation, NoticeTone, Theme,
};
use crate::runtime_capabilities::{
    RuntimeCapabilitiesDirectory, RuntimeCapabilitiesStatus, SourceSurfacePolicy,
    source_surface_policy,
};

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
        let model_pref = use_context::<
            crate::features::channels::composer::model_preference::ModelPreferenceControl,
        >();
        let effort_pref = use_context::<
            crate::features::channels::composer::model_preference::ThinkingEffortControl,
        >();
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            match sign_out_current_session().await {
                Ok(()) => {
                    if let Some(pref) = model_pref {
                        pref.clear_stored();
                    }
                    if let Some(pref) = effort_pref {
                        pref.clear_stored();
                    }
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
            let _ = (model_pref, effort_pref);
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

/// Same-session SWR window for on-demand Account Card quota display (`UI spec v5.3`, 30–60s).
/// Zero background polling: only checked when the user explicitly opens the popover.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) const QUOTA_SWR_WINDOW_MS: f64 = 45_000.0;

/// Strict identity scope for same-session quota SWR: any change in session principal,
/// connection ID, or connection revision invalidates cached quota immediately.
#[cfg(any(target_arch = "wasm32", test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QuotaCacheScope {
    pub(crate) principal_id: String,
    pub(crate) connection_id: String,
    pub(crate) connection_revision: i64,
    pub(crate) catalog_epoch: u64,
}

#[cfg(any(target_arch = "wasm32", test))]
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum CardQuotaState {
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    Idle,
    Loading,
    Ready {
        scope: QuotaCacheScope,
        summary: Box<SdkGatewayQuotaSummaryResponse>,
        fetched_at_ms: f64,
        refreshing: bool,
        stale: bool,
        refresh_failed: bool,
    },
    Failed,
}

/// Pure transition when the user opens the Account Card popover (`UI spec v5.3` SWR policy).
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn quota_state_on_open(
    current: CardQuotaState,
    scope: &QuotaCacheScope,
    now_ms: f64,
) -> CardQuotaState {
    match current {
        CardQuotaState::Ready {
            scope: cached_scope,
            summary,
            fetched_at_ms,
            ..
        } if &cached_scope == scope
            && now_ms >= fetched_at_ms
            && (now_ms - fetched_at_ms) <= QUOTA_SWR_WINDOW_MS =>
        {
            CardQuotaState::Ready {
                scope: cached_scope,
                summary,
                fetched_at_ms,
                refreshing: true,
                stale: true,
                refresh_failed: false,
            }
        }
        _ => CardQuotaState::Loading,
    }
}

/// Pure transition when an on-demand quota fetch resolves.
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn quota_state_on_result(
    current: CardQuotaState,
    scope: QuotaCacheScope,
    result: Result<SdkGatewayQuotaSummaryResponse, ()>,
    now_ms: f64,
) -> CardQuotaState {
    match result {
        Ok(summary) => CardQuotaState::Ready {
            scope,
            summary: Box::new(summary),
            fetched_at_ms: now_ms,
            refreshing: false,
            stale: false,
            refresh_failed: false,
        },
        Err(()) => match current {
            CardQuotaState::Ready {
                scope: cached_scope,
                summary,
                fetched_at_ms,
                ..
            } if cached_scope == scope => CardQuotaState::Ready {
                scope: cached_scope,
                summary,
                fetched_at_ms,
                refreshing: false,
                stale: true,
                refresh_failed: true,
            },
            _ => CardQuotaState::Failed,
        },
    }
}

/// Pure reconciliation check after a failed 5h soft-continue POST (`UI spec v5.3 V53-14`):
/// clears the unconfirmed warning (`false`) **only** when the same `QuotaCacheScope` returns an
/// explicit `Some(bool)` for `window_five_hour_continue_enabled`.
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn reconcile_toggle_unconfirmed(
    current_scope: Option<&QuotaCacheScope>,
    fetch_scope: &QuotaCacheScope,
    result: &Result<SdkGatewayQuotaSummaryResponse, ()>,
) -> bool {
    if current_scope != Some(fetch_scope) {
        return true;
    }
    !matches!(
        result,
        Ok(summary) if summary.window_five_hour_continue_enabled.is_some()
    )
}

/// Reusable emerald circular progress ring shared by Account Popover v2 (`D9`) and
/// Model Picker Usage Flyout (`D7`).
#[cfg(target_arch = "wasm32")]
#[component]
pub(crate) fn QuotaRing(percent: u32) -> impl IntoView {
    let clamped = percent.min(100);
    // Circle r=6 => circumference ≈ 37.699
    let circumference = 37.7_f64;
    let dash_offset = circumference * (1.0 - f64::from(clamped) / 100.0);
    let offset_str = format!("{dash_offset:.2}");
    view! {
        <svg
            class="ob-quota-ring"
            width="16"
            height="16"
            viewBox="0 0 16 16"
            fill="none"
            aria-hidden="true"
        >
            <circle
                class="ob-quota-ring-track"
                cx="8"
                cy="8"
                r="6"
                stroke-width="2"
            />
            <circle
                class="ob-quota-ring-fill"
                cx="8"
                cy="8"
                r="6"
                stroke-width="2"
                stroke-dasharray="37.7"
                stroke-dashoffset=offset_str
                stroke-linecap="round"
                transform="rotate(-90 8 8)"
            />
        </svg>
    }
}

/// Shared non-generic display row for circular progress ring usage lists (`A-8`, `B-4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UsageRingRow {
    pub(crate) label: String,
    pub(crate) remaining_pct: Option<u32>,
    pub(crate) reset_text: Option<String>,
}

/// Convert basis points (`0..=10_000`) to a rounded integer percentage (`0..=100`).
#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
#[must_use]
pub(crate) fn bps_to_remaining_pct(bps: u32) -> u32 {
    ((bps.min(10_000) + 50) / 100).min(100)
}

/// True iff third-party account usage routes are reachable and interactive on this host (`B-4`).
#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
#[must_use]
pub(crate) fn account_bridge_usage_allowed(
    is_tauri: bool,
    caps_status: RuntimeCapabilitiesStatus,
    entry: Option<RuntimeCapabilityEntry>,
) -> bool {
    is_tauri
        && matches!(
            source_surface_policy(caps_status, entry),
            SourceSurfacePolicy::Interactive { .. }
        )
}

/// True iff an account bridge connection is ready and operable for read-only usage queries.
#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
#[must_use]
pub(crate) fn account_bridge_connection_operable(conn: &AccountBridgeConnection) -> bool {
    conn.state == AccountBridgeConnectionState::Ready && conn.enabled && !conn.needs_login
}

/// Resolve the exact target account bridge connection without silent cross-connection fallback.
///
/// If `selected_connection_id` is provided, only that exact connection is allowed (returning
/// `Err(Some(name))` or `Err(None)` if missing/inoperable). When no connection is explicitly
/// selected, picks the first operable connection matching `fallback_connection_ids`.
#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
pub(crate) fn resolve_bridge_usage_target<'a>(
    connections: &'a [AccountBridgeConnection],
    selected_connection_id: Option<&str>,
    fallback_connection_ids: &[&str],
) -> Result<&'a AccountBridgeConnection, Option<&'a str>> {
    if let Some(id) = selected_connection_id {
        let matched = connections.iter().find(|c| c.id.eq_ignore_ascii_case(id));
        return match matched {
            Some(conn) if account_bridge_connection_operable(conn) => Ok(conn),
            Some(conn) => Err(Some(conn.name.as_str())),
            None => Err(None),
        };
    }
    for id in fallback_connection_ids {
        if let Some(conn) = connections
            .iter()
            .find(|c| c.id.eq_ignore_ascii_case(id) && account_bridge_connection_operable(c))
        {
            return Ok(conn);
        }
    }
    Err(None)
}

/// Project SDK gateway quota summary into shared [`UsageRingRow`] entries (`A-8`).
#[cfg(target_arch = "wasm32")]
pub(crate) fn gateway_summary_rows(
    locale: Locale,
    summary: &SdkGatewayQuotaSummaryResponse,
    now_ms: f64,
    windows_first: bool,
) -> Vec<UsageRingRow> {
    let mut pools = Vec::new();
    if let Some(pool) = &summary.subscription_pool {
        pools.push(UsageRingRow {
            label: td_string!(locale, models.quota_compact_pool).to_owned(),
            remaining_pct: quota_remaining_percent(pool.used, pool.quota),
            reset_text: None,
        });
    }
    if let Some(pool) = &summary.free_pool {
        pools.push(UsageRingRow {
            label: td_string!(locale, models.gateway_quota_free_pool).to_owned(),
            remaining_pct: quota_remaining_percent(pool.used, pool.quota),
            reset_text: None,
        });
    }
    let mut windows = Vec::new();
    if let Some(limits) = &summary.window_limits {
        for limit in limits {
            let label = match limit.kind.as_str() {
                "FIVE_HOUR" => td_string!(locale, models.quota_compact_five_hour).to_owned(),
                "WEEKLY" => td_string!(locale, models.quota_compact_weekly).to_owned(),
                other => other.to_owned(),
            };
            let reset_text = limit
                .reset_at
                .as_deref()
                .and_then(|ts| format_short_reset_time(locale, ts, now_ms));
            windows.push(UsageRingRow {
                label,
                remaining_pct: quota_remaining_percent(limit.used_credits, limit.limit_credits),
                reset_text,
            });
        }
    }
    if windows_first {
        windows.extend(pools);
        windows
    } else {
        pools.extend(windows);
        pools
    }
}

/// Project an account bridge usage summary into shared [`UsageRingRow`] entries (`B-4`).
#[cfg_attr(not(any(target_arch = "wasm32", test)), allow(dead_code))]
pub(crate) fn bridge_summary_rows(
    locale: Locale,
    summary: &AccountBridgeUsageSummaryResponse,
    now_ms: f64,
) -> Vec<UsageRingRow> {
    let format_reset = |ts: &str| {
        #[cfg(target_arch = "wasm32")]
        {
            format_short_reset_time(locale, ts, now_ms)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (locale, now_ms);
            Some(ts.to_owned())
        }
    };
    if !summary.windows.is_empty() {
        return summary
            .windows
            .iter()
            .map(|w| UsageRingRow {
                label: w.label.clone(),
                remaining_pct: w.remaining_bps.map(bps_to_remaining_pct),
                reset_text: w.resets_at.as_deref().and_then(format_reset),
            })
            .collect();
    }
    if summary.remaining_bps.is_some()
        || summary.limiting_window_label.is_some()
        || summary.resets_at.is_some()
    {
        return vec![UsageRingRow {
            label: summary
                .limiting_window_label
                .clone()
                .unwrap_or_else(|| td_string!(locale, models.picker_usage_title).to_owned()),
            remaining_pct: summary.remaining_bps.map(bps_to_remaining_pct),
            reset_text: summary.resets_at.as_deref().and_then(format_reset),
        }];
    }
    Vec::new()
}

/// Shared non-generic renderer for circular progress ring usage rows (`A-8`).
#[inline(never)]
#[cfg(target_arch = "wasm32")]
pub(crate) fn render_usage_ring_rows(
    i18n: leptos_i18n::I18nContext<Locale>,
    rows: Vec<UsageRingRow>,
    verbose_remaining: bool,
) -> AnyView {
    view! {
        <div class="ob-picker-usage-list">
            {rows.into_iter().map(|row| {
                view! {
                    <div class="ob-qr-ring-row">
                        <div class="ob-qr-ring-copy">
                            <span class="ob-qr-ring-label">{row.label}</span>
                            {row.reset_text.map(|ts| view! { <span class="ob-qr-ring-reset">{ts}</span> })}
                        </div>
                        {row.remaining_pct.map(|pct| view! {
                            <div class="ob-qr-ring-val">
                                <span>{move || if verbose_remaining {
                                    t!(i18n, models.picker_remaining_pct, pct = pct).into_any()
                                } else {
                                    format!("{pct}%").into_any()
                                }}</span>
                                <QuotaRing percent=pct />
                            </div>
                        })}
                    </div>
                }
            }).collect_view()}
        </div>
    }
    .into_any()
}

/// Shared non-generic renderer for account bridge usage summary state and windows (`B-4`).
#[inline(never)]
#[cfg(target_arch = "wasm32")]
pub(crate) fn render_bridge_usage_body(
    i18n: leptos_i18n::I18nContext<Locale>,
    summary: &AccountBridgeUsageSummaryResponse,
    now_ms: f64,
) -> AnyView {
    let locale = i18n.get_locale();
    let status_note = match summary.state {
        AccountBridgeUsageState::Available => None,
        AccountBridgeUsageState::Unsupported => Some((
            NoticeTone::Status,
            td_string!(locale, models.bridge_usage_unsupported),
        )),
        AccountBridgeUsageState::Cooldown => Some((
            NoticeTone::Caution,
            td_string!(locale, models.bridge_usage_cooldown),
        )),
        AccountBridgeUsageState::Exhausted => Some((
            NoticeTone::Caution,
            td_string!(locale, models.bridge_usage_exhausted),
        )),
        AccountBridgeUsageState::Unknown => Some((
            NoticeTone::Caution,
            if summary.reason_code.as_deref() == Some("credential_refresh_required") {
                td_string!(locale, models.bridge_usage_refresh_required)
            } else {
                td_string!(locale, models.bridge_usage_unknown)
            },
        )),
    };
    let rows = bridge_summary_rows(locale, summary, now_ms);
    let has_rows = !rows.is_empty();
    view! {
        {status_note.map(|(tone, text)| view! {
            <Notice tone=tone presentation=NoticePresentation::Inline>{text}</Notice>
        })}
        {has_rows.then(|| render_usage_ring_rows(i18n, rows, false))}
    }
    .into_any()
}

#[cfg(target_arch = "wasm32")]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn render_compact_account_quota(
    i18n: leptos_i18n::I18nContext<Locale>,
    summary: &SdkGatewayQuotaSummaryResponse,
    fetched_at_ms: f64,
    toggle_busy: RwSignal<bool>,
    toggle_unconfirmed: RwSignal<bool>,
    refreshing: bool,
    on_toggle: UnsyncCallback<bool>,
    on_refresh: UnsyncCallback<()>,
) -> AnyView {
    let locale = i18n.get_locale();
    let rows = gateway_summary_rows(locale, summary, js_sys::Date::now(), false);
    let continue_pref = summary.window_five_hour_continue_enabled;
    let updated_hms = format_local_hms(fetched_at_ms);
    let has_rows = !rows.is_empty();
    let rows_view = has_rows.then(|| render_usage_ring_rows(i18n, rows, false));
    let toggle_view = continue_pref.map(|enabled| {
        view! {
            <div class="ob-qt">
                <span>
                    {move || t!(i18n, models.quota_compact_continue_label)}
                </span>
                <button
                    type="button"
                    role="switch"
                    class="ob-switch"
                    aria-checked=if enabled { "true" } else { "false" }
                    aria-label=move || t_string!(i18n, models.quota_compact_continue_label).to_owned()
                    data-state=enabled.then_some("checked")
                    disabled=move || toggle_busy.get()
                    on:click=move |_| on_toggle.run(!enabled)
                >
                    <span class="ob-switch-thumb" aria-hidden="true"></span>
                </button>
            </div>
        }
    });
    view! {
        <div class="ob-quota-compact">
            <div class="ob-qf">
                <span class="ob-qf-title">{move || t!(i18n, models.quota_compact_title)}</span>
                <span>
                    {move || format!("{} {updated_hms}", t_string!(i18n, models.quota_compact_updated_at))}
                </span>
                <button
                    type="button"
                    class="ob-picker-refresh"
                    aria-label=move || t_string!(i18n, models.gateway_quota_refresh).to_owned()
                    title=move || t_string!(i18n, models.gateway_quota_refresh).to_owned()
                    disabled=move || refreshing || toggle_busy.get()
                    on:click=move |_| on_refresh.run(())
                >
                    <IconView icon=Icon::RefreshCw size=IconSize::Inline />
                </button>
            </div>
            {rows_view}
            {toggle_view}
            <Show when=move || toggle_unconfirmed.get()>
                <Notice tone=NoticeTone::Caution presentation=NoticePresentation::Inline>
                    {move || t!(i18n, models.quota_compact_toggle_unconfirmed)}
                </Notice>
            </Show>
        </div>
    }
    .into_any()
}

#[cfg(any(target_arch = "wasm32", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CardLoginNotice {
    State(SdkGatewayLoginState),
    #[cfg_attr(not(test), allow(dead_code))]
    ConfirmRefresh,
    LocalConfirmationNeeded,
    FreshAuthRequired,
    Failed,
}

#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) const fn card_login_error_notice(error: crate::api::ApiError) -> CardLoginNotice {
    match error {
        crate::api::ApiError::LocalConfirmationRequired => CardLoginNotice::LocalConfirmationNeeded,
        crate::api::ApiError::Forbidden | crate::api::ApiError::Unauthorized => {
            CardLoginNotice::FreshAuthRequired
        }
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
    let pref_prefix = if compact_rail {
        "rail-preferences-editor"
    } else {
        "sidebar-preferences-editor"
    };
    let preferences = use_ui_preferences();

    #[cfg(target_arch = "wasm32")]
    let gateway_connections = RwSignal::new(Vec::<SdkGatewayConnectionSummary>::new());
    #[cfg(target_arch = "wasm32")]
    let bridge_connections = RwSignal::new(Vec::<AccountBridgeConnection>::new());
    #[cfg(target_arch = "wasm32")]
    let selected_bridge_id = RwSignal::new(None::<String>);
    #[cfg(target_arch = "wasm32")]
    let bridge_usage_loading = RwSignal::new(false);
    #[cfg(target_arch = "wasm32")]
    let bridge_usage_error = RwSignal::new(false);
    #[cfg(target_arch = "wasm32")]
    let bridge_usage_summary = RwSignal::new(None::<AccountBridgeUsageSummaryResponse>);
    #[cfg(target_arch = "wasm32")]
    let bridge_usage_epoch = RwSignal::new(0_u64);
    #[cfg(target_arch = "wasm32")]
    let quota_state = RwSignal::new(CardQuotaState::Idle);
    #[cfg(target_arch = "wasm32")]
    let quota_scope = RwSignal::new(None::<QuotaCacheScope>);
    #[cfg(target_arch = "wasm32")]
    let quota_epoch = RwSignal::new(0_u64);
    #[cfg(target_arch = "wasm32")]
    let toggle_epoch = RwSignal::new(0_u64);
    #[cfg(target_arch = "wasm32")]
    let toggle_busy = RwSignal::new(false);
    #[cfg(target_arch = "wasm32")]
    let toggle_unconfirmed = RwSignal::new(false);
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

    // Clear stale "local confirmation needed" notice once OS confirmation succeeds (zero auto-replay).
    #[cfg(target_arch = "wasm32")]
    if let Some(control) = local_confirmation {
        Effect::new(move |previous: Option<u64>| {
            let current = control.confirmed_epoch().get();
            if previous.is_some()
                && previous != Some(current)
                && login_notice.get_untracked() == Some(CardLoginNotice::LocalConfirmationNeeded)
            {
                login_notice.set(None);
            }
            current
        });
    }

    #[cfg(target_arch = "wasm32")]
    on_cleanup(move || {
        poll_epoch.try_update(|epoch| *epoch = epoch.saturating_add(1));
        poll_gate.reset();
        quota_epoch.try_update(|epoch| *epoch = epoch.saturating_add(1));
        toggle_epoch.try_update(|epoch| *epoch = epoch.saturating_add(1));
        bridge_usage_epoch.try_update(|epoch| *epoch = epoch.saturating_add(1));
    });

    #[cfg(target_arch = "wasm32")]
    let current_principal_scope = move || {
        account
            .current_user
            .get_untracked()
            .map(|u| u.id.as_str().to_owned())
            .unwrap_or_default()
    };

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
            let principal = account
                .current_user
                .get()
                .map(|u| u.id.as_str().to_owned())
                .unwrap_or_default();
            let catalog_epoch = caps.map_or(0, |dir| dir.v2_catalog_epoch.get());
            if !interactive {
                gateway_connections.set(Vec::new());
                quota_scope.set(None);
                quota_epoch.update(|e| *e = e.saturating_add(1));
                toggle_epoch.update(|e| *e = e.saturating_add(1));
                quota_state.set(CardQuotaState::Idle);
                toggle_busy.set(false);
                toggle_unconfirmed.set(false);
                return;
            }
            let epoch = read_epoch.get_untracked().saturating_add(1);
            read_epoch.set(epoch);
            leptos::task::spawn_local_scoped_with_cancellation(async move {
                if let Ok(list) = list_sdk_gateway_connections().await
                    && read_epoch.try_get_untracked() == Some(epoch)
                {
                    let next_scope = primary_gateway_connection(&list.connections)
                        .filter(|row| gateway_connection_operable(row))
                        .map(|row| QuotaCacheScope {
                            principal_id: principal.clone(),
                            connection_id: row.connection_id.clone(),
                            connection_revision: row.revision,
                            catalog_epoch,
                        });
                    let needs_prewarm = next_scope.is_none();
                    if quota_scope.get_untracked() != next_scope {
                        quota_scope.set(next_scope);
                        quota_epoch.update(|e| *e = e.saturating_add(1));
                        toggle_epoch.update(|e| *e = e.saturating_add(1));
                        quota_state.set(CardQuotaState::Idle);
                        toggle_busy.set(false);
                        toggle_unconfirmed.set(false);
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
    let bridge_interactive = Signal::derive(move || {
        caps.is_some_and(|dir| {
            account_bridge_usage_allowed(
                desktop,
                dir.status.get(),
                dir.entry(RuntimeCapabilityId::ModelAccountBridge),
            )
        })
    });

    #[cfg(target_arch = "wasm32")]
    {
        let bridge_read_epoch = RwSignal::new(0_u64);
        Effect::new(move |_| {
            let interactive = bridge_interactive.get();
            let _principal = account
                .current_user
                .get()
                .map(|u| u.id.as_str().to_owned())
                .unwrap_or_default();
            let _catalog_epoch = caps.map_or(0, |dir| dir.v2_catalog_epoch.get());
            bridge_usage_epoch.update(|e| *e = e.saturating_add(1));
            bridge_usage_loading.set(false);
            bridge_usage_error.set(false);
            bridge_usage_summary.set(None);
            if !interactive {
                bridge_connections.set(Vec::new());
                selected_bridge_id.set(None);
                return;
            }
            let epoch = bridge_read_epoch.get_untracked().saturating_add(1);
            bridge_read_epoch.set(epoch);
            leptos::task::spawn_local_scoped_with_cancellation(async move {
                if let Ok(list) = list_account_bridge_connections().await
                    && bridge_read_epoch.try_get_untracked() == Some(epoch)
                {
                    let prev_id = selected_bridge_id.get_untracked();
                    let next_id = prev_id
                        .filter(|id| list.connections.iter().any(|c| c.id == *id))
                        .or_else(|| list.connections.first().map(|c| c.id.clone()));
                    selected_bridge_id.set(next_id);
                    bridge_connections.set(list.connections);
                }
            });
        });
    }

    #[cfg(target_arch = "wasm32")]
    let refresh_bridge_usage = UnsyncCallback::new(move |()| {
        if !bridge_interactive.get_untracked() {
            return;
        }
        let target = bridge_connections.with_untracked(|rows| {
            let sel = selected_bridge_id.get_untracked();
            resolve_bridge_usage_target(rows, sel.as_deref(), &[])
                .ok()
                .map(|c| c.id.clone())
        });
        let Some(conn_id) = target else {
            bridge_usage_summary.set(None);
            bridge_usage_error.set(false);
            bridge_usage_loading.set(false);
            return;
        };
        let epoch = bridge_usage_epoch.get_untracked().saturating_add(1);
        bridge_usage_epoch.set(epoch);
        bridge_usage_loading.set(true);
        bridge_usage_error.set(false);
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let result = get_account_bridge_usage_summary(&conn_id).await;
            if bridge_usage_epoch.try_get_untracked() != Some(epoch) {
                return;
            }
            bridge_usage_loading.set(false);
            match result {
                Ok(summary) => bridge_usage_summary.set(Some(summary)),
                Err(_) => {
                    bridge_usage_summary.set(None);
                    bridge_usage_error.set(true);
                }
            }
        });
    });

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
            bridge_usage_epoch.update(|e| *e = e.saturating_add(1));
            bridge_usage_loading.set(false);
            return;
        }
        if login_notice.get_untracked() == Some(CardLoginNotice::ConfirmRefresh) {
            login_notice.set(None);
        }
        let principal_id = current_principal_scope();
        let catalog_epoch = caps.map_or(0, |dir| dir.v2_catalog_epoch.get_untracked());
        let Some(scope) = gateway_connections.with_untracked(|rows| {
            primary_gateway_connection(rows)
                .filter(|row| gateway_connection_operable(row))
                .map(|row| QuotaCacheScope {
                    principal_id,
                    connection_id: row.connection_id.clone(),
                    connection_revision: row.revision,
                    catalog_epoch,
                })
        }) else {
            quota_scope.set(None);
            quota_epoch.update(|e| *e = e.saturating_add(1));
            toggle_epoch.update(|e| *e = e.saturating_add(1));
            quota_state.set(CardQuotaState::Idle);
            toggle_busy.set(false);
            toggle_unconfirmed.set(false);
            return;
        };
        let now_ms = js_sys::Date::now();
        quota_scope.set(Some(scope.clone()));
        let epoch = quota_epoch.get_untracked().saturating_add(1);
        quota_epoch.set(epoch);
        let prev = quota_state.get_untracked();
        quota_state.set(quota_state_on_open(prev, &scope, now_ms));
        let conn_id = scope.connection_id.clone();
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let result = get_sdk_gateway_quota_summary(&conn_id)
                .await
                .map_err(|_| ());
            if quota_epoch.try_get_untracked() != Some(epoch) {
                return;
            }
            let current_scope = quota_scope.try_get_untracked().flatten();
            if current_scope.as_ref() != Some(&scope) {
                return;
            }
            let current = quota_state
                .try_get_untracked()
                .unwrap_or(CardQuotaState::Idle);
            let next =
                quota_state_on_result(current, scope.clone(), result.clone(), js_sys::Date::now());
            _ = quota_state.try_set(next);
            if toggle_unconfirmed.try_get_untracked().unwrap_or(false) {
                _ = toggle_unconfirmed.try_set(reconcile_toggle_unconfirmed(
                    current_scope.as_ref(),
                    &scope,
                    &result,
                ));
            }
        });
    };

    #[cfg(target_arch = "wasm32")]
    let finalize_card_enrolled = UnsyncCallback::new(move |enrolled_id: String| {
        // Re-login or new enrollment invalidates any cached quota immediately.
        quota_scope.set(None);
        quota_epoch.update(|e| *e = e.saturating_add(1));
        toggle_epoch.update(|e| *e = e.saturating_add(1));
        quota_state.set(CardQuotaState::Idle);
        toggle_busy.set(false);
        toggle_unconfirmed.set(false);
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

    #[cfg(target_arch = "wasm32")]
    let refresh_quota_now = UnsyncCallback::new(move |()| {
        let Some(scope) = quota_scope.get_untracked() else {
            return;
        };
        let epoch = quota_epoch.get_untracked().saturating_add(1);
        quota_epoch.set(epoch);
        let prev = quota_state.get_untracked();
        quota_state.set(quota_state_on_open(prev, &scope, js_sys::Date::now()));
        let conn_id = scope.connection_id.clone();
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let result = get_sdk_gateway_quota_summary(&conn_id)
                .await
                .map_err(|_| ());
            if quota_epoch.try_get_untracked() != Some(epoch) {
                return;
            }
            let current_scope = quota_scope.try_get_untracked().flatten();
            if current_scope.as_ref() != Some(&scope) {
                return;
            }
            let current = quota_state
                .try_get_untracked()
                .unwrap_or(CardQuotaState::Idle);
            let next =
                quota_state_on_result(current, scope.clone(), result.clone(), js_sys::Date::now());
            _ = quota_state.try_set(next);
            if toggle_unconfirmed.try_get_untracked().unwrap_or(false) {
                _ = toggle_unconfirmed.try_set(reconcile_toggle_unconfirmed(
                    current_scope.as_ref(),
                    &scope,
                    &result,
                ));
            }
        });
    });

    #[cfg(target_arch = "wasm32")]
    let toggle_five_hour_continue = UnsyncCallback::new(move |next_enabled: bool| {
        if toggle_busy.get_untracked() {
            return;
        }
        let Some(scope) = quota_scope.get_untracked() else {
            return;
        };
        toggle_busy.set(true);
        let conn_id = scope.connection_id.clone();
        let req_epoch = quota_epoch.get_untracked().saturating_add(1);
        quota_epoch.set(req_epoch);
        let my_toggle_epoch = toggle_epoch.get_untracked().saturating_add(1);
        toggle_epoch.set(my_toggle_epoch);
        let was_refreshing = matches!(
            quota_state.get_untracked(),
            CardQuotaState::Ready {
                refreshing: true,
                ..
            }
        );
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let post_result =
                set_sdk_gateway_window_continue_preference(&conn_id, next_enabled).await;
            if toggle_epoch.try_get_untracked() != Some(my_toggle_epoch) {
                return;
            }
            let current_scope = quota_scope.try_get_untracked().flatten();
            if current_scope.as_ref() != Some(&scope) {
                return;
            }
            match post_result {
                Ok(reply) => {
                    let same_quota_epoch = quota_epoch.try_get_untracked() == Some(req_epoch);
                    if same_quota_epoch {
                        _ = quota_state.try_update(|state| {
                            if let CardQuotaState::Ready {
                                scope: cached_scope,
                                summary,
                                ..
                            } = state
                                && cached_scope == &scope
                            {
                                summary.window_five_hour_continue_enabled = Some(reply.enabled);
                            }
                        });
                    }
                    _ = toggle_unconfirmed.try_set(false);
                    _ = toggle_busy.try_set(false);
                    if was_refreshing || !same_quota_epoch {
                        refresh_quota_now.run(());
                    }
                }
                Err(_) => {
                    // Non-optimistic write: force a fresh GET on ANY failure and only clear
                    // the unconfirmed notice if the same scope + epochs return an explicit Some(bool).
                    _ = toggle_unconfirmed.try_set(true);
                    let reread_epoch = quota_epoch
                        .try_get_untracked()
                        .unwrap_or(0)
                        .saturating_add(1);
                    _ = quota_epoch.try_set(reread_epoch);
                    let reread = get_sdk_gateway_quota_summary(&conn_id)
                        .await
                        .map_err(|_| ());
                    if toggle_epoch.try_get_untracked() != Some(my_toggle_epoch) {
                        return;
                    }
                    let after_scope = quota_scope.try_get_untracked().flatten();
                    if after_scope.as_ref() != Some(&scope) {
                        return;
                    }
                    if quota_epoch.try_get_untracked() == Some(reread_epoch) {
                        let current = quota_state
                            .try_get_untracked()
                            .unwrap_or(CardQuotaState::Idle);
                        let next = quota_state_on_result(
                            current,
                            scope.clone(),
                            reread.clone(),
                            js_sys::Date::now(),
                        );
                        _ = quota_state.try_set(next);
                        _ = toggle_unconfirmed.try_set(reconcile_toggle_unconfirmed(
                            after_scope.as_ref(),
                            &scope,
                            &reread,
                        ));
                    }
                    _ = toggle_busy.try_set(false);
                }
            }
        });
    });

    let render_panel_body = move || {
        view! {
            <div class="ob-account-panel">
                // Tier 1: Identity header (Desktop Acosmi OR Server Web member — 1:1 Stitch v2-account-popover)
                {move || {
                    #[cfg(target_arch = "wasm32")]
                    if desktop
                        && let Some(conn) = gateway_connections
                            .with(|rows| primary_gateway_connection(rows).cloned())
                    {
                        let (primary_name, secondary_opt) = split_profile_summary(&conn.name);
                        let primary_name = primary_name.to_owned();
                        let secondary_text = secondary_opt.map(str::to_owned);
                        let online = gateway_connection_operable(&conn);
                        return view! {
                            <div class="ob-account-header">
                                <span class="ob-avatar-dot-wrap">
                                    <Avatar
                                        principal_id=conn.connection_id.clone()
                                        name=primary_name.clone()
                                        size=AvatarSize::Small
                                    />
                                    {online.then(|| view! { <span class="ob-online-dot" aria-hidden="true" /> })}
                                </span>
                                <div class="ob-account-copy">
                                    <strong class="ob-account-primary">{primary_name}</strong>
                                    {secondary_text.map(|sub| view! {
                                        <span class="ob-account-secondary">{sub}</span>
                                    })}
                                </div>
                                <span class="ob-account-tag">"Acosmi"</span>
                            </div>
                        }
                        .into_any();
                    }
                    if let Some(user) = account.current_user.get() {
                        let primary = user.name.clone().unwrap_or_else(|| user.email.clone());
                        let secondary = user.name.as_ref().map(|_| user.email.clone());
                        let is_admin = user.role == openmybot_contracts::auth::Role::Admin;
                        view! {
                            <div class="ob-account-header">
                                <span class="ob-avatar-dot-wrap">
                                    <Avatar
                                        principal_id=user.id.as_str().to_owned()
                                        name=primary.clone()
                                        size=AvatarSize::Small
                                    />
                                    <span class="ob-online-dot" aria-hidden="true" />
                                </span>
                                <div class="ob-account-copy">
                                    <strong class="ob-account-primary">{primary}</strong>
                                    {secondary.map(|email| view! {
                                        <span class="ob-account-secondary">{email}</span>
                                    })}
                                </div>
                                <span class="ob-account-tag">
                                    {move || if is_admin {
                                        t_string!(i18n, account.role_admin).to_owned()
                                    } else {
                                        t_string!(i18n, account.role_member).to_owned()
                                    }}
                                </span>
                            </div>
                        }
                        .into_any()
                    } else {
                        ().into_any()
                    }
                }}
                // Tier 2: Emerald circular quota cards (Desktop Acosmi connected only)
                {#[cfg(target_arch = "wasm32")]
                {
                    move || {
                        if !desktop
                            || gateway_connections
                                .with(|rows| primary_gateway_connection(rows).is_none())
                        {
                            return ().into_any();
                        }
                        match quota_state.get() {
                            CardQuotaState::Idle => ().into_any(),
                            CardQuotaState::Loading => view! {
                                <div class="ob-account-quota">
                                    <p class="text-xs text-fg-muted m-0" role="status">
                                        {move || t!(i18n, common.loading)}
                                    </p>
                                </div>
                            }.into_any(),
                            CardQuotaState::Failed => view! {
                                <div class="ob-account-quota">
                                    <Notice tone=NoticeTone::Caution presentation=NoticePresentation::Inline>
                                        {move || t!(i18n, models.gateway_quota_load_failed)}
                                    </Notice>
                                </div>
                            }.into_any(),
                            CardQuotaState::Ready {
                                summary,
                                fetched_at_ms,
                                refreshing,
                                stale,
                                refresh_failed,
                                ..
                            } => view! {
                                <div class="ob-account-quota">
                                    {render_compact_account_quota(
                                        i18n,
                                        &summary,
                                        fetched_at_ms,
                                        toggle_busy,
                                        toggle_unconfirmed,
                                        refreshing,
                                        toggle_five_hour_continue,
                                        refresh_quota_now,
                                    )}
                                    {(stale && refreshing).then(|| view! {
                                        <p class="text-xs text-fg-muted m-0" role="status">
                                            {move || t!(i18n, models.gateway_quota_stale_updating)}
                                        </p>
                                    })}
                                    {(stale && refresh_failed).then(|| view! {
                                        <Notice tone=NoticeTone::Caution presentation=NoticePresentation::Inline>
                                            {move || t!(i18n, models.gateway_quota_stale_refresh_failed)}
                                        </Notice>
                                    })}
                                </div>
                            }
                            .into_any(),
                        }
                    }
                }}
                // Tier 2b: Independent third-party Account Bridge usage card (never mixed with Acosmi quota).
                {#[cfg(target_arch = "wasm32")]
                {
                    move || {
                        if !bridge_interactive.get() {
                            return ().into_any();
                        }
                        let list = bridge_connections.get();
                        if list.is_empty() {
                            return ().into_any();
                        }
                        let sel_id = selected_bridge_id.get();
                        let selected = sel_id
                            .as_deref()
                            .and_then(|id| list.iter().find(|c| c.id == id))
                            .cloned();
                        let operable = selected
                            .as_ref()
                            .is_some_and(account_bridge_connection_operable);
                        let conn_label = selected
                            .as_ref()
                            .map(|c| c.name.clone())
                            .unwrap_or_default();
                        let show_switcher = list.len() > 1;
                        view! {
                            <div class="ob-account-quota">
                                <div class="ob-quota-compact">
                                    <div class="ob-qf">
                                        <span class="ob-qf-title">{move || t!(i18n, models.account_bridge_source)}</span>
                                        <span class="truncate">{conn_label}</span>
                                        <button
                                            type="button"
                                            class="ob-picker-refresh"
                                            aria-label=move || t_string!(i18n, models.picker_check_usage).to_owned()
                                            title=move || t_string!(i18n, models.picker_check_usage).to_owned()
                                            disabled=move || !operable || bridge_usage_loading.get()
                                            on:click=move |_| refresh_bridge_usage.run(())
                                        >
                                            <IconView icon=Icon::RefreshCw size=IconSize::Inline />
                                        </button>
                                    </div>
                                    {show_switcher.then(|| view! {
                                        <div class="ob-compact-row-actions">
                                            {list.into_iter().map(|conn| {
                                                let cid = conn.id.clone();
                                                let active = sel_id.as_deref() == Some(cid.as_str());
                                                view! {
                                                    <button
                                                        type="button"
                                                        class="ob-button"
                                                        data-variant=if active { "primary" } else { "chip" }
                                                        data-size="sm"
                                                        aria-pressed=active.to_string()
                                                        on:click=move |_| {
                                                            if selected_bridge_id.get_untracked().as_deref() != Some(cid.as_str()) {
                                                                selected_bridge_id.set(Some(cid.clone()));
                                                                bridge_usage_epoch.update(|e| *e = e.saturating_add(1));
                                                                bridge_usage_loading.set(false);
                                                                bridge_usage_error.set(false);
                                                                bridge_usage_summary.set(None);
                                                            }
                                                        }
                                                    >
                                                        {conn.name}
                                                    </button>
                                                }
                                            }).collect_view()}
                                        </div>
                                    })}
                                    {move || {
                                        if !operable {
                                            return view! {
                                                <p class="text-xs text-fg-muted m-0">
                                                    {move || t!(i18n, models.bridge_usage_unknown)}
                                                </p>
                                            }.into_any();
                                        }
                                        if bridge_usage_loading.get() {
                                            return view! {
                                                <p class="text-xs text-fg-muted m-0" role="status">
                                                    {move || t!(i18n, common.loading)}
                                                </p>
                                            }.into_any();
                                        }
                                        if bridge_usage_error.get() {
                                            return view! {
                                                <Notice tone=NoticeTone::Caution presentation=NoticePresentation::Inline>
                                                    {move || t!(i18n, models.gateway_quota_load_failed)}
                                                </Notice>
                                            }.into_any();
                                        }
                                        match bridge_usage_summary.get() {
                                            Some(summary) => render_bridge_usage_body(
                                                i18n,
                                                &summary,
                                                js_sys::Date::now(),
                                            ),
                                            None => view! {
                                                <button
                                                    type="button"
                                                    class="ob-button"
                                                    data-variant="chip"
                                                    data-size="sm"
                                                    on:click=move |_| refresh_bridge_usage.run(())
                                                >
                                                    {move || t!(i18n, models.picker_check_usage)}
                                                </button>
                                            }.into_any(),
                                        }
                                    }}
                                </div>
                            </div>
                        }.into_any()
                    }
                }}
                // Tier 3: Compact single-line 3-icon theme switcher (no locale form in popover)
                <div class="ob-account-theme-row">
                    <span class="ob-account-theme-label">
                        <IconView icon=Icon::SunMoon size=IconSize::Inline />
                        <span>{move || t!(i18n, shell.account_theme)}</span>
                    </span>
                    <div
                        class="ob-account-theme-group"
                        role="radiogroup"
                        aria-label=move || t_string!(i18n, shell.theme_label).to_owned()
                    >
                        <button
                            type="button"
                            class="ob-account-theme-btn"
                            role="radio"
                            aria-checked=move || if preferences.theme() == Theme::Light { "true" } else { "false" }
                            aria-label=move || t_string!(i18n, shell.theme_light).to_owned()
                            title=move || t_string!(i18n, shell.theme_light).to_owned()
                            on:click=move |_| preferences.select_theme(Theme::Light)
                        >
                            <IconView icon=Icon::Sun size=IconSize::Inline />
                        </button>
                        <button
                            type="button"
                            class="ob-account-theme-btn"
                            role="radio"
                            aria-checked=move || if preferences.theme() == Theme::Dark { "true" } else { "false" }
                            aria-label=move || t_string!(i18n, shell.theme_dark).to_owned()
                            title=move || t_string!(i18n, shell.theme_dark).to_owned()
                            on:click=move |_| preferences.select_theme(Theme::Dark)
                        >
                            <IconView icon=Icon::Moon size=IconSize::Inline />
                        </button>
                        <button
                            type="button"
                            class="ob-account-theme-btn"
                            role="radio"
                            aria-checked=move || if preferences.theme() == Theme::System { "true" } else { "false" }
                            aria-label=move || t_string!(i18n, shell.theme_system).to_owned()
                            title=move || t_string!(i18n, shell.theme_system).to_owned()
                            on:click=move |_| preferences.select_theme(Theme::System)
                        >
                            <IconView icon=Icon::Monitor size=IconSize::Inline />
                        </button>
                    </div>
                </div>
                <div class="ob-account-pref-status">
                    <PreferenceSaveStatus id_prefix=pref_prefix />
                </div>
                // Tier 4: Direct D8 Settings Modal links
                <div class="ob-account-menu-group">
                    <a class="ob-account-link" href="/settings">
                        <IconView icon=Icon::Settings size=IconSize::Inline />
                        <span>{move || t!(i18n, shell.account_settings)}</span>
                        <kbd class="ob-account-kbd">"⌘,"</kbd>
                    </a>
                    <a class="ob-account-link" href="/settings/models">
                        <IconView icon=Icon::Box size=IconSize::Inline />
                        <span>{move || t!(i18n, shell.manage_models)}</span>
                    </a>
                    <Show when=move || show_local_confirmation.get()>
                        <Button
                            variant=ButtonVariant::Ghost
                            size=ButtonSize::Small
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
                </div>
                <Show when=move || account.revocable.get()>
                    <div class="ob-account-footer">
                        <Button
                            variant=ButtonVariant::DangerText
                            size=ButtonSize::Small
                            loading=account.sign_out_pending
                            on_activate=move |_| account.sign_out()
                        >
                            <IconView icon=Icon::LogOut size=IconSize::Inline />
                            <span>{move || t!(i18n, auth.sign_out)}</span>
                        </Button>
                    </div>
                </Show>
                <Show when=move || account.sign_out_error.get()>
                    <div class="ob-account-menu-group">
                        <Notice tone=NoticeTone::Error presentation=NoticePresentation::Inline>
                            {move || t!(i18n, auth.sign_out_error)}
                        </Notice>
                    </div>
                </Show>
                <Show when=move || account.account_error.get()>
                    <div class="ob-account-menu-group">
                        <Notice tone=NoticeTone::Error presentation=NoticePresentation::Inline>
                            {move || t!(i18n, account.load_failed)}
                        </Notice>
                    </div>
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
        CardLoginNotice, CardQuotaState, QUOTA_SWR_WINDOW_MS, QuotaCacheScope,
        account_bridge_usage_allowed, bps_to_remaining_pct, bridge_summary_rows,
        card_login_error_notice, card_login_refresh_notice, gateway_connection_operable,
        is_section_path, primary_gateway_connection, quota_state_on_open, quota_state_on_result,
        reconcile_toggle_unconfirmed, resolve_bridge_usage_target,
        should_clear_card_login_on_cancel, split_profile_summary,
    };
    use crate::api::ApiError;
    use crate::i18n::Locale;
    use crate::runtime_capabilities::RuntimeCapabilitiesStatus;
    use openmybot_contracts::account_bridge::{
        AccountBridgeConnection, AccountBridgeConnectionState, AccountBridgeUsageState,
        AccountBridgeUsageSummaryResponse,
    };
    use openmybot_contracts::runtime_capabilities::{RuntimeCapabilityEntry, RuntimeCapabilityId};
    use openmybot_contracts::sdk_gateway_login::{SdkGatewayLogin, SdkGatewayLoginState};
    use openmybot_contracts::sdk_gateway_model_catalog::{
        SDK_GATEWAY_QUOTA_SUMMARY_SCHEMA_VERSION, SdkGatewayQuotaSummaryResponse,
        SdkGatewaySubscriptionPool,
    };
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
            CardLoginNotice::LocalConfirmationNeeded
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

    #[test]
    fn quota_swr_serves_same_session_stale_within_window_and_invalidates_on_scope_or_expiry() {
        let sample = || SdkGatewayQuotaSummaryResponse {
            schema_version: SDK_GATEWAY_QUOTA_SUMMARY_SCHEMA_VERSION,
            connection_id: "11234567-89ab-4def-8123-456789abcdef".to_owned(),
            free_total_etu: 100,
            credit_unit: Some("COST_CNY".to_owned()),
            subscription_pool: Some(SdkGatewaySubscriptionPool {
                quota: 60_000,
                used: 10_000,
                remaining: 50_000,
                expires_at: None,
                unit: "micro_credit".to_owned(),
                booster_remaining: None,
                booster_count: None,
                booster_next_expires_at: None,
            }),
            free_pool: None,
            window_limits: None,
            window_five_hour_continue_enabled: Some(false),
        };
        let scope_a = QuotaCacheScope {
            principal_id: "user-1".to_owned(),
            connection_id: "11234567-89ab-4def-8123-456789abcdef".to_owned(),
            connection_revision: 1,
            catalog_epoch: 1,
        };
        assert_eq!(
            quota_state_on_open(CardQuotaState::Idle, &scope_a, 10_000.0),
            CardQuotaState::Loading
        );
        let ready = quota_state_on_result(
            CardQuotaState::Loading,
            scope_a.clone(),
            Ok(sample()),
            10_000.0,
        );
        // Re-opening within 45s serves stale immediately while refreshing.
        let reopening = quota_state_on_open(ready.clone(), &scope_a, 10_000.0 + 30_000.0);
        assert!(matches!(
            reopening,
            CardQuotaState::Ready {
                refreshing: true,
                stale: true,
                refresh_failed: false,
                ..
            }
        ));
        // Refresh failure keeps stale summary visible and flags failure explicitly.
        let failed = quota_state_on_result(reopening, scope_a.clone(), Err(()), 41_000.0);
        assert!(matches!(
            failed,
            CardQuotaState::Ready {
                refreshing: false,
                stale: true,
                refresh_failed: true,
                ..
            }
        ));
        // Past 45s window clears stale cache and enters Loading.
        assert_eq!(
            quota_state_on_open(
                ready.clone(),
                &scope_a,
                10_000.0 + QUOTA_SWR_WINDOW_MS + 1.0
            ),
            CardQuotaState::Loading
        );
        // Changing principal, connection ID, or revision (re-login) invalidates cache immediately.
        let scope_other_user = QuotaCacheScope {
            principal_id: "user-2".to_owned(),
            ..scope_a.clone()
        };
        let scope_relogin = QuotaCacheScope {
            connection_revision: 2,
            ..scope_a.clone()
        };
        let scope_same_rev_relogin = QuotaCacheScope {
            catalog_epoch: 2,
            ..scope_a.clone()
        };
        assert_eq!(
            quota_state_on_open(ready.clone(), &scope_other_user, 15_000.0),
            CardQuotaState::Loading
        );
        assert_eq!(
            quota_state_on_open(ready.clone(), &scope_relogin, 15_000.0),
            CardQuotaState::Loading
        );
        assert_eq!(
            quota_state_on_open(ready, &scope_same_rev_relogin, 15_000.0),
            CardQuotaState::Loading
        );
    }

    #[test]
    fn toggle_unconfirmed_clears_only_on_same_scope_explicit_boolean_reread() {
        let scope = QuotaCacheScope {
            principal_id: "user-1".to_owned(),
            connection_id: "11234567-89ab-4def-8123-456789abcdef".to_owned(),
            connection_revision: 1,
            catalog_epoch: 1,
        };
        let other = QuotaCacheScope {
            connection_revision: 2,
            ..scope.clone()
        };
        let make_summary = |pref: Option<bool>| SdkGatewayQuotaSummaryResponse {
            schema_version: 1,
            connection_id: "11234567-89ab-4def-8123-456789abcdef".to_owned(),
            free_total_etu: 0,
            credit_unit: None,
            subscription_pool: None,
            free_pool: None,
            window_limits: None,
            window_five_hour_continue_enabled: pref,
        };
        // Explicit boolean on same scope clears unconfirmed notice.
        assert!(!reconcile_toggle_unconfirmed(
            Some(&scope),
            &scope,
            &Ok(make_summary(Some(true)))
        ));
        // Missing window field (200 with None) keeps unconfirmed notice.
        assert!(reconcile_toggle_unconfirmed(
            Some(&scope),
            &scope,
            &Ok(make_summary(None))
        ));
        // Reread error keeps unconfirmed notice.
        assert!(reconcile_toggle_unconfirmed(Some(&scope), &scope, &Err(())));
        // Scope drift keeps unconfirmed notice.
        assert!(reconcile_toggle_unconfirmed(
            Some(&other),
            &scope,
            &Ok(make_summary(Some(false)))
        ));
    }

    #[test]
    fn account_bridge_usage_helpers_guard_server_bps_and_no_silent_fallback() {
        use openmybot_contracts::account_bridge::{
            AccountBridgeConnector, AccountBridgeUsageWindow,
        };
        use openmybot_contracts::model_connections::ModelConnectionSource;
        use openmybot_contracts::runtime_capabilities::{
            RuntimeCapabilityReasonCode, RuntimeCapabilityState,
        };

        let ready_entry = RuntimeCapabilityEntry::try_new(
            RuntimeCapabilityId::ModelAccountBridge,
            RuntimeCapabilityState::Ready,
            RuntimeCapabilityReasonCode::CurrentChecksAvailable,
        )
        .unwrap();
        assert!(!account_bridge_usage_allowed(
            false,
            RuntimeCapabilitiesStatus::Ready,
            Some(ready_entry)
        ));
        assert!(account_bridge_usage_allowed(
            true,
            RuntimeCapabilitiesStatus::Ready,
            Some(ready_entry)
        ));
        assert_eq!(bps_to_remaining_pct(7235), 72);
        assert_eq!(bps_to_remaining_pct(7250), 73);
        assert_eq!(bps_to_remaining_pct(10_500), 100);

        let conn_bad = AccountBridgeConnection {
            id: "11234567-89ab-4def-8123-456789abcdef".to_owned(),
            source: ModelConnectionSource::AccountBridge,
            connector: AccountBridgeConnector::Openai,
            name: "Expired A".to_owned(),
            account_id: "a".to_owned(),
            enabled: true,
            revision: 1,
            credential_generation: 1,
            state: AccountBridgeConnectionState::AuthRequired,
            needs_login: true,
            created_at: time::OffsetDateTime::UNIX_EPOCH,
            updated_at: time::OffsetDateTime::UNIX_EPOCH,
        };
        let conn_ok = AccountBridgeConnection {
            id: "21234567-89ab-4def-8123-456789abcdef".to_owned(),
            name: "Ready B".to_owned(),
            state: AccountBridgeConnectionState::Ready,
            needs_login: false,
            ..conn_bad.clone()
        };
        let list = [conn_bad.clone(), conn_ok.clone()];
        // Explicit selection of inoperable connection NEVER silently falls back to conn_ok.
        assert_eq!(
            resolve_bridge_usage_target(&list, Some(&conn_bad.id), &[&conn_ok.id]),
            Err(Some("Expired A"))
        );
        assert_eq!(
            resolve_bridge_usage_target(&list, Some(&conn_ok.id), &[]),
            Ok(&conn_ok)
        );
        assert_eq!(
            resolve_bridge_usage_target(&list, None, &[&conn_bad.id, &conn_ok.id]),
            Ok(&conn_ok)
        );

        let summary = AccountBridgeUsageSummaryResponse {
            schema_version: 1,
            connection_id: conn_ok.id.clone(),
            connector: AccountBridgeConnector::Openai,
            state: AccountBridgeUsageState::Unknown,
            reason_code: None,
            remaining_bps: Some(5040),
            limiting_window_label: Some("five_hour".to_owned()),
            resets_at: None,
            windows: vec![AccountBridgeUsageWindow {
                label: "five_hour".to_owned(),
                limit_decimal: None,
                used_decimal: None,
                remaining_bps: Some(5050),
                resets_at: None,
            }],
            observed_at: "2026-12-30T15:00:00Z".to_owned(),
        };
        let rows = bridge_summary_rows(Locale::en, &summary, 0.0);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].label, "five_hour");
        assert_eq!(rows[0].remaining_pct, Some(51));
    }
}
