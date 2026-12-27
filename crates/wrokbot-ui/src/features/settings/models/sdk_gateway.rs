//! SDK gateway login, connection lifecycle, catalog refresh, persisted model catalog display,
//! and read-only subscription two-pool quota summary inside `/settings/models`
//! (`spec revision R489`, `spec revision R490`, `spec revision R492` / `V53-11`).

#![cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, unused_variables)
)]

use std::collections::BTreeMap;

use leptos::prelude::*;
use openmybot_contracts::runtime_capabilities::RuntimeCapabilityId;
use openmybot_contracts::sdk_gateway_login::{
    BeginSdkGatewayLogin, SdkGatewayConnectionState, SdkGatewayConnectionSummary, SdkGatewayLogin,
    SdkGatewayLoginState, SdkGatewayVendorRevocation,
};
#[cfg(test)]
use openmybot_contracts::sdk_gateway_model_catalog::{SdkGatewayFreePool, SdkGatewayWindowLimit};
use openmybot_contracts::sdk_gateway_model_catalog::{
    SdkGatewayModelCatalogEntry, SdkGatewayModelCatalogRefresh, SdkGatewayModelProtocol,
    SdkGatewayQuotaSummaryResponse, SdkGatewaySubscriptionPool,
};

#[cfg(test)]
use super::oauth_login_shared::LOGIN_EXPIRY_GRACE_MS;
pub(crate) use super::oauth_login_shared::ReloginPrior;
use super::oauth_login_shared::{
    CatalogRowView, ReadStatus, prewarm_on_focus, prewarm_on_mouseenter,
    render_connection_tech_details, render_inline_notices, render_model_catalog_disclosure,
    render_non_interactive_capability_gate, render_optional_name_field, split_connection_summary,
};
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) use super::oauth_login_shared::{LOGIN_POLL_FAST_MS, LOGIN_POLL_WAITING_MS};
#[cfg(target_arch = "wasm32")]
pub(crate) use super::oauth_login_shared::{
    LoginPollGate, install_login_resume_wake, trigger_sdk_gateway_prewarm,
};
#[cfg(any(target_arch = "wasm32", test))]
use super::oauth_login_shared::{PollTiming, evaluate_adaptive_poll_timing, relogin_needs_repick};
#[cfg(any(target_arch = "wasm32", test))]
use crate::api::ApiError;
#[cfg(target_arch = "wasm32")]
use crate::api::{
    begin_sdk_gateway_login, cancel_sdk_gateway_login, disconnect_sdk_gateway_connection,
    get_sdk_gateway_login, get_sdk_gateway_quota_summary, list_all_sdk_gateway_model_catalog,
    list_sdk_gateway_connections, refresh_sdk_gateway_model_catalog,
};
use crate::features::bot_threads::model::{free_pool_eligible_label, image_input_label};
use crate::features::layout::PageEmpty;
use crate::i18n::{Locale, t, t_string, td_string, use_i18n};
use crate::icons::Icon;
#[cfg(target_arch = "wasm32")]
use crate::primitives::timing::schedule_timeout;
use crate::primitives::{IconSize, IconView, NoticeTone};
use crate::runtime_capabilities::{
    RuntimeCapabilitiesDirectory, SourceSurfacePolicy, source_surface_policy,
};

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
    let fast_phase = matches!(
        login.state,
        SdkGatewayLoginState::Starting | SdkGatewayLoginState::Completing
    );
    match evaluate_adaptive_poll_timing(
        login.expires_at.unix_timestamp_nanos(),
        now_ms,
        final_poll_done,
        fast_phase,
    ) {
        PollTiming::ScheduleNext(delay) => PollDecision::ScheduleNext(delay),
        PollTiming::FinalPoll => PollDecision::FinalPoll,
        PollTiming::StopTimedOut => PollDecision::StopTimedOut,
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
    let matched_revision = refreshed_connections
        .iter()
        .find(|row| {
            row.connection_id
                .eq_ignore_ascii_case(enrolled_connection_id)
        })
        .map(|row| row.revision);
    relogin_needs_repick(prior, enrolled_connection_id, matched_revision)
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
    /// Sign-in enrolled while external browser unfocused the desktop window; prompt local
    /// confirmation before refreshing models (`V53-12` / `R494`).
    #[cfg_attr(not(test), allow(dead_code))]
    EnrolledNeedsRefreshConfirmation,
    /// `202 ReconciliationRequired`: authority changed mid-write; reload without replay.
    WriteReconcileRequired,
    /// `401 LocalConfirmationRequired` on Desktop: gentle non-error guidance (zero auto-replay).
    LocalConfirmationNeeded,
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
        ApiError::LocalConfirmationRequired => GatewayFeedback::LocalConfirmationNeeded,
        ApiError::Forbidden | ApiError::Unauthorized => GatewayFeedback::WriteFreshAuthRequired,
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

/// Preserve the post-enrollment success message when external OAuth unfocused the desktop window.
#[cfg(test)]
#[must_use]
pub(crate) fn post_login_refresh_feedback(
    result: Result<SdkGatewayModelCatalogRefresh, ApiError>,
) -> GatewayFeedback {
    match result {
        Ok(receipt) => GatewayFeedback::CatalogRefreshed(receipt),
        Err(ApiError::LocalConfirmationRequired) => {
            GatewayFeedback::EnrolledNeedsRefreshConfirmation
        }
        Err(error) => write_error_feedback(error),
    }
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
        | GatewayFeedback::CatalogRefreshed(_)
        | GatewayFeedback::EnrolledNeedsRefreshConfirmation
        | GatewayFeedback::LocalConfirmationNeeded => NoticeTone::Status,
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
        GatewayFeedback::EnrolledNeedsRefreshConfirmation => {
            td_string!(locale, models.gateway_login_enrolled_confirm_refresh).to_owned()
        }
        GatewayFeedback::WriteReconcileRequired => {
            td_string!(locale, models.gateway_write_reconcile).to_owned()
        }
        GatewayFeedback::LocalConfirmationNeeded => {
            td_string!(locale, local_confirmation.required_action_hint).to_owned()
        }
        GatewayFeedback::WriteFreshAuthRequired => {
            td_string!(locale, models.gateway_write_forbidden).to_owned()
        }
        GatewayFeedback::WriteConflict => td_string!(locale, models.conflict).to_owned(),
        GatewayFeedback::WriteFailed => td_string!(locale, models.gateway_write_failed).to_owned(),
    }
}

fn connection_state_indicator(
    locale: Locale,
    state: SdkGatewayConnectionState,
    enabled: bool,
) -> (&'static str, &'static str) {
    if !enabled {
        return ("muted", td_string!(locale, models.disabled));
    }
    match state {
        SdkGatewayConnectionState::Ready => {
            ("ready", td_string!(locale, models.gateway_state_ready))
        }
        SdkGatewayConnectionState::Missing => {
            ("muted", td_string!(locale, models.gateway_state_missing))
        }
        SdkGatewayConnectionState::RotationPending => (
            "caution",
            td_string!(locale, models.gateway_state_rotation_pending),
        ),
        SdkGatewayConnectionState::AuthRequired => (
            "caution",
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

/// Per-connection on-demand read state for `GET /api/me/sdk-gateway-connections/{id}/quota-summary`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
enum ConnectionQuotaState {
    Loading,
    Ready(Box<SdkGatewayQuotaSummaryResponse>),
    Failed,
}

/// Select operable `ready` SDK gateway connections eligible for on-demand quota summary fetch
/// (`V53-11` rule 7: zero requests when no operable ready connection exists).
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn select_quota_summary_targets(
    connections: &[SdkGatewayConnectionSummary],
) -> Vec<String> {
    connections
        .iter()
        .filter(|row| {
            row.state == SdkGatewayConnectionState::Ready && row.enabled && !row.needs_login
        })
        .map(|row| row.connection_id.clone())
        .collect()
}

/// Exact integer conversion from micro-credits (`1/1000` Credit) to a canonical decimal string
/// without floating-point rounding drift.
#[must_use]
pub(crate) fn format_micro_credits_as_credits(micro: i64) -> String {
    let abs = i128::from(micro).unsigned_abs();
    let whole = abs / 1000;
    let frac = abs % 1000;
    let sign = if micro < 0 { "-" } else { "" };
    if frac == 0 {
        format!("{sign}{whole}")
    } else {
        let frac_text = format!("{frac:03}");
        let trimmed = frac_text.trim_end_matches('0');
        format!("{sign}{whole}.{trimmed}")
    }
}

/// Format one pool integer (`quota`/`used`/`remaining`/`boosterRemaining`) strictly honoring
/// `V53-11` rule 3: divide by 1000 for Credits ONLY when `unit == "MICRO_CREDIT"`; otherwise
/// display the raw integer alongside the raw unit without conversion.
#[must_use]
pub(crate) fn format_pool_amount(locale: Locale, amount: i64, unit: &str) -> String {
    if unit == "MICRO_CREDIT" {
        format!("{} Credits", format_micro_credits_as_credits(amount))
    } else if unit.trim().is_empty() {
        format!(
            "{amount} ({})",
            td_string!(locale, models.gateway_quota_unknown_unit)
        )
    } else {
        format!("{amount} ({unit})")
    }
}

/// Format `freeTotalEtu` strictly in ETU (`V53-11` rule 3: NEVER divide ETU by 1000).
#[must_use]
pub(crate) fn format_free_total_etu(_locale: Locale, etu: i64) -> String {
    format!("{etu} ETU")
}

/// Format optional `creditUnit` strictly honoring `V53-11` rule 3: recognize only `"OFFICIAL_CNY"`
/// and `"COST_CNY"`; `None` renders nothing and unknown strings never convert to CNY.
#[must_use]
pub(crate) fn format_credit_unit_label(
    locale: Locale,
    credit_unit: Option<&str>,
) -> Option<String> {
    match credit_unit {
        Some("OFFICIAL_CNY") => {
            Some(td_string!(locale, models.gateway_quota_credit_unit_official_cny).to_owned())
        }
        Some("COST_CNY") => {
            Some(td_string!(locale, models.gateway_quota_credit_unit_cost_cny).to_owned())
        }
        Some(other) if !other.trim().is_empty() => Some(format!(
            "{other} ({})",
            td_string!(locale, models.gateway_quota_credit_unit_unrecognized)
        )),
        _ => None,
    }
}

/// Format the subscription booster sub-row ONLY when all three booster fields are non-null
/// (`V53-11` rule 4: any missing field omits the sub-row without synthesizing `0`).
#[must_use]
pub(crate) fn format_booster_line(
    locale: Locale,
    pool: &SdkGatewaySubscriptionPool,
) -> Option<String> {
    let remaining = pool.booster_remaining?;
    let count = pool.booster_count?;
    let expires = pool
        .booster_next_expires_at
        .as_deref()
        .filter(|text| !text.trim().is_empty())?;
    let remaining_text = format_pool_amount(locale, remaining, &pool.unit);
    Some(format!(
        "{} ({count}): {remaining_text} {} · {} {expires}",
        td_string!(locale, models.gateway_quota_booster_label),
        td_string!(locale, models.gateway_quota_remaining_label),
        td_string!(locale, models.gateway_quota_expires_label),
    ))
}

/// Compute an integer usage percentage `0..=100` ONLY when a positive denominator exists and
/// usage is non-negative (`UI spec v5.3` §8.1: never synthesize percentages when `total <= 0`).
#[must_use]
pub(crate) fn quota_used_percent(used: i64, total: i64) -> Option<u32> {
    if total <= 0 || used < 0 {
        return None;
    }
    let pct = (i128::from(used) * 100) / i128::from(total);
    Some(pct.clamp(0, 100) as u32)
}

/// Remaining percentage clamped to `0..=100` (`None` when `total <= 0` or `used < 0`).
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn quota_remaining_percent(used: i64, total: i64) -> Option<u32> {
    quota_used_percent(used, total).map(|pct| 100_u32.saturating_sub(pct))
}

/// Current epoch milliseconds (`js_sys::Date::now()` on wasm32, `OffsetDateTime::now_utc()` on native).
#[must_use]
pub(crate) fn current_epoch_ms() -> f64 {
    #[cfg(target_arch = "wasm32")]
    {
        js_sys::Date::now()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        (time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as f64
    }
}

/// Localized short reset time (`HH:MM` within 24h, localized month/day beyond 24h).
#[must_use]
pub(crate) fn format_short_reset_time(
    locale: Locale,
    rfc3339: &str,
    now_ms: f64,
) -> Option<String> {
    let trimmed = rfc3339.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed =
        time::OffsetDateTime::parse(trimmed, &time::format_description::well_known::Rfc3339)
            .ok()?;
    let target_ms = (parsed.unix_timestamp_nanos() / 1_000_000) as f64;
    let within_day = (target_ms - now_ms).abs() < 86_400_000.0;
    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::JsValue;
        let date = js_sys::Date::new(&JsValue::from_f64(target_ms));
        if within_day {
            let hh = date.get_hours();
            let mm = date.get_minutes();
            return Some(format!("{hh:02}:{mm:02}"));
        }
        let month = date.get_month() + 1;
        let day = date.get_date();
        let text = match locale {
            Locale::en => {
                let names = [
                    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov",
                    "Dec",
                ];
                let m = names
                    .get(month.saturating_sub(1) as usize)
                    .copied()
                    .unwrap_or("?");
                format!("{m} {day}")
            }
            Locale::zh_CN | Locale::ja => format!("{month}月{day}日"),
            Locale::ko => format!("{month}월 {day}일"),
        };
        Some(text)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let utc = parsed.to_offset(time::UtcOffset::UTC);
        if within_day {
            return Some(format!("{:02}:{:02}", utc.hour(), utc.minute()));
        }
        let month = u8::from(utc.month());
        let day = utc.day();
        let text = match locale {
            Locale::en => {
                let names = [
                    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov",
                    "Dec",
                ];
                let m = names
                    .get(usize::from(month.saturating_sub(1)))
                    .copied()
                    .unwrap_or("?");
                format!("{m} {day}")
            }
            Locale::zh_CN | Locale::ja => format!("{month}月{day}日"),
            Locale::ko => format!("{month}월 {day}일"),
        };
        Some(text)
    }
}

/// Format an epoch-millisecond timestamp as local `HH:MM:SS` (UTC on non-wasm32 tests).
#[cfg(any(target_arch = "wasm32", test))]
#[must_use]
pub(crate) fn format_local_hms(epoch_ms: f64) -> String {
    #[cfg(target_arch = "wasm32")]
    {
        use wasm_bindgen::JsValue;
        let date = js_sys::Date::new(&JsValue::from_f64(epoch_ms));
        format!(
            "{:02}:{:02}:{:02}",
            date.get_hours(),
            date.get_minutes(),
            date.get_seconds()
        )
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let nanos = (epoch_ms * 1_000_000.0) as i128;
        let utc = time::OffsetDateTime::from_unix_timestamp_nanos(nanos)
            .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
            .to_offset(time::UtcOffset::UTC);
        format!("{:02}:{:02}:{:02}", utc.hour(), utc.minute(), utc.second())
    }
}

#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SubscriptionPoolView {
    pub(crate) usage_line: String,
    pub(crate) used_percent: Option<u32>,
    pub(crate) expires_line: Option<String>,
    pub(crate) booster_line: Option<String>,
}

#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FreePoolView {
    pub(crate) usage_line: String,
    pub(crate) used_percent: Option<u32>,
    pub(crate) expires_line: Option<String>,
    pub(crate) eligible_models_line: String,
}

#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WindowLimitView {
    pub(crate) kind_label: String,
    pub(crate) usage_line: String,
    pub(crate) used_percent: Option<u32>,
    pub(crate) reset_line: Option<String>,
    pub(crate) inflight_line: String,
    pub(crate) soft_continuing_line: Option<String>,
}

#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WindowSectionView {
    pub(crate) continue_enabled_line: Option<String>,
    pub(crate) items: Vec<WindowLimitView>,
}

/// Pure, strictly separated display model for one `SdkGatewayQuotaSummaryResponse` (`V53-11`).
#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QuotaSummaryView {
    pub(crate) free_etu_value: String,
    pub(crate) credit_unit_line: Option<String>,
    pub(crate) subscription_pool: Option<SubscriptionPoolView>,
    pub(crate) free_pool: Option<FreePoolView>,
    pub(crate) window_section: Option<WindowSectionView>,
}

/// One structured metric tile rendered by the minimalist quota summary card (`UI spec v5.3`).
#[derive(Clone, Debug, PartialEq, Eq)]
struct QuotaTile {
    title: String,
    headline: String,
    percent: Option<u32>,
    details: Vec<String>,
}

/// One flat display row kept for quota separation test assertions.
#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
struct QuotaDisplayRow {
    label: Option<&'static str>,
    text: String,
}

fn format_window_kind(locale: Locale, kind: &str) -> String {
    match kind {
        "FIVE_HOUR" => td_string!(locale, models.gateway_quota_window_five_hour).to_owned(),
        "WEEKLY" => td_string!(locale, models.gateway_quota_window_weekly).to_owned(),
        other => other.to_owned(),
    }
}

fn format_pool_usage(locale: Locale, remaining: i64, quota: i64, used: i64, unit: &str) -> String {
    format!(
        "{} {} / {} ({} {})",
        td_string!(locale, models.gateway_quota_remaining_label),
        format_pool_amount(locale, remaining, unit),
        format_pool_amount(locale, quota, unit),
        td_string!(locale, models.gateway_quota_used_label),
        format_pool_amount(locale, used, unit),
    )
}

fn format_optional_expires(locale: Locale, expires_at: Option<&str>) -> Option<String> {
    expires_at
        .filter(|text| !text.trim().is_empty())
        .map(|timestamp| {
            format!(
                "{} {timestamp}",
                td_string!(locale, models.gateway_quota_expires_label)
            )
        })
}

fn format_eligible_models(locale: Locale, eligible_models: &[String]) -> String {
    if eligible_models.is_empty() {
        td_string!(locale, models.gateway_quota_eligible_models_empty).to_owned()
    } else {
        format!(
            "{} ({}): {}",
            td_string!(locale, models.gateway_quota_eligible_models_label),
            eligible_models.len(),
            eligible_models.join(", ")
        )
    }
}

#[cfg(test)]
fn build_subscription_pool_view(
    locale: Locale,
    pool: &SdkGatewaySubscriptionPool,
) -> SubscriptionPoolView {
    SubscriptionPoolView {
        usage_line: format_pool_usage(locale, pool.remaining, pool.quota, pool.used, &pool.unit),
        used_percent: quota_used_percent(pool.used, pool.quota),
        expires_line: format_optional_expires(locale, pool.expires_at.as_deref()),
        booster_line: format_booster_line(locale, pool),
    }
}

#[cfg(test)]
fn build_free_pool_view(locale: Locale, pool: &SdkGatewayFreePool) -> FreePoolView {
    FreePoolView {
        usage_line: format_pool_usage(locale, pool.remaining, pool.quota, pool.used, &pool.unit),
        used_percent: quota_used_percent(pool.used, pool.quota),
        expires_line: format_optional_expires(locale, pool.expires_at.as_deref()),
        eligible_models_line: format_eligible_models(locale, &pool.eligible_models),
    }
}

#[cfg(test)]
fn build_window_limit_view(locale: Locale, limit: &SdkGatewayWindowLimit) -> WindowLimitView {
    let usage_line = format!(
        "{} Credits / {} Credits",
        format_micro_credits_as_credits(limit.used_credits),
        format_micro_credits_as_credits(limit.limit_credits),
    );
    let reset_line = limit
        .reset_at
        .as_deref()
        .filter(|text| !text.trim().is_empty())
        .map(|timestamp| {
            let short = format_short_reset_time(locale, timestamp, current_epoch_ms())
                .unwrap_or_else(|| timestamp.trim().to_owned());
            format!(
                "{} {short}",
                td_string!(locale, models.gateway_quota_window_reset_label)
            )
        });
    let inflight_label = td_string!(locale, models.gateway_quota_window_inflight_label);
    let inflight_line = match limit.inflight_held_credits {
        Some(held) => format!(
            "{inflight_label}: {} Credits",
            format_micro_credits_as_credits(held)
        ),
        None => format!(
            "{inflight_label}: {}",
            td_string!(locale, models.gateway_quota_window_unknown)
        ),
    };
    let soft_continuing_line = match limit.five_hour_soft_continuing {
        Some(true) => {
            Some(td_string!(locale, models.gateway_quota_window_soft_continuing_on).to_owned())
        }
        Some(false) => {
            Some(td_string!(locale, models.gateway_quota_window_soft_continuing_off).to_owned())
        }
        None => None,
    };
    WindowLimitView {
        kind_label: format_window_kind(locale, &limit.kind),
        usage_line,
        used_percent: quota_used_percent(limit.used_credits, limit.limit_credits),
        reset_line,
        inflight_line,
        soft_continuing_line,
    }
}

/// Build the pure, honest two-pool display view model (`V53-11` rules 1, 3, 4, 5, 6).
#[cfg(test)]
#[must_use]
pub(crate) fn build_quota_summary_view(
    locale: Locale,
    summary: &SdkGatewayQuotaSummaryResponse,
) -> QuotaSummaryView {
    let window_section = summary.window_limits.as_ref().map(|limits| {
        let continue_enabled_line = match summary.window_five_hour_continue_enabled {
            Some(true) => {
                Some(td_string!(locale, models.gateway_quota_window_continue_enabled).to_owned())
            }
            Some(false) => {
                Some(td_string!(locale, models.gateway_quota_window_continue_disabled).to_owned())
            }
            None => None,
        };
        let items = limits
            .iter()
            .map(|limit| build_window_limit_view(locale, limit))
            .collect();
        WindowSectionView {
            continue_enabled_line,
            items,
        }
    });
    QuotaSummaryView {
        free_etu_value: format_free_total_etu(locale, summary.free_total_etu),
        credit_unit_line: format_credit_unit_label(locale, summary.credit_unit.as_deref()),
        subscription_pool: summary
            .subscription_pool
            .as_ref()
            .map(|pool| build_subscription_pool_view(locale, pool)),
        free_pool: summary
            .free_pool
            .as_ref()
            .map(|pool| build_free_pool_view(locale, pool)),
        window_section,
    }
}

#[inline(never)]
fn build_quota_tiles(locale: Locale, summary: &SdkGatewayQuotaSummaryResponse) -> Vec<QuotaTile> {
    let mut tiles = Vec::with_capacity(5);
    let mut gift_details = Vec::new();
    if let Some(credit_unit) = format_credit_unit_label(locale, summary.credit_unit.as_deref()) {
        gift_details.push(credit_unit);
    }
    tiles.push(QuotaTile {
        title: td_string!(locale, models.gateway_quota_free_etu_label).to_owned(),
        headline: format_free_total_etu(locale, summary.free_total_etu),
        percent: None,
        details: gift_details,
    });

    if let Some(pool) = &summary.subscription_pool {
        let mut details = Vec::new();
        if let Some(exp) = format_optional_expires(locale, pool.expires_at.as_deref()) {
            details.push(exp);
        }
        if let Some(booster) = format_booster_line(locale, pool) {
            details.push(booster);
        }
        tiles.push(QuotaTile {
            title: td_string!(locale, models.gateway_quota_subscription_pool).to_owned(),
            headline: format_pool_usage(locale, pool.remaining, pool.quota, pool.used, &pool.unit),
            percent: quota_used_percent(pool.used, pool.quota),
            details,
        });
    }

    if let Some(pool) = &summary.free_pool {
        let mut details = Vec::new();
        if let Some(exp) = format_optional_expires(locale, pool.expires_at.as_deref()) {
            details.push(exp);
        }
        details.push(format_eligible_models(locale, &pool.eligible_models));
        tiles.push(QuotaTile {
            title: td_string!(locale, models.gateway_quota_free_pool).to_owned(),
            headline: format_pool_usage(locale, pool.remaining, pool.quota, pool.used, &pool.unit),
            percent: quota_used_percent(pool.used, pool.quota),
            details,
        });
    }

    if let Some(limits) = &summary.window_limits {
        let mut cont_line = match summary.window_five_hour_continue_enabled {
            Some(true) => {
                Some(td_string!(locale, models.gateway_quota_window_continue_enabled).to_owned())
            }
            Some(false) => {
                Some(td_string!(locale, models.gateway_quota_window_continue_disabled).to_owned())
            }
            None => None,
        };
        if limits.is_empty() {
            tiles.push(QuotaTile {
                title: td_string!(locale, models.gateway_quota_window_title).to_owned(),
                headline: td_string!(locale, models.gateway_quota_window_empty).to_owned(),
                percent: None,
                details: cont_line.into_iter().collect(),
            });
        } else {
            let inflight_label = td_string!(locale, models.gateway_quota_window_inflight_label);
            let unknown = td_string!(locale, models.gateway_quota_window_unknown);
            let reset_label = td_string!(locale, models.gateway_quota_window_reset_label);
            for limit in limits {
                let mut details = vec![match limit.inflight_held_credits {
                    Some(held) => format!(
                        "{inflight_label}: {} Credits",
                        format_micro_credits_as_credits(held)
                    ),
                    None => format!("{inflight_label}: {unknown}"),
                }];
                match limit.five_hour_soft_continuing {
                    Some(true) => details.push(
                        td_string!(locale, models.gateway_quota_window_soft_continuing_on)
                            .to_owned(),
                    ),
                    Some(false) => details.push(
                        td_string!(locale, models.gateway_quota_window_soft_continuing_off)
                            .to_owned(),
                    ),
                    None => {}
                }
                if let Some(ts) = limit
                    .reset_at
                    .as_deref()
                    .filter(|text| !text.trim().is_empty())
                {
                    let short = format_short_reset_time(locale, ts, current_epoch_ms())
                        .unwrap_or_else(|| ts.trim().to_owned());
                    details.push(format!("{reset_label} {short}"));
                }
                if let Some(cont) = cont_line.take() {
                    details.push(cont);
                }
                tiles.push(QuotaTile {
                    title: format_window_kind(locale, &limit.kind),
                    headline: format!(
                        "{} Credits / {} Credits",
                        format_micro_credits_as_credits(limit.used_credits),
                        format_micro_credits_as_credits(limit.limit_credits),
                    ),
                    percent: quota_used_percent(limit.used_credits, limit.limit_credits),
                    details,
                });
            }
        }
    }
    tiles
}

#[cfg(test)]
#[inline(never)]
fn flatten_quota_summary_rows(
    locale: Locale,
    summary: &SdkGatewayQuotaSummaryResponse,
) -> Vec<QuotaDisplayRow> {
    let model = build_quota_summary_view(locale, summary);
    let mut rows = Vec::with_capacity(8);
    rows.push(QuotaDisplayRow {
        label: Some(td_string!(locale, models.gateway_quota_title)),
        text: model.credit_unit_line.unwrap_or_default(),
    });
    rows.push(QuotaDisplayRow {
        label: Some(td_string!(locale, models.gateway_quota_free_etu_label)),
        text: model.free_etu_value,
    });
    if let Some(pool) = model.subscription_pool {
        let text = match pool.expires_line {
            Some(exp) => format!("{} · {exp}", pool.usage_line),
            None => pool.usage_line,
        };
        rows.push(QuotaDisplayRow {
            label: Some(td_string!(locale, models.gateway_quota_subscription_pool)),
            text,
        });
        if let Some(booster) = pool.booster_line {
            rows.push(QuotaDisplayRow {
                label: None,
                text: booster,
            });
        }
    }
    if let Some(pool) = model.free_pool {
        let text = match pool.expires_line {
            Some(exp) => format!("{} · {exp}", pool.usage_line),
            None => pool.usage_line,
        };
        rows.push(QuotaDisplayRow {
            label: Some(td_string!(locale, models.gateway_quota_free_pool)),
            text,
        });
        rows.push(QuotaDisplayRow {
            label: None,
            text: pool.eligible_models_line,
        });
    }
    if let Some(section) = model.window_section {
        rows.push(QuotaDisplayRow {
            label: Some(td_string!(locale, models.gateway_quota_window_title)),
            text: section.continue_enabled_line.unwrap_or_default(),
        });
        if section.items.is_empty() {
            rows.push(QuotaDisplayRow {
                label: None,
                text: td_string!(locale, models.gateway_quota_window_empty).to_owned(),
            });
        } else {
            for item in section.items {
                let mut parts = vec![item.kind_label, item.usage_line, item.inflight_line];
                if let Some(soft) = item.soft_continuing_line {
                    parts.push(soft);
                }
                if let Some(reset) = item.reset_line {
                    parts.push(reset);
                }
                rows.push(QuotaDisplayRow {
                    label: None,
                    text: parts.join(" · "),
                });
            }
        }
    }
    rows
}

#[inline(never)]
pub(crate) fn render_quota_summary_card(
    locale: Locale,
    summary: &SdkGatewayQuotaSummaryResponse,
) -> AnyView {
    let tiles = build_quota_tiles(locale, summary);
    view! {
        <div class="ob-quota-grid">
            {tiles
                .into_iter()
                .map(|tile| {
                    let pct_label = tile.percent.map(|pct| format!("{pct}%"));
                    let meter = tile.percent.map(|pct| {
                        view! {
                            <progress class="ob-quota-meter" max="100" value=pct.to_string() />
                        }
                    });
                    let details_line = (!tile.details.is_empty()).then(|| tile.details.join(" · "));
                    view! {
                        <div class="ob-quota-tile">
                            <div class="flex justify-between gap-2 font-semibold text-fg">
                                <span>{tile.title}</span>
                                {pct_label.map(|label| view! { <span class="text-fg-muted">{label}</span> })}
                            </div>
                            {meter}
                            <div class="text-fg">{tile.headline}</div>
                            {details_line.map(|line| view! { <div class="text-fg-muted">{line}</div> })}
                        </div>
                    }
                })
                .collect_view()}
        </div>
    }
    .into_any()
}

/// SDK gateway management section mounted inside `/settings/models`.
#[component]
pub(super) fn SdkGatewaySection() -> impl IntoView {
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
        {move || {
            render_non_interactive_capability_gate(policy.get(), caps).unwrap_or_else(|| {
                view! { <SdkGatewayInteractive policy/> }.into_any()
            })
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
    let quota_summaries = RwSignal::new(BTreeMap::<String, ConnectionQuotaState>::new());
    let quota_epochs = RwSignal::new(BTreeMap::<String, u64>::new());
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
    #[cfg(target_arch = "wasm32")]
    let poll_gate = LoginPollGate::new();

    // Clear stale "local confirmation needed" prompt once OS confirmation succeeds (zero auto-replay).
    #[cfg(target_arch = "wasm32")]
    if let Some(control) = local_confirmation {
        Effect::new(move |previous: Option<u64>| {
            let current = control.confirmed_epoch().get();
            if previous.is_some()
                && previous != Some(current)
                && feedback.get_untracked() == Some(GatewayFeedback::LocalConfirmationNeeded)
            {
                feedback.set(None);
            }
            current
        });
    }

    // Leaving `/settings/models` or unmounting immediately cancels any in-flight poll timer.
    on_cleanup(move || {
        poll_epoch.try_update(|epoch| *epoch = epoch.saturating_add(1));
        #[cfg(target_arch = "wasm32")]
        poll_gate.reset();
    });

    // On-demand quota summary reader for one operable ready connection (zero background polling).
    let load_connection_quota = UnsyncCallback::new(move |connection_id: String| {
        let mut next_epoch = 1_u64;
        quota_epochs.update(|epochs| {
            let entry = epochs.entry(connection_id.clone()).or_insert(0);
            *entry = entry.saturating_add(1);
            next_epoch = *entry;
        });
        quota_summaries.update(|map| {
            map.insert(connection_id.clone(), ConnectionQuotaState::Loading);
        });
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local(async move {
            let result = get_sdk_gateway_quota_summary(&connection_id).await;
            let current = quota_epochs
                .try_with_untracked(|epochs| epochs.get(&connection_id).copied())
                .flatten();
            if current != Some(next_epoch) {
                return;
            }
            let next_state = match result {
                Ok(summary) => ConnectionQuotaState::Ready(Box::new(summary)),
                Err(_) => ConnectionQuotaState::Failed,
            };
            _ = quota_summaries.try_update(|map| {
                map.insert(connection_id, next_state);
            });
        });
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = next_epoch;
            quota_summaries.update(|map| {
                map.insert(connection_id, ConnectionQuotaState::Failed);
            });
        }
    });

    let reload_all = UnsyncCallback::new(move |()| {
        let epoch = read_epoch.get_untracked().saturating_add(1);
        read_epoch.set(epoch);
        connections_status.set(ReadStatus::Loading);
        catalog_status.set(ReadStatus::Loading);
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local(async move {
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
            // On-demand quota summary fetch for operable ready connections only (V53-11 rule 7).
            if let Some(conns) = loaded_connections {
                let quota_targets = select_quota_summary_targets(&conns);
                quota_epochs.update(|epochs| {
                    for (id, epoch) in epochs.iter_mut() {
                        if !quota_targets.iter().any(|target| target == id) {
                            *epoch = epoch.saturating_add(1);
                        }
                    }
                });
                quota_summaries.update(|map| {
                    map.retain(|id, _| quota_targets.iter().any(|target| target == id));
                });
                for target_id in quota_targets {
                    load_connection_quota.run(target_id);
                }
                // Guarded one-shot auto-refresh (G4): session-scoped `RuntimeCapabilitiesDirectory`
                // suppresses newly enrolled `(connection_id, revision)` pairs for 30s across all
                // entry points so backend `run_login_task` remains the sole automatic refresher.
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
        leptos::task::spawn_local(async move {
            let mut enrolled_rev = None;
            if let Ok(list) = list_sdk_gateway_connections().await {
                if relogin_requires_repick(prior.as_ref(), &list.connections, &enrolled_id) {
                    _ = repick_notice.try_set(true);
                }
                enrolled_rev = list
                    .connections
                    .iter()
                    .find(|row| {
                        row.connection_id.eq_ignore_ascii_case(&enrolled_id)
                            && row.state == SdkGatewayConnectionState::Ready
                            && row.enabled
                            && !row.needs_login
                    })
                    .map(|row| row.revision);
            }
            // Record in session-scoped `RuntimeCapabilitiesDirectory` so suppression and bounded
            // read-only catalog convergence survive navigating away from `/settings/models` and
            // cover all entry points without duplicating `POST /refresh` (`spec revision R495`).
            caps.record_sdk_gateway_enrolled_syncing(enrolled_id, enrolled_rev);
            if read_epoch.try_get_untracked().is_some() {
                reload_all.run(());
            }
        });
    });

    #[cfg(target_arch = "wasm32")]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn schedule_poll(
        delay_ms: i32,
        login_id: String,
        expected_epoch: u64,
        poll_epoch: RwSignal<u64>,
        poll_gate: LoginPollGate,
        active_login: RwSignal<Option<SdkGatewayLogin>>,
        relogin_prior: RwSignal<Option<ReloginPrior>>,
        feedback: RwSignal<Option<GatewayFeedback>>,
        caps: RuntimeCapabilitiesDirectory,
        reload_all: UnsyncCallback<()>,
        finalize_enrolled: UnsyncCallback<String>,
    ) {
        let Some(timer_gen) = poll_gate.next_timer_generation() else {
            return;
        };
        schedule_timeout(delay_ms, move || {
            if !poll_gate.is_timer_current(timer_gen) {
                return;
            }
            spawn_poll_step(
                login_id,
                expected_epoch,
                false,
                poll_epoch,
                poll_gate,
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
    #[allow(clippy::too_many_arguments)]
    fn spawn_poll_step(
        login_id: String,
        expected_epoch: u64,
        final_poll_done: bool,
        poll_epoch: RwSignal<u64>,
        poll_gate: LoginPollGate,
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
                            active_login.set(Some(snapshot.clone()));
                            feedback.set(Some(GatewayFeedback::LoginState(snapshot.state)));
                            if wake_again {
                                spawn_poll_step(
                                    login_id,
                                    expected_epoch,
                                    false,
                                    poll_epoch,
                                    poll_gate,
                                    active_login,
                                    relogin_prior,
                                    feedback,
                                    caps,
                                    reload_all,
                                    finalize_enrolled,
                                );
                            } else {
                                schedule_poll(
                                    delay_ms,
                                    login_id,
                                    expected_epoch,
                                    poll_epoch,
                                    poll_gate,
                                    active_login,
                                    relogin_prior,
                                    feedback,
                                    caps,
                                    reload_all,
                                    finalize_enrolled,
                                );
                            }
                        }
                        PollDecision::FinalPoll => {
                            active_login.set(Some(snapshot));
                            spawn_poll_step(
                                login_id,
                                expected_epoch,
                                true,
                                poll_epoch,
                                poll_gate,
                                active_login,
                                relogin_prior,
                                feedback,
                                caps,
                                reload_all,
                                finalize_enrolled,
                            );
                        }
                        PollDecision::StopTimedOut => {
                            poll_epoch.try_update(|e| *e = e.saturating_add(1));
                            poll_gate.reset();
                            active_login.set(None);
                            relogin_prior.set(None);
                            feedback.set(Some(GatewayFeedback::LoginState(
                                SdkGatewayLoginState::Expired,
                            )));
                            caps.reload();
                            reload_all.run(());
                        }
                        PollDecision::Stop(terminal) => {
                            poll_epoch.try_update(|e| *e = e.saturating_add(1));
                            poll_gate.reset();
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
                    poll_epoch.try_update(|e| *e = e.saturating_add(1));
                    poll_gate.reset();
                    active_login.set(None);
                    relogin_prior.set(None);
                    feedback.set(Some(GatewayFeedback::WriteFailed));
                    caps.reload();
                    reload_all.run(());
                }
                Err(_) => {
                    poll_epoch.try_update(|e| *e = e.saturating_add(1));
                    poll_gate.reset();
                    active_login.set(None);
                    relogin_prior.set(None);
                    feedback.set(Some(GatewayFeedback::WriteFailed));
                    caps.reload();
                    reload_all.run(());
                }
            }
        });
    }

    // Immediate 0ms poll wake on window focus / visibilitychange while an OAuth login is active.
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
            spawn_poll_step(
                login.login_id,
                epoch,
                false,
                poll_epoch,
                poll_gate,
                active_login,
                relogin_prior,
                feedback,
                caps,
                reload_all,
                finalize_enrolled,
            );
        }),
    );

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
            leptos::task::spawn_local(async move {
                let result = begin_sdk_gateway_login(&trimmed).await;
                if read_epoch.try_get_untracked().is_none() {
                    return;
                }
                write_busy.set(false);
                match result {
                    Ok(login) => {
                        connect_name.set(String::new());
                        poll_gate.reset();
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
                                LOGIN_POLL_FAST_MS,
                                login_id,
                                next_epoch,
                                poll_epoch,
                                poll_gate,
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
        leptos::task::spawn_local(async move {
            let result = cancel_sdk_gateway_login(&current.login_id).await;
            if read_epoch.try_get_untracked().is_none() {
                return;
            }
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
                        poll_gate.reset();
                        schedule_poll(
                            LOGIN_POLL_WAITING_MS,
                            current.login_id,
                            cancel_epoch,
                            poll_epoch,
                            poll_gate,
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
        leptos::task::spawn_local(async move {
            let result = refresh_sdk_gateway_model_catalog(&connection_id, revision).await;
            if result.is_ok() {
                caps.bump_v2_catalog();
            }
            caps.reload();
            if read_epoch.try_get_untracked().is_none() {
                return;
            }
            write_busy.set(false);
            match result {
                Ok(receipt) => {
                    feedback.set(Some(GatewayFeedback::CatalogRefreshed(receipt)));
                }
                Err(error) => {
                    crate::local_confirmation::prompt_if_required(local_confirmation, error);
                    feedback.set(Some(write_error_feedback(error)));
                }
            }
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
            #[cfg(target_arch = "wasm32")]
            let model_pref = use_context::<
                crate::features::channels::composer::model_preference::ModelPreferenceControl,
            >();
            write_busy.set(true);
            confirm_disconnect_id.set(None);
            feedback.set(None);
            #[cfg(target_arch = "wasm32")]
            leptos::task::spawn_local(async move {
                let result = disconnect_sdk_gateway_connection(&connection_id, revision).await;
                if result.is_ok() {
                    if let Some(pref) = model_pref {
                        pref.clear_if_connection_matches(&connection_id);
                    }
                    caps.bump_v2_catalog();
                }
                caps.reload();
                if read_epoch.try_get_untracked().is_none() {
                    return;
                }
                write_busy.set(false);
                match result {
                    Ok(disconnected) => {
                        feedback.set(Some(disconnect_receipt_feedback(
                            disconnected.vendor_revocation,
                        )));
                    }
                    Err(error) => {
                        crate::local_confirmation::prompt_if_required(local_confirmation, error);
                        feedback.set(Some(write_error_feedback(error)));
                    }
                }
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
    let catalog_rows = Signal::derive(move || {
        let locale = i18n.get_locale();
        let unpriced = td_string!(locale, models.unpriced_badge);
        catalog
            .get()
            .into_iter()
            .map(|entry| {
                let mut parts = vec![protocol_label(locale, entry.protocol)];
                if let Some(img) = image_input_label(locale, entry.image_input) {
                    parts.push(img);
                }
                parts.push(unpriced);
                CatalogRowView {
                    title: entry.name,
                    raw_model: entry.model,
                    tag: free_pool_eligible_label(locale, entry.free_pool_eligible),
                    meta: parts.join(" · "),
                    dot_tone: if entry.enabled { "ready" } else { "muted" },
                    status_label: if entry.enabled {
                        td_string!(locale, models.enabled)
                    } else {
                        td_string!(locale, models.disabled)
                    },
                }
            })
            .collect::<Vec<_>>()
    });

    view! {
        {move || {
            let locale = i18n.get_locale();
            let mut items = Vec::new();
            if matches!(policy.get(), SourceSurfacePolicy::Interactive { provider_unproven: true, .. }) {
                items.push((NoticeTone::Caution, td_string!(locale, models.gateway_provider_unproven_note).to_owned()));
            }
            if matches!(policy.get(), SourceSurfacePolicy::Interactive { provider_expired: true, .. }) {
                items.push((NoticeTone::Caution, td_string!(locale, models.gateway_provider_expired_note).to_owned()));
            }
            if repick_notice.get() {
                items.push((NoticeTone::Caution, td_string!(locale, models.gateway_relogin_repick).to_owned()));
            }
            if let Some(item) = feedback.get() {
                items.push((feedback_tone(&item), feedback_text(locale, &item)));
            }
            if connections_truncated.get() {
                items.push((NoticeTone::Caution, td_string!(locale, models.gateway_truncated).to_owned()));
            }
            render_inline_notices(items)
        }}

        <div class="ob-model-card">
            <div class="ob-model-card-head">
                <p class="text-xs text-fg-muted m-0">{move || t!(i18n, models.gateway_signin_hint)}</p>
                <div class="ob-compact-row-actions">
                    <button
                        type="button"
                        class="ob-button"
                        data-variant="chip"
                        data-size="sm"
                        disabled=move || reading.get() || write_busy.get()
                        on:click=move |_| {
                            caps.reload();
                            reload_all.run(());
                        }
                    >
                        <IconView icon=Icon::RefreshCw size=IconSize::Inline />
                        {move || t!(i18n, models.refresh)}
                    </button>
                    <button
                        id="sdk-gateway-connect"
                        type="button"
                        class="ob-button"
                        data-variant="primary"
                        data-size="sm"
                        disabled=move || controls_disabled.get()
                        aria-busy=move || (write_busy.get() && !login_in_progress.get()).to_string()
                        on:focus=prewarm_on_focus
                        on:mouseenter=prewarm_on_mouseenter
                        on:click=move |_| start_login.run((String::new(), None))
                    >
                        <IconView icon=Icon::LogIn size=IconSize::Inline />
                        {move || t!(i18n, models.gateway_signin_acosmi)}
                    </button>
                </div>
            </div>

            {move || active_login.get().map(|login| {
                let text = feedback_text(i18n.get_locale(), &GatewayFeedback::LoginState(login.state));
                view! {
                    <div class="ob-model-card-row" role="status">
                        <div class="ob-compact-row-main">
                            <span class="text-sm text-fg">{text}</span>
                        </div>
                        <div class="ob-compact-row-actions">
                            <button
                                type="button"
                                class="ob-button"
                                data-variant="danger-text"
                                data-size="sm"
                                disabled=move || write_busy.get()
                                on:click=move |_| cancel_login.run(())
                            >
                                {move || t!(i18n, models.gateway_login_cancel)}
                            </button>
                        </div>
                    </div>
                }
            })}

            {move || {
                if reading.get() {
                    return view! {
                        <div class="ob-model-card-row">
                            <p class="ob-loading m-0" role="status">{move || t!(i18n, common.loading)}</p>
                        </div>
                    }.into_any();
                }
                if connections_status.get() == ReadStatus::Failed {
                    return view! {
                        <div class="ob-model-card-row">
                            {render_inline_notices(vec![(
                                NoticeTone::Error,
                                t_string!(i18n, models.load_failed).to_owned(),
                            )])}
                        </div>
                    }.into_any();
                }
                let list = connections.get();
                if list.is_empty() {
                    if connections_status.get() != ReadStatus::Ready {
                        return ().into_any();
                    }
                    return view! {
                        <div class="ob-model-card-row">
                            <PageEmpty>{move || t!(i18n, models.gateway_empty)}</PageEmpty>
                        </div>
                    }.into_any();
                }
                let locale = i18n.get_locale();
                let disabled = controls_disabled.get();
                let busy = write_busy.get();
                let confirm_id = confirm_disconnect_id.get();
                let quotas = quota_summaries.get();
                list.into_iter()
                    .map(|row| {
                        let row_id = row.connection_id.clone();
                        let refresh_id = row.connection_id.clone();
                        let quota_btn_id = row.connection_id.clone();
                        let disconnect_id = row.connection_id.clone();
                        let relogin_name = row.name.clone();
                        let relogin_id = row.connection_id.clone();
                        let (primary_name, secondary_summary) = split_connection_summary(&row.name);
                        let primary_name = primary_name.to_owned();
                        let secondary_summary = secondary_summary.map(str::to_owned);
                        let row_revision = row.revision;
                        let row_state = row.state;
                        let row_enabled = row.enabled;
                        let row_needs_login = row.needs_login;
                        let can_refresh = row_state == SdkGatewayConnectionState::Ready
                            && row_enabled
                            && !row_needs_login;
                        let show_relogin = row_needs_login || row_state != SdkGatewayConnectionState::Ready;
                        let confirming = confirm_id.as_deref() == Some(row.connection_id.as_str());
                        let quota_state = can_refresh
                            .then(|| quotas.get(&row.connection_id).cloned())
                            .flatten();
                        let quota_loading = matches!(quota_state, Some(ConnectionQuotaState::Loading));
                        let quota_view = match quota_state {
                            None => ().into_any(),
                            Some(ConnectionQuotaState::Loading) => view! {
                                <p class="text-xs text-fg-muted m-0" role="status">{td_string!(locale, common.loading)}</p>
                            }.into_any(),
                            Some(ConnectionQuotaState::Failed) => render_inline_notices(vec![(
                                NoticeTone::Caution,
                                td_string!(locale, models.gateway_quota_load_failed).to_owned(),
                            )]),
                            Some(ConnectionQuotaState::Ready(summary)) => {
                                render_quota_summary_card(locale, &summary)
                            }
                        };
                        let (dot_tone, state_text) = connection_state_indicator(locale, row_state, row_enabled);
                        let disconnect_actions = if confirming {
                            let confirm_target = disconnect_id.clone();
                            view! {
                                <button
                                    type="button"
                                    class="ob-button"
                                    data-variant="danger-text"
                                    data-size="sm"
                                    disabled=disabled
                                    on:click=move |_| disconnect_connection.run((confirm_target.clone(), row_revision))
                                >
                                    {td_string!(locale, models.gateway_disconnect_confirm)}
                                </button>
                                <button
                                    type="button"
                                    class="ob-button"
                                    data-variant="ghost"
                                    data-size="sm"
                                    disabled=disabled
                                    on:click=move |_| confirm_disconnect_id.set(None)
                                >
                                    {td_string!(locale, common.close)}
                                </button>
                            }
                            .into_any()
                        } else {
                            view! {
                                <button
                                    type="button"
                                    class="ob-button"
                                    data-variant="danger-text"
                                    data-size="sm"
                                    disabled=disabled
                                    on:click=move |_| confirm_disconnect_id.set(Some(disconnect_id.clone()))
                                >
                                    {td_string!(locale, models.gateway_disconnect)}
                                </button>
                            }
                            .into_any()
                        };
                        view! {
                            <div class="ob-model-card-row">
                                <div class="ob-compact-row-main">
                                    <div class="flex flex-wrap items-center gap-2 min-w-0">
                                        <strong class="text-sm font-semibold text-fg truncate">{primary_name}</strong>
                                        {secondary_summary.map(|sub| view! {
                                            <span class="text-xs text-fg-muted truncate">{sub}</span>
                                        })}
                                        <span class="inline-flex items-center gap-1 text-xs text-fg-secondary">
                                            <span class="ob-status-dot" data-tone=dot_tone aria-hidden="true" />
                                            <span>{state_text}</span>
                                        </span>
                                        {row_needs_login.then(|| view! {
                                            <span class="text-xs text-fg-muted">{td_string!(locale, models.gateway_needs_login)}</span>
                                        })}
                                    </div>
                                    {quota_view}
                                    {render_connection_tech_details(locale, row_id, row_revision)}
                                    {confirming.then(|| view! {
                                        <p class="text-xs text-fg-muted m-0">{td_string!(locale, models.gateway_disconnect_help)}</p>
                                    })}
                                </div>
                                <div class="ob-compact-row-actions">
                                    {can_refresh.then(|| view! {
                                        <button
                                            type="button"
                                            class="ob-button"
                                            data-variant="chip"
                                            data-size="sm"
                                            disabled=disabled
                                            on:click=move |_| refresh_catalog.run((refresh_id.clone(), row_revision))
                                        >
                                            {td_string!(locale, models.gateway_refresh_catalog)}
                                        </button>
                                        <button
                                            type="button"
                                            class="ob-button"
                                            data-variant="chip"
                                            data-size="sm"
                                            disabled=busy || quota_loading
                                            on:click=move |_| load_connection_quota.run(quota_btn_id.clone())
                                        >
                                            {td_string!(locale, models.gateway_quota_refresh)}
                                        </button>
                                    })}
                                    {show_relogin.then(|| view! {
                                        <button
                                            type="button"
                                            class="ob-button"
                                            data-variant="primary"
                                            data-size="sm"
                                            disabled=disabled
                                            on:click=move |_| start_login.run((
                                                relogin_name.clone(),
                                                Some(ReloginPrior {
                                                    connection_id: relogin_id.clone(),
                                                    revision: row_revision,
                                                }),
                                            ))
                                        >
                                            {td_string!(locale, models.gateway_relogin)}
                                        </button>
                                    })}
                                    {disconnect_actions}
                                </div>
                            </div>
                        }
                    })
                    .collect_view()
                    .into_any()
            }}

            <div class="ob-model-card-row">
                <div class="ob-compact-row-main">
                <details class="ob-advanced-disclosure">
                    <summary>{move || t!(i18n, models.gateway_advanced_custom_name)}</summary>
                    <div class="ob-compact-row">
                        <div class="ob-compact-row-main">
                            {render_optional_name_field(
                                "sdk-gateway-name",
                                |l| td_string!(l, models.gateway_name_label),
                                |l| td_string!(l, models.gateway_name_invalid),
                                |l| td_string!(l, models.gateway_name_placeholder),
                                connect_name,
                                name_invalid,
                                controls_disabled,
                                submit_connect,
                            )}
                        </div>
                        <div class="ob-compact-row-actions">
                            <button
                                id="sdk-gateway-connect-custom"
                                type="button"
                                class="ob-button"
                                data-variant="chip"
                                data-size="sm"
                                disabled=move || controls_disabled.get()
                                aria-busy=move || (write_busy.get() && !login_in_progress.get()).to_string()
                                on:click=move |_| submit_connect.run(())
                            >
                                <IconView icon=Icon::Plus size=IconSize::Inline />
                                {move || t!(i18n, models.gateway_connect)}
                            </button>
                        </div>
                    </div>
                </details>
                </div>
            </div>
        </div>

        {render_model_catalog_disclosure(
            catalog_status,
            Signal::derive(move || !catalog.with(Vec::is_empty) || !connections.with(Vec::is_empty)),
            |l| td_string!(l, models.gateway_catalog_load_failed),
            |l| td_string!(l, models.gateway_catalog_title),
            |l| td_string!(l, models.gateway_catalog_empty),
            catalog_rows,
        )}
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

        for (active, expected_delay) in [
            (SdkGatewayLoginState::Starting, LOGIN_POLL_FAST_MS),
            (SdkGatewayLoginState::Waiting, LOGIN_POLL_WAITING_MS),
            (SdkGatewayLoginState::Completing, LOGIN_POLL_FAST_MS),
        ] {
            let snap = login_snapshot(active, expires_secs, None);
            assert_eq!(
                poll_step_decision(&snap, before_deadline_ms, false),
                PollDecision::ScheduleNext(expected_delay)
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
            GatewayFeedback::LocalConfirmationNeeded
        );
        assert_eq!(
            feedback_tone(&GatewayFeedback::LocalConfirmationNeeded),
            NoticeTone::Status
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

    #[test]
    fn quota_summary_units_never_divide_etu_or_unknown_units_and_never_default_credit_unit_to_cny()
    {
        assert_eq!(format_micro_credits_as_credits(0), "0");
        assert_eq!(format_micro_credits_as_credits(1000), "1");
        assert_eq!(format_micro_credits_as_credits(1500), "1.5");
        assert_eq!(format_micro_credits_as_credits(1250), "1.25");
        assert_eq!(format_micro_credits_as_credits(1005), "1.005");
        assert_eq!(format_micro_credits_as_credits(-2500), "-2.5");
        assert_eq!(format_micro_credits_as_credits(50_000_000), "50000");

        // MICRO_CREDIT divides by 1000 into Credits.
        assert_eq!(
            format_pool_amount(Locale::en, 12_500, "MICRO_CREDIT"),
            "12.5 Credits"
        );
        // Unknown unit NEVER divides by 1000; preserves raw value and raw unit.
        assert_eq!(
            format_pool_amount(Locale::en, 12_500, "POINTS"),
            "12500 (POINTS)"
        );
        assert_eq!(
            format_pool_amount(Locale::zh_CN, 12_500, "TOKENS"),
            "12500 (TOKENS)"
        );
        assert_eq!(
            format_pool_amount(Locale::en, 9_000, ""),
            "9000 (unknown unit)"
        );
        assert_eq!(
            format_pool_amount(Locale::zh_CN, 9_000, ""),
            "9000 (未知单位)"
        );
        // ETU NEVER divides by 1000.
        assert_eq!(format_free_total_etu(Locale::en, 50_000), "50000 ETU");
        assert_eq!(format_free_total_etu(Locale::zh_CN, 50_000), "50000 ETU");

        // creditUnit recognizes only OFFICIAL_CNY and COST_CNY; None omits and unknown never assumes CNY.
        assert_eq!(format_credit_unit_label(Locale::en, None), None);
        assert_eq!(
            format_credit_unit_label(Locale::en, Some("OFFICIAL_CNY")).as_deref(),
            Some("Credit basis: Official CNY")
        );
        assert_eq!(
            format_credit_unit_label(Locale::en, Some("COST_CNY")).as_deref(),
            Some("Credit basis: Cost CNY")
        );
        let unknown_credit =
            format_credit_unit_label(Locale::en, Some("FUTURE_USD")).expect("unknown label");
        assert!(unknown_credit.contains("FUTURE_USD"), "{unknown_credit}");
        assert!(!unknown_credit.contains("CNY"), "{unknown_credit}");
    }

    #[test]
    fn quota_summary_view_honors_two_pool_absence_booster_triplet_and_window_tristates() {
        // Legacy / absent pools & windows: free_pool None != Some([]), window_limits None omits section.
        let legacy = SdkGatewayQuotaSummaryResponse {
            schema_version: 1,
            connection_id: CONN_A.to_owned(),
            free_total_etu: 120_000,
            credit_unit: None,
            subscription_pool: None,
            free_pool: None,
            window_limits: None,
            window_five_hour_continue_enabled: Some(true),
        };
        let legacy_view = build_quota_summary_view(Locale::en, &legacy);
        assert_eq!(legacy_view.free_etu_value, "120000 ETU");
        assert!(legacy_view.credit_unit_line.is_none());
        assert!(legacy_view.subscription_pool.is_none());
        assert!(legacy_view.free_pool.is_none());
        assert!(legacy_view.window_section.is_none());

        // Free pool present with empty eligible_models is distinct from free_pool == None.
        let empty_eligible = SdkGatewayQuotaSummaryResponse {
            schema_version: 1,
            connection_id: CONN_A.to_owned(),
            free_total_etu: 500,
            credit_unit: Some("COST_CNY".to_owned()),
            subscription_pool: Some(SdkGatewaySubscriptionPool {
                quota: 100_000,
                used: 25_000,
                remaining: 75_000,
                expires_at: Some("2027-01-01T00:00:00Z".to_owned()),
                unit: "MICRO_CREDIT".to_owned(),
                // Missing booster_next_expires_at -> MUST omit booster line completely.
                booster_remaining: Some(10_000),
                booster_count: Some(1),
                booster_next_expires_at: None,
            }),
            free_pool: Some(SdkGatewayFreePool {
                quota: 20_000,
                used: 0,
                remaining: 20_000,
                expires_at: None,
                unit: "MICRO_CREDIT".to_owned(),
                eligible_models: Vec::new(),
            }),
            window_limits: Some(vec![
                SdkGatewayWindowLimit {
                    kind: "FIVE_HOUR".to_owned(),
                    limit_credits: 50_000,
                    used_credits: 12_500,
                    reset_at: Some("2026-12-25T12:00:00Z".to_owned()),
                    overridable: Some(true),
                    five_hour_soft_continuing: None,
                    inflight_held_credits: None,
                },
                SdkGatewayWindowLimit {
                    kind: "WEEKLY".to_owned(),
                    limit_credits: 200_000,
                    used_credits: 0,
                    reset_at: None,
                    overridable: None,
                    five_hour_soft_continuing: Some(false),
                    inflight_held_credits: Some(0),
                },
            ]),
            window_five_hour_continue_enabled: Some(false),
        };
        let view = build_quota_summary_view(Locale::en, &empty_eligible);
        assert_eq!(view.free_etu_value, "500 ETU");
        let sub = view.subscription_pool.expect("subscription pool");
        assert!(sub.usage_line.contains("75 Credits"), "{}", sub.usage_line);
        assert!(sub.usage_line.contains("100 Credits"), "{}", sub.usage_line);
        assert!(sub.usage_line.contains("25 Credits"), "{}", sub.usage_line);
        // Incomplete booster triplet MUST be omitted.
        assert!(sub.booster_line.is_none());

        let free = view.free_pool.expect("free pool distinct from None");
        assert!(
            free.eligible_models_line
                .contains("No eligible models listed"),
            "{}",
            free.eligible_models_line
        );

        let windows = view.window_section.expect("window section");
        assert_eq!(windows.items.len(), 2);
        // None inflight_held_credits shows unknown (never 0); None soft_continuing is omitted (never false).
        assert_eq!(windows.items[0].inflight_line, "In-flight held: unknown");
        assert!(windows.items[0].soft_continuing_line.is_none());
        // Some(0) inflight_held_credits shows factual 0 Credits; Some(false) shows inactive.
        assert_eq!(windows.items[1].inflight_line, "In-flight held: 0 Credits");
        assert_eq!(
            windows.items[1].soft_continuing_line.as_deref(),
            Some("5h soft-continuing: inactive")
        );

        // Complete 3-field booster triplet renders cleanly across all 4 locales.
        let complete_booster = SdkGatewaySubscriptionPool {
            quota: 50_000,
            used: 10_000,
            remaining: 40_000,
            expires_at: None,
            unit: "MICRO_CREDIT".to_owned(),
            booster_remaining: Some(15_500),
            booster_count: Some(2),
            booster_next_expires_at: Some("2027-02-01T00:00:00Z".to_owned()),
        };
        for locale in [Locale::en, Locale::zh_CN, Locale::ja, Locale::ko] {
            let line = format_booster_line(locale, &complete_booster).expect("complete booster");
            assert!(line.contains("15.5 Credits"), "{locale:?}: {line}");
            assert!(line.contains('2'), "{locale:?}: {line}");
            assert!(line.contains("2027-02-01T00:00:00Z"), "{locale:?}: {line}");
        }

        // Missing booster_remaining, missing booster_count, or blank expires_at MUST omit booster row.
        let mut missing_rem = complete_booster.clone();
        missing_rem.booster_remaining = None;
        assert!(format_booster_line(Locale::en, &missing_rem).is_none());
        let mut missing_cnt = complete_booster.clone();
        missing_cnt.booster_count = None;
        assert!(format_booster_line(Locale::en, &missing_cnt).is_none());
        let mut blank_exp = complete_booster.clone();
        blank_exp.booster_next_expires_at = Some("   ".to_owned());
        assert!(format_booster_line(Locale::en, &blank_exp).is_none());

        // Non-MICRO_CREDIT booster unit MUST NOT divide by 1000.
        let mut raw_unit_booster = complete_booster;
        raw_unit_booster.unit = "POINTS".to_owned();
        let raw_booster_line =
            format_booster_line(Locale::en, &raw_unit_booster).expect("raw unit booster");
        assert!(
            raw_booster_line.contains("15500 (POINTS)"),
            "{raw_booster_line}"
        );
        assert!(!raw_booster_line.contains("15.5"), "{raw_booster_line}");

        // `five_hour_soft_continuing == Some(true)` renders distinct active text.
        let active_soft = SdkGatewayQuotaSummaryResponse {
            schema_version: 1,
            connection_id: CONN_A.to_owned(),
            free_total_etu: 0,
            credit_unit: None,
            subscription_pool: None,
            free_pool: None,
            window_limits: Some(vec![SdkGatewayWindowLimit {
                kind: "FIVE_HOUR".to_owned(),
                limit_credits: 10_000,
                used_credits: 10_000,
                reset_at: None,
                overridable: None,
                five_hour_soft_continuing: Some(true),
                inflight_held_credits: Some(500),
            }]),
            window_five_hour_continue_enabled: Some(true),
        };
        let active_view = build_quota_summary_view(Locale::en, &active_soft);
        let active_win = &active_view.window_section.expect("window section").items[0];
        assert_eq!(
            active_win.soft_continuing_line.as_deref(),
            Some("5h soft-continuing: active")
        );
        assert_eq!(active_win.inflight_line, "In-flight held: 0.5 Credits");
    }

    #[test]
    fn quota_summary_targets_only_operable_ready_connections() {
        let rows = vec![
            SdkGatewayConnectionSummary {
                connection_id: CONN_A.to_owned(),
                revision: 2,
                name: "Ready".to_owned(),
                state: SdkGatewayConnectionState::Ready,
                enabled: true,
                needs_login: false,
            },
            SdkGatewayConnectionSummary {
                connection_id: CONN_B.to_owned(),
                revision: 1,
                name: "Expired".to_owned(),
                state: SdkGatewayConnectionState::AuthRequired,
                enabled: true,
                needs_login: true,
            },
            SdkGatewayConnectionSummary {
                connection_id: "31234567-89ab-4def-8123-456789abcdef".to_owned(),
                revision: 1,
                name: "Disabled Ready".to_owned(),
                state: SdkGatewayConnectionState::Ready,
                enabled: false,
                needs_login: false,
            },
            SdkGatewayConnectionSummary {
                connection_id: "41234567-89ab-4def-8123-456789abcdef".to_owned(),
                revision: 1,
                name: "Rotating".to_owned(),
                state: SdkGatewayConnectionState::RotationPending,
                enabled: true,
                needs_login: false,
            },
            SdkGatewayConnectionSummary {
                connection_id: "51234567-89ab-4def-8123-456789abcdef".to_owned(),
                revision: 1,
                name: "Ready Needs Login".to_owned(),
                state: SdkGatewayConnectionState::Ready,
                enabled: true,
                needs_login: true,
            },
        ];
        assert_eq!(select_quota_summary_targets(&rows), vec![CONN_A.to_owned()]);
        assert!(select_quota_summary_targets(&rows[1..]).is_empty());
    }

    #[test]
    fn flattened_quota_rows_keep_pools_separate_and_omit_absent_sections() {
        let legacy = SdkGatewayQuotaSummaryResponse {
            schema_version: 1,
            connection_id: CONN_A.to_owned(),
            free_total_etu: 120_000,
            credit_unit: None,
            subscription_pool: None,
            free_pool: None,
            window_limits: None,
            window_five_hour_continue_enabled: None,
        };
        let legacy_rows = flatten_quota_summary_rows(Locale::en, &legacy);
        // Only header + gift balance row; no subscription pool, no free pool, no window limits.
        assert_eq!(legacy_rows.len(), 2);
        assert_eq!(legacy_rows[1].text, "120000 ETU");

        // Some(vec![]) window_limits is distinct from None and renders explicit empty notice.
        let empty_windows = SdkGatewayQuotaSummaryResponse {
            schema_version: 1,
            connection_id: CONN_A.to_owned(),
            free_total_etu: 1000,
            credit_unit: Some("OFFICIAL_CNY".to_owned()),
            subscription_pool: Some(SdkGatewaySubscriptionPool {
                quota: 40_000,
                used: 10_000,
                remaining: 30_000,
                expires_at: None,
                unit: "MICRO_CREDIT".to_owned(),
                booster_remaining: None,
                booster_count: None,
                booster_next_expires_at: None,
            }),
            free_pool: Some(SdkGatewayFreePool {
                quota: 10_000,
                used: 0,
                remaining: 10_000,
                expires_at: None,
                unit: "MICRO_CREDIT".to_owned(),
                eligible_models: vec!["gpt-5".to_owned()],
            }),
            window_limits: Some(Vec::new()),
            window_five_hour_continue_enabled: Some(true),
        };
        let rows = flatten_quota_summary_rows(Locale::en, &empty_windows);
        assert!(
            rows.iter()
                .any(|r| r.label == Some("Gift balance") && r.text == "1000 ETU")
        );
        assert!(
            rows.iter()
                .any(|r| r.label == Some("Subscription pool") && r.text.contains("30 Credits"))
        );
        assert!(
            rows.iter()
                .any(|r| r.label == Some("Featured free pool") && r.text.contains("10 Credits"))
        );
        assert!(
            rows.iter()
                .any(|r| r.text.contains("Eligible models (1): gpt-5"))
        );
        assert!(rows.iter().any(|r| r.text == "No active window limits"));
        // Never sums Subscription pool (30 Credits) + Featured free pool (10 Credits) into 40 Credits remaining.
        assert!(!rows.iter().any(|r| r.text.contains("remaining 40 Credits")));
    }

    #[test]
    fn post_login_refresh_feedback_preserves_enrollment_on_focus_loss_confirmation() {
        let feedback = post_login_refresh_feedback(Err(ApiError::LocalConfirmationRequired));
        assert_eq!(feedback, GatewayFeedback::EnrolledNeedsRefreshConfirmation);
        assert_eq!(feedback_tone(&feedback), NoticeTone::Status);
        for locale in [Locale::en, Locale::zh_CN, Locale::ja, Locale::ko] {
            assert!(!feedback_text(locale, &feedback).is_empty());
        }
    }

    #[test]
    fn quota_used_percent_requires_positive_denominator_and_non_negative_usage() {
        assert_eq!(quota_used_percent(0, 0), None);
        assert_eq!(quota_used_percent(100, 0), None);
        assert_eq!(quota_used_percent(100, -10), None);
        assert_eq!(quota_used_percent(-1, 100), None);
        assert_eq!(quota_used_percent(0, 100), Some(0));
        assert_eq!(quota_used_percent(25_000, 100_000), Some(25));
        assert_eq!(quota_used_percent(150_000, 100_000), Some(100));

        // Tile builder omits percentages when denominator is 0 and keeps gift ETU bar-free.
        let zero_denom = SdkGatewayQuotaSummaryResponse {
            schema_version: 1,
            connection_id: CONN_A.to_owned(),
            free_total_etu: 6260,
            credit_unit: Some("COST_CNY".to_owned()),
            subscription_pool: Some(SdkGatewaySubscriptionPool {
                quota: 0,
                used: 0,
                remaining: 0,
                expires_at: None,
                unit: "MICRO_CREDIT".to_owned(),
                booster_remaining: None,
                booster_count: None,
                booster_next_expires_at: None,
            }),
            free_pool: None,
            window_limits: Some(vec![SdkGatewayWindowLimit {
                kind: "FIVE_HOUR".to_owned(),
                limit_credits: 0,
                used_credits: 0,
                reset_at: None,
                overridable: None,
                five_hour_soft_continuing: None,
                inflight_held_credits: None,
            }]),
            window_five_hour_continue_enabled: None,
        };
        let tiles = build_quota_tiles(Locale::en, &zero_denom);
        assert_eq!(tiles.len(), 3);
        assert_eq!(tiles[0].percent, None);
        assert_eq!(tiles[1].percent, None);
        assert_eq!(tiles[2].percent, None);
    }

    #[test]
    fn short_reset_time_hms_and_remaining_percent_work_deterministically() {
        assert_eq!(quota_remaining_percent(25, 100), Some(75));
        assert_eq!(quota_remaining_percent(150, 100), Some(0));
        assert_eq!(quota_remaining_percent(0, 0), None);
        assert_eq!(quota_remaining_percent(-1, 100), None);

        // 2026-12-27T08:00:00Z = 1798358400000 ms
        let now_ms = (time::OffsetDateTime::parse(
            "2026-12-27T08:00:00Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap()
        .unix_timestamp_nanos()
            / 1_000_000) as f64;
        assert_eq!(
            format_short_reset_time(Locale::zh_CN, "2026-12-27T13:09:00Z", now_ms),
            Some("13:09".to_owned())
        );
        assert_eq!(
            format_short_reset_time(Locale::zh_CN, "2026-12-30T11:22:27Z", now_ms),
            Some("12月30日".to_owned())
        );
        assert_eq!(
            format_short_reset_time(Locale::en, "2026-12-30T11:22:27Z", now_ms),
            Some("Dec 30".to_owned())
        );
        assert_eq!(
            format_short_reset_time(Locale::ko, "2026-12-30T11:22:27Z", now_ms),
            Some("12월 30일".to_owned())
        );
        assert_eq!(
            format_short_reset_time(Locale::en, "not-a-timestamp", now_ms),
            None
        );
        assert_eq!(format_local_hms(now_ms), "08:00:00");
    }
}
