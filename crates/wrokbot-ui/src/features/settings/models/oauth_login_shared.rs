//! Shared non-generic login polling helpers and capability gate shell for SDK gateway and
//! built-in account bridge sections inside `/settings/models` (`spec revision R494` / `V7-IMPL-106`).

#![cfg_attr(
    not(any(test, target_arch = "wasm32")),
    allow(dead_code, unused_variables)
)]

use leptos::prelude::*;

use crate::i18n::{Locale, t, t_string, td_string, use_i18n};
use crate::primitives::{
    Button, ButtonSize, ButtonVariant, Field, Input, InputType, Notice, NoticePresentation,
    NoticeTone,
};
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

/// Single in-flight guard and monotonic timer-generation tracker ensuring `focus`/`visibilitychange`
/// 0ms wakes invalidate older pending `setTimeout` chains, never overlap duplicate
/// `GET /api/me/sdk-gateway-logins/{id}` requests, and guarantee one immediate follow-up poll
/// if a wake arrived mid-request (`spec revision R495`).
#[cfg(any(target_arch = "wasm32", test))]
#[derive(Clone, Copy)]
pub(crate) struct LoginPollGate {
    in_flight: RwSignal<bool>,
    wake_pending: RwSignal<bool>,
    timer_gen: RwSignal<u64>,
}

#[cfg(any(target_arch = "wasm32", test))]
impl LoginPollGate {
    pub(crate) fn new() -> Self {
        Self {
            in_flight: RwSignal::new(false),
            wake_pending: RwSignal::new(false),
            timer_gen: RwSignal::new(0),
        }
    }

    /// Mint the sole valid generation for the next scheduled `setTimeout`, superseding all older timers.
    pub(crate) fn next_timer_generation(self) -> Option<u64> {
        let next = self.timer_gen.try_get_untracked()?.saturating_add(1);
        _ = self.timer_gen.try_set(next);
        Some(next)
    }

    /// True iff `generation` is still the sole active scheduled timer generation.
    pub(crate) fn is_timer_current(self, generation: u64) -> bool {
        self.timer_gen.try_get_untracked() == Some(generation)
    }

    /// Attempt to start a poll request, invalidating any older pending `setTimeout` chain.
    /// Returns `false` and coalesces one follow-up wake if a poll is already in flight.
    pub(crate) fn try_begin(self) -> bool {
        if self.in_flight.try_get_untracked().unwrap_or(true) {
            _ = self.wake_pending.try_set(true);
            return false;
        }
        _ = self.next_timer_generation();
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

    /// Invalidate all pending scheduled timers and clear in-flight/wake state on new login,
    /// terminal convergence, or cancellation.
    pub(crate) fn reset(self) {
        _ = self.next_timer_generation();
        _ = self.in_flight.try_set(false);
        _ = self.wake_pending.try_set(false);
    }
}

/// Focus event handler that prewarms the Desktop SDK gateway connection without per-callsite
/// closure monomorphization (`spec revision R495`).
pub(crate) fn prewarm_on_focus(_: leptos::ev::FocusEvent) {
    #[cfg(target_arch = "wasm32")]
    trigger_sdk_gateway_prewarm();
}

/// Mouse-enter event handler that prewarms the Desktop SDK gateway connection (`spec revision R495`).
pub(crate) fn prewarm_on_mouseenter(_: leptos::ev::MouseEvent) {
    #[cfg(target_arch = "wasm32")]
    trigger_sdk_gateway_prewarm();
}

/// Best-effort fire-and-forget Desktop SDK gateway connection prewarm (`spec revision R495`).
#[cfg(target_arch = "wasm32")]
pub(crate) fn trigger_sdk_gateway_prewarm() {
    if !crate::api::desktop_transport::is_tauri_host() {
        return;
    }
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

/// Split a sanitized `"Display · email@example.com"` summary into primary and secondary labels
/// without assuming any undocumented separate email DTO field (`UI spec v5.3` §8.1).
#[inline(never)]
#[must_use]
pub(crate) fn split_connection_summary(raw: &str) -> (&str, Option<&str>) {
    if let Some((left, right)) = raw.split_once(" · ") {
        let primary = left.trim();
        let secondary = right.trim();
        if !primary.is_empty() && !secondary.is_empty() {
            return (primary, Some(secondary));
        }
    }
    (raw.trim(), None)
}

/// True iff `value` is a canonical 36-byte UUID (`8-4-4-4-12` ASCII hex), used to tuck internal
/// UUID model/connection identifiers into technical disclosures instead of primary headings.
#[inline(never)]
#[must_use]
pub(crate) fn looks_like_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    bytes.iter().enumerate().all(|(idx, &b)| match idx {
        8 | 13 | 18 | 23 => b == b'-',
        _ => b.is_ascii_hexdigit(),
    })
}

/// Case-insensitive substring matcher for model catalog search inputs.
#[inline(never)]
#[must_use]
pub(crate) fn catalog_query_matches(query: &str, name: &str, model: &str, meta: &str) -> bool {
    let needle = query.trim().to_lowercase();
    if needle.is_empty() {
        return true;
    }
    name.to_lowercase().contains(&needle)
        || model.to_lowercase().contains(&needle)
        || meta.to_lowercase().contains(&needle)
}

/// Flat, source-agnostic model row rendered by [`ModelCatalogDisclosure`] to share a single
/// collapsible/searchable catalog view across SDK Gateway and Account Bridge without duplicating
/// generic Leptos view trees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CatalogRowView {
    pub(super) title: String,
    pub(super) raw_model: String,
    pub(super) tag: Option<&'static str>,
    pub(super) meta: String,
    pub(super) dot_tone: &'static str,
    pub(super) status_label: &'static str,
}

/// Shared non-generic collapsed technical details disclosure (`UI spec v5.3` §8.1).
#[inline(never)]
pub(super) fn render_connection_tech_details(
    locale: Locale,
    connection_id: String,
    revision: i64,
) -> AnyView {
    let summary = td_string!(locale, models.technical_details);
    let rev_text = td_string!(locale, bot_work.pending_model_revision, revision = revision);
    view! {
        <details class="ob-advanced-disclosure">
            <summary>{summary}</summary>
            <div class="ob-compact-row-meta">
                <code class="text-xs font-mono text-fg-secondary">{connection_id}</code>
                <span>"·"</span>
                <span>{rev_text}</span>
            </div>
        </details>
    }
    .into_any()
}

#[inline(never)]
fn render_catalog_rows(
    rows: &[CatalogRowView],
    query: &str,
    empty_text: &'static str,
    no_match_text: &'static str,
) -> AnyView {
    if rows.is_empty() {
        return view! {
            <div class="ob-model-card-row">
                <p class="text-xs text-fg-muted m-0">{empty_text}</p>
            </div>
        }
        .into_any();
    }
    let matched: Vec<CatalogRowView> = rows
        .iter()
        .filter(|row| catalog_query_matches(query, &row.title, &row.raw_model, &row.meta))
        .cloned()
        .collect();
    if matched.is_empty() {
        return view! {
            <div class="ob-model-card-row">
                <p class="text-xs text-fg-muted m-0">{no_match_text}</p>
            </div>
        }
        .into_any();
    }
    view! {
        <div class="ob-model-catalog-list">
            {matched
                .into_iter()
                .map(|row| {
                    let title_attr = row.raw_model.clone();
                    let slug = (!looks_like_uuid(&row.raw_model) && row.raw_model != row.title)
                        .then_some(row.raw_model);
                    view! {
                        <div class="ob-model-card-row" title=title_attr>
                            <div class="ob-compact-row-main">
                                <div class="flex flex-wrap items-center gap-2 min-w-0">
                                    <strong class="text-sm font-semibold text-fg truncate">{row.title}</strong>
                                    {slug.map(|s| view! { <code class="text-xs font-mono text-fg-muted">{s}</code> })}
                                    {row.tag.map(|label| view! { <span class="text-xs text-fg-secondary">{label}</span> })}
                                </div>
                                <div class="ob-compact-row-meta">{row.meta}</div>
                            </div>
                            <span class="inline-flex items-center gap-1 text-xs text-fg-secondary">
                                <span class="ob-status-dot" data-tone=row.dot_tone aria-hidden="true" />
                                <span>{row.status_label}</span>
                            </span>
                        </div>
                    }
                })
                .collect_view()}
        </div>
    }
    .into_any()
}

/// Shared non-generic stack of inline notices (replaces 5+ `<Show><Notice>` monomorphizations).
#[inline(never)]
pub(super) fn render_inline_notices(items: Vec<(NoticeTone, String)>) -> AnyView {
    if items.is_empty() {
        return ().into_any();
    }
    view! {
        {items
            .into_iter()
            .map(|(tone, text)| {
                view! {
                    <Notice tone=tone presentation=NoticePresentation::Inline>{text}</Notice>
                }
            })
            .collect_view()}
    }
    .into_any()
}

/// Shared non-generic optional connection-name field for collapsed advanced disclosures.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(super) fn render_optional_name_field(
    control_id: &'static str,
    label: fn(Locale) -> &'static str,
    error: fn(Locale) -> &'static str,
    placeholder: fn(Locale) -> &'static str,
    value: RwSignal<String>,
    invalid: RwSignal<bool>,
    disabled: Signal<bool>,
    on_submit: UnsyncCallback<()>,
) -> AnyView {
    let i18n = use_i18n();
    view! {
        <Field
            control_id=control_id
            label=move || label(i18n.get_locale()).to_owned()
            error=move || error(i18n.get_locale()).to_owned()
            invalid=invalid
            disabled=disabled
        >
            <Input
                value=value
                input_type=InputType::Text
                placeholder=move || placeholder(i18n.get_locale()).to_owned()
                on_submit=on_submit
            />
        </Field>
    }
    .into_any()
}

/// Shared non-generic collapsible and searchable model catalog card (`UI spec v5.3` §8.1).
/// Keeps `<details>` mounted across background `ReadStatus::Loading` refreshes so open state and
/// search queries are preserved.
#[inline(never)]
pub(super) fn render_model_catalog_disclosure(
    status: RwSignal<ReadStatus>,
    has_items: Signal<bool>,
    failed_text: fn(Locale) -> &'static str,
    title: fn(Locale) -> &'static str,
    empty_text: fn(Locale) -> &'static str,
    rows: Signal<Vec<CatalogRowView>>,
) -> AnyView {
    let i18n = use_i18n();
    let query = RwSignal::new(String::new());
    let details_ref = NodeRef::<leptos::html::Details>::new();

    #[cfg(target_arch = "wasm32")]
    Effect::new(move |_| {
        let hide = status.get() == ReadStatus::Failed || !has_items.get();
        if let Some(el) = details_ref.get() {
            if hide {
                _ = el.set_attribute("hidden", "");
            } else {
                _ = el.remove_attribute("hidden");
            }
        }
    });
    #[cfg(not(target_arch = "wasm32"))]
    let _ = has_items;

    view! {
        {move || {
            if status.get() == ReadStatus::Failed {
                render_inline_notices(vec![(
                    NoticeTone::Error,
                    failed_text(i18n.get_locale()).to_owned(),
                )])
            } else {
                ().into_any()
            }
        }}
        <details class="ob-model-card" node_ref=details_ref>
            <summary class="ob-model-catalog-summary">
                <span>{move || title(i18n.get_locale())}</span>
                <span class="text-xs text-fg-muted">
                    {move || td_string!(i18n.get_locale(), models.catalog_count, count = rows.with(Vec::len))}
                </span>
            </summary>
            <div class="ob-model-card-head" hidden=move || rows.with(Vec::is_empty)>
                <input
                    type="search"
                    class="ob-input"
                    prop:value=move || query.get()
                    aria-label=move || t_string!(i18n, models.catalog_search_placeholder).to_owned()
                    placeholder=move || t_string!(i18n, models.catalog_search_placeholder).to_owned()
                    on:input=move |ev| query.set(event_target_value(&ev))
                />
            </div>
            {move || {
                let locale = i18n.get_locale();
                let q = query.get();
                let empty = empty_text(locale);
                let no_match = td_string!(locale, models.catalog_search_empty);
                rows.with(|list| render_catalog_rows(list, &q, empty, no_match))
            }}
        </details>
    }
    .into_any()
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
    fn login_poll_gate_enforces_single_in_flight_coalesces_wake_and_invalidates_stale_timers() {
        Owner::new().with(|| {
            let gate = LoginPollGate::new();
            let scheduled = gate.next_timer_generation().expect("timer gen");
            assert!(gate.is_timer_current(scheduled));

            // An immediate focus wake calls `try_begin()`, invalidating the previously scheduled
            // timer so returning from the browser never multiplies polling chains.
            assert!(gate.try_begin());
            assert!(!gate.is_timer_current(scheduled));

            // Concurrent wake while in-flight is rejected and recorded as one pending wake.
            assert!(!gate.try_begin());
            assert!(!gate.try_begin());
            assert!(gate.finish_and_take_wake());

            // Scheduling a new timer issues a fresh generation; resetting on terminal state
            // invalidates it so a late timer can never re-enter terminal finalization.
            let next_timer = gate.next_timer_generation().expect("next gen");
            assert!(gate.is_timer_current(next_timer));
            gate.reset();
            assert!(!gate.is_timer_current(next_timer));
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

    #[test]
    fn summary_splitter_uuid_detector_and_catalog_search_work() {
        assert_eq!(
            split_connection_summary("Alice · alice@example.com"),
            ("Alice", Some("alice@example.com"))
        );
        assert_eq!(split_connection_summary("Personal"), ("Personal", None));
        assert!(looks_like_uuid("13f7776c-0af9-4083-8958-2d18f584f633"));
        assert!(!looks_like_uuid("gpt-5"));
        assert!(!looks_like_uuid("13f7776c-0af9-4083-8958-2d18f584f63z"));
        assert!(catalog_query_matches("", "GLM-5.2", "uuid", "Anthropic"));
        assert!(catalog_query_matches("glm", "GLM-5.2", "uuid", "Anthropic"));
        assert!(catalog_query_matches(
            "anthropic",
            "GLM-5.2",
            "uuid",
            "Anthropic"
        ));
        assert!(!catalog_query_matches(
            "qwen",
            "GLM-5.2",
            "uuid",
            "Anthropic"
        ));
    }
}
