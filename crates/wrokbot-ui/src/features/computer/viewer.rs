//! Same-origin ScreenSession viewer with one active image, one replaceable latest JPEG, and
//! Desktop browser takeover (`spec revision R487`).
//!
//! Image load completion is a display receipt, not a measured compositor paint timestamp.
//! Desktop screen sessions use the host-issued loopback `wsUrl` (`ws://127.0.0.1:<port>/api/screen`)
//! after closed validation; Web/Server stays read-only on same-origin `/api/screen`.

#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]

use std::collections::VecDeque;

use leptos::html;
use leptos::prelude::*;
use openmybot_contracts::ids::ThreadId;
use openmybot_contracts::runtime_capabilities::{
    RuntimeCapabilityEntry, RuntimeCapabilityId, RuntimeCapabilityReasonCode,
    RuntimeCapabilityState,
};
#[cfg(any(target_arch = "wasm32", test))]
use openmybot_contracts::screen::ScreenPointerButton;
use openmybot_contracts::screen::{
    FiniteF64, MAX_SCREEN_CANVAS_AXIS, MAX_SCREEN_DECODED_AXIS, MAX_SCREEN_INPUT_BODY_BYTES,
    MAX_SCREEN_INPUT_EVENTS, MAX_SCREEN_TEXT_BYTES, MIN_SCREEN_DECODED_AXIS, ScreenControlMode,
    ScreenInputBody, ScreenInputEvent, ScreenPointerPhase, ScreenSessionTarget, ThreadComputerView,
};
#[cfg(target_arch = "wasm32")]
use openmybot_contracts::screen::{
    MAX_SCREEN_KEY_BYTES, MAX_SCREEN_POINTER_CLICK_COUNT, MIN_SCREEN_POINTER_CLICK_COUNT,
    ScreenControlAction, ScreenKeyPhase,
};

use crate::api::ApiError;
use crate::api::desktop_transport::is_tauri_host;
use crate::features::channels::run_observation::RunObservation;
use crate::features::computer::ComputerPlaceholder;
use crate::features::computer::native::is_policy_configuration_block;
use crate::i18n::{Locale, t, t_string, td_string, use_i18n};
use crate::icons::Icon;
use crate::primitives::{
    Badge, BadgeTone, Button, ButtonSize, ButtonVariant, IconSize, IconView, Notice,
    NoticePresentation, NoticeTone, timestamp::localized_date_time,
};
use crate::runtime_capabilities::{RuntimeCapabilitiesDirectory, RuntimeCapabilitiesStatus};
use crate::shell::app_sidebar::ShellAccount;

/// Non-auto-renewing Desktop human takeover lease window (10 minutes, `spec revision R487`).
pub(crate) const LEASE_DURATION_MS: i64 = 600_000;
const BROWSER_CONTROL_ACTION_ID: &str = "workspace-browser-control-action";
#[cfg(target_arch = "wasm32")]
const THREAD_COMPUTER_POLL_INTERVAL_MS: i32 = 2_500;
#[cfg(target_arch = "wasm32")]
const INPUT_COALESCE_WINDOW_MS: i32 = 16;
const MAX_PENDING_INPUT_EVENTS: usize = 128;

/// Closed 17-entry virtual key code table matching `openmybot-computer`'s CDP input mapper.
const NAMED_VIRTUAL_KEY_CODES: [(&str, u8); 17] = [
    ("Backspace", 8),
    ("Tab", 9),
    ("Enter", 13),
    ("Shift", 16),
    ("Control", 17),
    ("Alt", 18),
    ("Escape", 27),
    (" ", 32),
    ("PageUp", 33),
    ("PageDown", 34),
    ("End", 35),
    ("Home", 36),
    ("ArrowLeft", 37),
    ("ArrowUp", 38),
    ("ArrowRight", 39),
    ("ArrowDown", 40),
    ("Delete", 46),
];

/// Closed UI surface policy for the Browser / Computer section in Zone 4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BrowserSurfacePolicy {
    /// Non-Desktop (Web / Server) host: preserve legacy read-only explicit-target viewer.
    WebReadOnly,
    /// Desktop: runtime capabilities are still loading; zero browser/screen HTTP calls.
    Loading,
    /// Desktop: runtime capabilities failed or omitted `browser_control`; retry bar only.
    LoadFailed,
    /// Desktop: `browser_control` is not Ready; show dedicated reason bar, zero screen HTTP calls.
    ReadOnlyBlocked(RuntimeCapabilityReasonCode),
    /// Desktop: `(Ready, CurrentChecksAvailable)`; enable target discovery, WS stream, and takeover.
    DesktopInteractive,
}

/// Evaluate Browser surface policy from host mode and `RuntimeCapabilityId::BrowserControl`.
#[must_use]
pub(crate) const fn browser_surface_policy(
    is_tauri: bool,
    status: RuntimeCapabilitiesStatus,
    entry: Option<RuntimeCapabilityEntry>,
) -> BrowserSurfacePolicy {
    if !is_tauri {
        return BrowserSurfacePolicy::WebReadOnly;
    }
    let Some(entry) = entry else {
        return match status {
            RuntimeCapabilitiesStatus::Idle | RuntimeCapabilitiesStatus::Loading => {
                BrowserSurfacePolicy::Loading
            }
            RuntimeCapabilitiesStatus::Failed | RuntimeCapabilitiesStatus::Ready => {
                BrowserSurfacePolicy::LoadFailed
            }
        };
    };
    match (entry.state(), entry.reason_code()) {
        (RuntimeCapabilityState::Ready, RuntimeCapabilityReasonCode::CurrentChecksAvailable) => {
            BrowserSurfacePolicy::DesktopInteractive
        }
        _ => BrowserSurfacePolicy::ReadOnlyBlocked(entry.reason_code()),
    }
}

/// Exhaustive localized explanation for every closed capability reason code in the Browser section.
/// Never reuses `models.capability_*` copy.
#[must_use]
pub(crate) fn browser_capability_reason_text(
    locale: Locale,
    reason: RuntimeCapabilityReasonCode,
) -> &'static str {
    match reason {
        RuntimeCapabilityReasonCode::CurrentChecksAvailable => {
            td_string!(locale, computer.browser_reason_available)
        }
        RuntimeCapabilityReasonCode::PlatformUnimplemented
        | RuntimeCapabilityReasonCode::IndependentApiMissing
        | RuntimeCapabilityReasonCode::SupportUnproven => {
            td_string!(locale, computer.browser_reason_unsupported)
        }
        RuntimeCapabilityReasonCode::ReleaseDependencyMissing
        | RuntimeCapabilityReasonCode::ReleaseDependencyUnproven => {
            td_string!(locale, computer.browser_reason_release_missing)
        }
        RuntimeCapabilityReasonCode::PolicyUnconfigured
        | RuntimeCapabilityReasonCode::PolicyEmpty
        | RuntimeCapabilityReasonCode::PolicyInvalid => {
            td_string!(locale, computer.browser_reason_policy_unconfigured)
        }
        RuntimeCapabilityReasonCode::PolicyUnproven => {
            td_string!(locale, computer.browser_reason_policy_unproven)
        }
        RuntimeCapabilityReasonCode::ProductPermissionRequired
        | RuntimeCapabilityReasonCode::ProductPermissionUnproven => {
            td_string!(locale, computer.browser_reason_product_permission)
        }
        RuntimeCapabilityReasonCode::LocalConfirmationRequired
        | RuntimeCapabilityReasonCode::LocalConfirmationPending
        | RuntimeCapabilityReasonCode::LocalConfirmationUnavailable
        | RuntimeCapabilityReasonCode::LocalConfirmationUnproven
        | RuntimeCapabilityReasonCode::LocalConfirmationExpired => {
            td_string!(locale, computer.browser_reason_local_confirmation)
        }
        RuntimeCapabilityReasonCode::SourceUnproven
        | RuntimeCapabilityReasonCode::SourceExpired
        | RuntimeCapabilityReasonCode::ComputerSourceMissing
        | RuntimeCapabilityReasonCode::ScreenSourceMissing
        | RuntimeCapabilityReasonCode::NativeSourceMissing
        | RuntimeCapabilityReasonCode::OsPermissionAccessibilityRequired
        | RuntimeCapabilityReasonCode::OsPermissionInputRequired
        | RuntimeCapabilityReasonCode::OsPermissionCaptureRequired
        | RuntimeCapabilityReasonCode::OsPermissionUnproven
        | RuntimeCapabilityReasonCode::OsPermissionExpired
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
            td_string!(locale, computer.browser_reason_unavailable)
        }
    }
}

/// Resolve and strictly validate the WebSocket endpoint for `GET /api/screen`.
///
/// - Desktop (`is_tauri == true`): requires `ticket_ws_url == Some(raw)` matching exact loopback
///   `ws://127.0.0.1:<port>/api/screen` (`port > 0`, no credentials/query/fragment). Never falls
///   back to deriving a WS URL from `wrokbot://localhost`.
/// - Web/Server (`is_tauri == false`): requires `ticket_ws_url == None` and derives same-origin
///   `ws(s)://<origin>/api/screen`.
#[must_use]
pub(crate) fn resolve_screen_ws_url(
    is_tauri: bool,
    origin: &str,
    ticket_ws_url: Option<&str>,
) -> Option<String> {
    if is_tauri {
        let raw = ticket_ws_url?;
        let url = url::Url::parse(raw).ok()?;
        let port = url.port()?;
        if url.scheme() != "ws"
            || url.host_str() != Some("127.0.0.1")
            || port == 0
            || url.path() != "/api/screen"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return None;
        }
        return Some(url.to_string());
    }
    if ticket_ws_url.is_some() {
        return None;
    }
    screen_url(origin)
}

/// Isomorphic `object-fit: contain` hit test matching `openmybot-computer`'s `ScreenCoordinateMap`.
///
/// Returns `false` for letterbox bars, the exclusive right/bottom edges, non-finite inputs, or
/// out-of-range canvas/decoded dimensions so UI drops non-frame events locally with zero HTTP traffic.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub(crate) fn contain_hit_test(
    client_x: f64,
    client_y: f64,
    canvas_left: f64,
    canvas_top: f64,
    canvas_width: f64,
    canvas_height: f64,
    decoded_width: u32,
    decoded_height: u32,
) -> bool {
    if !(MIN_SCREEN_DECODED_AXIS..=MAX_SCREEN_DECODED_AXIS).contains(&decoded_width)
        || !(MIN_SCREEN_DECODED_AXIS..=MAX_SCREEN_DECODED_AXIS).contains(&decoded_height)
        || ![
            client_x,
            client_y,
            canvas_left,
            canvas_top,
            canvas_width,
            canvas_height,
        ]
        .iter()
        .all(|v| v.is_finite())
        || canvas_left.abs() > MAX_SCREEN_CANVAS_AXIS
        || canvas_top.abs() > MAX_SCREEN_CANVAS_AXIS
        || !(canvas_width > 0.0 && canvas_width <= MAX_SCREEN_CANVAS_AXIS)
        || !(canvas_height > 0.0 && canvas_height <= MAX_SCREEN_CANVAS_AXIS)
    {
        return false;
    }
    let dw = f64::from(decoded_width);
    let dh = f64::from(decoded_height);
    let scale = (canvas_width / dw).min(canvas_height / dh);
    let image_width = dw * scale;
    let image_height = dh * scale;
    let image_left = canvas_left + (canvas_width - image_width) / 2.0;
    let image_top = canvas_top + (canvas_height - image_height) / 2.0;
    if !image_left.is_finite()
        || !image_top.is_finite()
        || !(image_width > 0.0 && image_width.is_finite())
        || !(image_height > 0.0 && image_height.is_finite())
    {
        return false;
    }
    client_x >= image_left
        && client_x < image_left + image_width
        && client_y >= image_top
        && client_y < image_top + image_height
}

/// 4-bit CDP modifier bitmask (`Alt=1, Control=2, Meta=4, Shift=8`, matching host `ModifierMask`).
#[must_use]
pub(crate) const fn cdp_modifiers(alt: bool, ctrl: bool, meta: bool, shift: bool) -> u8 {
    (alt as u8) | ((ctrl as u8) << 1) | ((meta as u8) << 2) | ((shift as u8) << 3)
}

/// Closed virtual key code matching `openmybot-computer/src/browser/cdp_input.rs` (clamped to `u8`).
#[must_use]
pub(crate) fn virtual_key_code(key: &str) -> u8 {
    if let Some((_, code)) = NAMED_VIRTUAL_KEY_CODES
        .iter()
        .find(|(candidate, _)| *candidate == key)
    {
        return *code;
    }
    if key.encode_utf16().count() != 1 {
        return 0;
    }
    let Some(character) = key.chars().next() else {
        return 0;
    };
    let Some(upper) = character.to_uppercase().next() else {
        return 0;
    };
    let mut encoded = [0_u16; 2];
    let unit = upper.encode_utf16(&mut encoded)[0];
    u8::try_from(unit).unwrap_or(0)
}

/// Local WCAG 2.1.2 keyboard-trap escape hatch: `Shift+Escape` exits stage focus without forwarding.
#[must_use]
pub(crate) fn is_stage_focus_escape(
    key: &str,
    shift: bool,
    alt: bool,
    ctrl: bool,
    meta: bool,
) -> bool {
    key == "Escape" && shift && !alt && !ctrl && !meta
}

/// Allow native paste shortcut (`Cmd+V` / `Ctrl+V`) to reach `on:paste` for UTF-8 `Text` delivery.
#[must_use]
pub(crate) fn is_paste_shortcut(key: &str, ctrl: bool, meta: bool, alt: bool) -> bool {
    (meta || ctrl) && !alt && key.eq_ignore_ascii_case("v")
}

/// Split non-empty UTF-8 text into `1..=512`-byte valid UTF-8 chunks without trimming whitespace.
#[must_use]
pub(crate) fn split_screen_text_chunks(text: &str) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut chunks = Vec::new();
    let mut start = 0;
    while start < text.len() {
        let max_end = (start + MAX_SCREEN_TEXT_BYTES).min(text.len());
        let mut end = max_end;
        while end > start && !text.is_char_boundary(end) {
            end -= 1;
        }
        if end == start {
            break;
        }
        chunks.push(text[start..end].to_owned());
        start = end;
    }
    chunks
}

/// Bounded client-side input queue with `Move` coalescing, `Wheel` delta summation, and strict
/// `<= 32` events / `<= 16_384`-byte batch slicing.
#[derive(Default, Debug)]
pub(crate) struct ScreenInputQueue {
    pending: VecDeque<ScreenInputEvent>,
}

impl ScreenInputQueue {
    pub(crate) fn clear(&mut self) {
        self.pending.clear();
    }

    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.pending.len()
    }

    pub(crate) fn push(&mut self, event: ScreenInputEvent) {
        if event.validate().is_err() {
            return;
        }
        match (&event, self.pending.back_mut()) {
            (
                ScreenInputEvent::Pointer {
                    phase: ScreenPointerPhase::Move,
                    ..
                },
                Some(
                    back @ ScreenInputEvent::Pointer {
                        phase: ScreenPointerPhase::Move,
                        ..
                    },
                ),
            ) => {
                *back = event;
                return;
            }
            (
                ScreenInputEvent::Wheel {
                    x,
                    y,
                    delta_x,
                    delta_y,
                    modifiers,
                    frame_sequence,
                    decoded_width,
                    decoded_height,
                    canvas_left,
                    canvas_top,
                    canvas_width,
                    canvas_height,
                },
                Some(ScreenInputEvent::Wheel {
                    x: prev_x,
                    y: prev_y,
                    delta_x: prev_dx,
                    delta_y: prev_dy,
                    modifiers: prev_mod,
                    frame_sequence: prev_seq,
                    decoded_width: prev_dw,
                    decoded_height: prev_dh,
                    canvas_left: prev_cl,
                    canvas_top: prev_ct,
                    canvas_width: prev_cw,
                    canvas_height: prev_ch,
                }),
            ) if *prev_mod == *modifiers && *prev_seq == *frame_sequence => {
                if let (Some(sum_x), Some(sum_y)) = (
                    FiniteF64::new(prev_dx.get() + delta_x.get()),
                    FiniteF64::new(prev_dy.get() + delta_y.get()),
                ) {
                    *prev_x = *x;
                    *prev_y = *y;
                    *prev_dx = sum_x;
                    *prev_dy = sum_y;
                    *prev_dw = *decoded_width;
                    *prev_dh = *decoded_height;
                    *prev_cl = *canvas_left;
                    *prev_ct = *canvas_top;
                    *prev_cw = *canvas_width;
                    *prev_ch = *canvas_height;
                    return;
                }
            }
            _ => {}
        }
        if self.pending.len() >= MAX_PENDING_INPUT_EVENTS {
            if matches!(
                event,
                ScreenInputEvent::Pointer {
                    phase: ScreenPointerPhase::Move,
                    ..
                }
            ) {
                return;
            }
            if let Some(move_pos) = self.pending.iter().position(|queued| {
                matches!(
                    queued,
                    ScreenInputEvent::Pointer {
                        phase: ScreenPointerPhase::Move,
                        ..
                    }
                )
            }) {
                self.pending.remove(move_pos);
            } else {
                return;
            }
        }
        self.pending.push_back(event);
    }

    /// Pop the next `1..=32` events whose serialized [`ScreenInputBody`] fits in `<= 16_384` bytes.
    pub(crate) fn take_batch(&mut self, target: &ScreenSessionTarget) -> Option<ScreenInputBody> {
        let mut events = Vec::new();
        while events.len() < MAX_SCREEN_INPUT_EVENTS {
            let Some(next) = self.pending.pop_front() else {
                break;
            };
            events.push(next);
            let fits = ScreenInputBody::new(target.clone(), events.clone())
                .ok()
                .and_then(|body| serde_json::to_vec(&body).ok())
                .is_some_and(|bytes| bytes.len() <= MAX_SCREEN_INPUT_BODY_BYTES);
            if !fits {
                let overflow = events.pop().expect("just pushed");
                if events.is_empty() {
                    // Single event could not fit (should never happen for valid contract events);
                    // drop it so the queue cannot stall.
                    continue;
                }
                self.pending.push_front(overflow);
                break;
            }
        }
        if events.is_empty() {
            return None;
        }
        ScreenInputBody::new(target.clone(), events).ok()
    }
}

/// Window-local human takeover lease fence bound to `(ScreenSessionTarget, lease_epoch)`.
///
/// `ThreadComputerView.control == Human` alone NEVER authorizes this window to send input; only a
/// `200 Human` receipt from THIS window's explicit `Take` sets `held_target`, with a hard 600s
/// non-auto-renewing expiry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LocalLeaseState {
    held_target: Option<ScreenSessionTarget>,
    lease_epoch: u64,
    expires_at_ms: Option<i64>,
}

impl LocalLeaseState {
    #[must_use]
    pub(crate) const fn lease_epoch(&self) -> u64 {
        self.lease_epoch
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn held_target(&self) -> Option<&ScreenSessionTarget> {
        self.held_target.as_ref()
    }

    #[must_use]
    pub(crate) const fn expires_at_ms(&self) -> Option<i64> {
        self.expires_at_ms
    }

    #[must_use]
    pub(crate) fn holds(
        &self,
        target: &ScreenSessionTarget,
        mode: ScreenControlMode,
        now_ms: i64,
    ) -> bool {
        mode == ScreenControlMode::Human
            && self.held_target.as_ref() == Some(target)
            && self.expires_at_ms.is_some_and(|exp| now_ms < exp)
    }

    pub(crate) fn on_take_succeeded(
        &mut self,
        target: ScreenSessionTarget,
        mode: ScreenControlMode,
        now_ms: i64,
    ) -> Option<u64> {
        self.lease_epoch = self.lease_epoch.wrapping_add(1);
        if mode == ScreenControlMode::Human {
            self.held_target = Some(target);
            self.expires_at_ms = now_ms.checked_add(LEASE_DURATION_MS);
            Some(self.lease_epoch)
        } else {
            self.held_target = None;
            self.expires_at_ms = None;
            None
        }
    }

    /// Synchronously drop the window-local lease and return the previously held target for one
    /// best-effort async `Release` request.
    pub(crate) fn release_locally(&mut self) -> Option<ScreenSessionTarget> {
        self.lease_epoch = self.lease_epoch.wrapping_add(1);
        self.expires_at_ms = None;
        self.held_target.take()
    }

    /// Drop local lease state without emitting a redundant `Release` (used on `Stop`, server
    /// observation invalidation, or HTTP `404`/`409`/`503` recovery).
    pub(crate) fn clear_without_release(&mut self) -> bool {
        let was_held = self.held_target.take().is_some();
        self.expires_at_ms = None;
        self.lease_epoch = self.lease_epoch.wrapping_add(1);
        was_held
    }

    /// Reconcile local lease against an authoritative `GET /api/threads/{id}/computer` snapshot.
    /// Returns `true` if a previously held local lease was invalidated or expired.
    pub(crate) fn on_server_observation(&mut self, view: &ThreadComputerView, now_ms: i64) -> bool {
        let Some(held) = self.held_target.as_ref() else {
            return false;
        };
        let still_valid = view.control == ScreenControlMode::Human
            && view.target.as_ref() == Some(held)
            && self.expires_at_ms.is_some_and(|exp| now_ms < exp);
        if !still_valid {
            self.clear_without_release();
            return true;
        }
        false
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BrowserControlNotice {
    LeaseExpired,
    ConflictOrEnded,
    ActionFailed,
    LoadFailed,
}

fn is_conflict_or_ended_error(error: ApiError) -> bool {
    matches!(
        error,
        ApiError::NotFound
            | ApiError::Conflict
            | ApiError::Server
            | ApiError::Unavailable
            | ApiError::ReconciliationRequired
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScreenStatus {
    Waiting,
    Connecting,
    Live,
    Disconnected,
    Stalled,
    Invalidated,
    Unavailable,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct ImageIdentity {
    connection: u64,
    sequence: u64,
}

#[derive(Clone)]
struct ViewerImage {
    identity: ImageIdentity,
    src: String,
    captured_at_ms: i64,
}

struct ScreenImagePayload {
    jpeg: Vec<u8>,
    captured_at_ms: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LoadedSourceFrame {
    identity: ImageIdentity,
    captured_at_ms: i64,
}

fn image_callback_matches(
    connection: Option<u64>,
    closed: bool,
    current: Option<ImageIdentity>,
    completed: ImageIdentity,
) -> bool {
    !closed && connection == Some(completed.connection) && current == Some(completed)
}

#[derive(Clone, Copy)]
struct ViewerState {
    status: RwSignal<ScreenStatus>,
    image: RwSignal<Option<ViewerImage>>,
    connection: RwSignal<u64>,
    generation: RwSignal<u64>,
    sequence: RwSignal<u64>,
    received_sequence: RwSignal<u64>,
    received_at_ms: RwSignal<f64>,
    displayed_at_ms: RwSignal<f64>,
    loaded_source: RwSignal<Option<LoadedSourceFrame>>,
    #[cfg(target_arch = "wasm32")]
    renderer: StoredValue<Option<std::rc::Rc<ImageRenderer>>, LocalStorage>,
}

impl ViewerState {
    fn new() -> Self {
        Self {
            status: RwSignal::new(ScreenStatus::Waiting),
            image: RwSignal::new(None),
            connection: RwSignal::new(0),
            generation: RwSignal::new(0),
            sequence: RwSignal::new(0),
            received_sequence: RwSignal::new(0),
            received_at_ms: RwSignal::new(0.0),
            displayed_at_ms: RwSignal::new(0.0),
            loaded_source: RwSignal::new(None),
            #[cfg(target_arch = "wasm32")]
            renderer: StoredValue::new_local(None),
        }
    }

    fn clear(self, status: ScreenStatus) {
        self.status.set(status);
        self.image.set(None);
        self.loaded_source.set(None);
        self.generation.set(0);
        self.sequence.set(0);
        self.received_sequence.set(0);
        self.received_at_ms.set(0.0);
        self.displayed_at_ms.set(0.0);
    }

    fn clear_connection(self, connection: u64, status: Option<ScreenStatus>) -> bool {
        if self.connection.try_get_untracked() != Some(connection) {
            return false;
        }
        self.clear(status.unwrap_or_else(|| self.status.get_untracked()));
        true
    }

    fn source_for_completion(
        self,
        connection: u64,
        closed: bool,
        identity: ImageIdentity,
    ) -> Option<LoadedSourceFrame> {
        let image = self.image.try_get_untracked().flatten()?;
        (connection == identity.connection
            && image_callback_matches(
                self.connection.try_get_untracked(),
                closed,
                Some(image.identity),
                identity,
            ))
        .then_some(LoadedSourceFrame {
            identity,
            captured_at_ms: image.captured_at_ms,
        })
    }

    fn confirm_loaded(
        self,
        source: LoadedSourceFrame,
        displayed: super::latest_frame::DisplayedFrame,
    ) -> bool {
        if displayed.received.sequence != source.identity.sequence
            || self.source_for_completion(source.identity.connection, false, source.identity)
                != Some(source)
        {
            return false;
        }
        self.sequence.set(displayed.received.sequence);
        self.displayed_at_ms.set(displayed.loaded_at_ms);
        self.loaded_source.set(Some(source));
        self.status.set(ScreenStatus::Live);
        true
    }

    /// The next decode may already have replaced the DOM image after the preceding load.
    /// Only an exact loaded identity can contribute the current image's source timestamp.
    fn visible_source(self) -> Option<LoadedSourceFrame> {
        let source = self.loaded_source.get()?;
        let image = self.image.get()?;
        (source.identity.connection == self.connection.get()
            && source.identity.sequence == self.sequence.get()
            && source.identity == image.identity
            && source.captured_at_ms == image.captured_at_ms)
            .then_some(source)
    }

    #[cfg(target_arch = "wasm32")]
    fn visible_source_untracked(self) -> Option<LoadedSourceFrame> {
        let source = self.loaded_source.try_get_untracked().flatten()?;
        let image = self.image.try_get_untracked().flatten()?;
        (source.identity.connection == self.connection.try_get_untracked()?
            && source.identity.sequence == self.sequence.try_get_untracked()?
            && source.identity == image.identity
            && source.captured_at_ms == image.captured_at_ms)
            .then_some(source)
    }

    #[cfg(target_arch = "wasm32")]
    fn image_completed(self, identity: ImageIdentity, failed: bool) {
        let renderer = self.renderer.with_value(Clone::clone);
        if let Some(renderer) = renderer
            && renderer.connection == identity.connection
        {
            if failed {
                renderer.image_failed(identity);
            } else {
                renderer.image_loaded(identity);
            }
        }
    }
}

/// Top-level Browser / Computer section inside Zone 4's `Browser / Computer` tab.
///
/// - On Web/Server (`!is_tauri_host()`): keeps the existing explicit-target read-only viewer with
///   zero calls to Desktop-only `/api/threads/{id}/computer`, `/api/screen/control`, or
///   `/api/screen/input`.
/// - On Desktop (`is_tauri_host()`): gates on `RuntimeCapabilityId::BrowserControl`, discovers the
///   thread's live browser target via `GET /api/threads/{id}/computer`, manages window-local
///   `Take`/`Release`/`Stop` leases, and streams bounded pointer/wheel/key/text input only while
///   this window holds the active human lease.
#[component]
pub(crate) fn BrowserComputerSection(
    thread: Signal<Option<ThreadId>>,
    observation: Signal<Option<RunObservation>>,
    explicit_target: Signal<Option<ScreenSessionTarget>>,
    active: Signal<bool>,
) -> impl IntoView {
    let i18n = use_i18n();
    let capabilities = use_context::<RuntimeCapabilitiesDirectory>();
    let shell_account = use_context::<ShellAccount>();

    let policy = Memo::new(move |_| {
        let (status, entry) = match capabilities {
            Some(directory) => (
                directory.status.get(),
                directory.entry(RuntimeCapabilityId::BrowserControl),
            ),
            None => (RuntimeCapabilitiesStatus::Failed, None),
        };
        browser_surface_policy(is_tauri_host(), status, entry)
    });
    let is_admin =
        Signal::derive(move || shell_account.is_some_and(|account| account.admin_visible.get()));

    let computer_view = RwSignal::new(None::<ThreadComputerView>);
    let poll_epoch = RwSignal::new(0_u64);
    let action_pending = RwSignal::new(false);
    let control_notice = RwSignal::new(None::<BrowserControlNotice>);
    let local_lease = RwSignal::new(LocalLeaseState::default());
    let input_reset_epoch = RwSignal::new(0_u64);
    #[cfg(target_arch = "wasm32")]
    let document_visible = RwSignal::new(true);

    let thread_memo = Memo::new(move |_| thread.get());
    let run_trigger = Memo::new(move |_| {
        observation.with(|obs| obs.as_ref().map(|row| (row.run.clone(), row.phase)))
    });
    let discovered_target =
        Memo::new(move |_| computer_view.with(|view| view.as_ref().and_then(|v| v.target.clone())));
    let control_mode = Memo::new(move |_| {
        computer_view.with(|view| view.as_ref().map_or(ScreenControlMode::None, |v| v.control))
    });
    let page_title =
        Memo::new(move |_| computer_view.with(|view| view.as_ref().and_then(|v| v.title.clone())));
    let page_url =
        Memo::new(move |_| computer_view.with(|view| view.as_ref().and_then(|v| v.url.clone())));
    let holds_local_lease = Memo::new(move |_| {
        let mode = control_mode.get();
        let target = discovered_target.get();
        let lease = local_lease.get();
        target
            .as_ref()
            .is_some_and(|t| lease.holds(t, mode, now_epoch_ms()))
    });
    let lease_expires_at_ms = Memo::new(move |_| local_lease.with(LocalLeaseState::expires_at_ms));
    #[cfg(target_arch = "wasm32")]
    let poll_active = Memo::new(move |_| {
        policy.get() == BrowserSurfacePolicy::DesktopInteractive
            && active.get()
            && document_visible.get()
            && thread_memo.get().is_some()
    });

    let release_local_lease = move || {
        let released = local_lease
            .try_update(|lease| lease.release_locally())
            .flatten();
        let _ = input_reset_epoch.try_update(|n| *n = n.wrapping_add(1));
        #[cfg(target_arch = "wasm32")]
        if let Some(target) = released {
            // Detached best-effort Release so blur/visibility/thread-switch/unmount still notifies host.
            wasm_bindgen_futures::spawn_local(async move {
                let _ = crate::api::screen_control::control_screen_session(
                    &target,
                    ScreenControlAction::Release,
                )
                .await;
            });
        }
        #[cfg(not(target_arch = "wasm32"))]
        let _ = released;
    };

    let fetch_thread_computer = move |target_thread: ThreadId, show_load_error: bool| {
        let expected_epoch = poll_epoch.get_untracked();
        #[cfg(target_arch = "wasm32")]
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            let result = crate::api::screen_control::get_thread_computer(&target_thread).await;
            if poll_epoch.try_get_untracked() != Some(expected_epoch) {
                return;
            }
            match result {
                Ok(view) => {
                    let now = now_epoch_ms();
                    let invalidated = local_lease
                        .try_update(|lease| lease.on_server_observation(&view, now))
                        .unwrap_or(false);
                    if invalidated {
                        let _ = input_reset_epoch.try_update(|n| *n = n.wrapping_add(1));
                    }
                    let changed = computer_view.with_untracked(|cur| cur.as_ref() != Some(&view));
                    if changed {
                        computer_view.set(Some(view));
                    }
                    if control_notice.get_untracked() == Some(BrowserControlNotice::LoadFailed) {
                        control_notice.set(None);
                    }
                }
                Err(_) if show_load_error => {
                    control_notice.set(Some(BrowserControlNotice::LoadFailed));
                }
                Err(_) => {}
            }
        });
        #[cfg(not(target_arch = "wasm32"))]
        let _ = (target_thread, show_load_error, expected_epoch);
    };

    // Thread or policy change: immediately drop old target, lease, and queued input; fetch new.
    Effect::new(move |_| {
        let current_policy = policy.get();
        let current_thread = thread_memo.get();
        release_local_lease();
        poll_epoch.update(|n| *n = n.wrapping_add(1));
        computer_view.set(None);
        control_notice.set(None);
        if current_policy == BrowserSurfacePolicy::DesktopInteractive
            && active.get_untracked()
            && let Some(tid) = current_thread
        {
            fetch_thread_computer(tid, true);
        }
    });

    // Trigger immediate refresh on Computer tab open or RunObservation transitions.
    Effect::new(move |_| {
        let is_open = active.get();
        let _run_sig = run_trigger.get();
        if is_open
            && policy.get_untracked() == BrowserSurfacePolicy::DesktopInteractive
            && let Some(tid) = thread_memo.get_untracked()
        {
            fetch_thread_computer(tid, false);
        }
    });

    // Serial post-response 2.5s lightweight poll while active + visible on Desktop.
    #[cfg(target_arch = "wasm32")]
    Effect::new(move |_| {
        let enabled = poll_active.get();
        let current_thread = thread_memo.get();
        if !enabled {
            return;
        }
        let Some(tid) = current_thread else {
            return;
        };
        let expected_epoch = poll_epoch.get_untracked();
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            loop {
                sleep_ms(THREAD_COMPUTER_POLL_INTERVAL_MS).await;
                if poll_epoch.try_get_untracked() != Some(expected_epoch)
                    || !poll_active.try_get_untracked().unwrap_or(false)
                {
                    break;
                }
                if let Ok(view) = crate::api::screen_control::get_thread_computer(&tid).await {
                    if poll_epoch.try_get_untracked() != Some(expected_epoch) {
                        break;
                    }
                    let now = now_epoch_ms();
                    let invalidated = local_lease
                        .try_update(|lease| lease.on_server_observation(&view, now))
                        .unwrap_or(false);
                    if invalidated {
                        let _ = input_reset_epoch.try_update(|n| *n = n.wrapping_add(1));
                    }
                    if computer_view.with_untracked(|cur| cur.as_ref() != Some(&view)) {
                        computer_view.set(Some(view));
                    }
                }
            }
        });
    });

    // Window blur / visibilitychange / focus lease lifecycle on Desktop only.
    #[cfg(target_arch = "wasm32")]
    {
        if is_tauri_host() {
            let on_blur_or_hide = UnsyncCallback::new(move |()| {
                release_local_lease();
            });
            let on_refocus = UnsyncCallback::new(move |()| {
                if policy.try_get_untracked() == Some(BrowserSurfacePolicy::DesktopInteractive)
                    && active.try_get_untracked().unwrap_or(false)
                    && let Some(tid) = thread_memo.try_get_untracked().flatten()
                {
                    fetch_thread_computer(tid, false);
                }
            });
            let lifecycle = StoredValue::new_local(WindowLeaseLifecycleListener::new(
                document_visible,
                on_blur_or_hide,
                on_refocus,
            ));
            on_cleanup(move || {
                lifecycle.update_value(|listener| {
                    listener.take();
                });
                release_local_lease();
            });
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        on_cleanup(move || {
            release_local_lease();
        });
    }

    let handle_control_or_input_error = move |error: ApiError| {
        let _ = local_lease.try_update(|lease| lease.clear_without_release());
        let _ = input_reset_epoch.try_update(|n| *n = n.wrapping_add(1));
        control_notice.set(Some(if is_conflict_or_ended_error(error) {
            BrowserControlNotice::ConflictOrEnded
        } else {
            BrowserControlNotice::ActionFailed
        }));
        if let Some(tid) = thread_memo.try_get_untracked().flatten() {
            fetch_thread_computer(tid, false);
        }
    };

    let on_take = move |_| {
        if action_pending.get_untracked() {
            return;
        }
        let Some(target) = discovered_target.get_untracked() else {
            return;
        };
        action_pending.set(true);
        control_notice.set(None);
        #[cfg(target_arch = "wasm32")]
        {
            let expected_epoch = poll_epoch.get_untracked();
            leptos::task::spawn_local_scoped_with_cancellation(async move {
                let result = crate::api::screen_control::control_screen_session(
                    &target,
                    ScreenControlAction::Take,
                )
                .await;
                if poll_epoch.try_get_untracked() != Some(expected_epoch) {
                    action_pending.set(false);
                    return;
                }
                action_pending.set(false);
                match result {
                    Ok(state) => {
                        let now = now_epoch_ms();
                        let armed_epoch = local_lease
                            .try_update(|lease| {
                                lease.on_take_succeeded(target.clone(), state.control, now)
                            })
                            .flatten();
                        computer_view.update(|slot| {
                            if let Some(view) = slot.as_mut() {
                                view.control = state.control;
                            }
                        });
                        if let Some(lease_epoch) = armed_epoch {
                            // Non-auto-renewing 600s lease expiry timer bound to exact lease_epoch.
                            leptos::task::spawn_local_scoped_with_cancellation(async move {
                                sleep_ms(LEASE_DURATION_MS as i32).await;
                                let expired_target = local_lease
                                    .try_update(|lease| {
                                        if lease.lease_epoch() == lease_epoch {
                                            lease.release_locally()
                                        } else {
                                            None
                                        }
                                    })
                                    .flatten();
                                if let Some(expired_target) = expired_target {
                                    let _ =
                                        input_reset_epoch.try_update(|n| *n = n.wrapping_add(1));
                                    let _ = control_notice
                                        .try_set(Some(BrowserControlNotice::LeaseExpired));
                                    wasm_bindgen_futures::spawn_local(async move {
                                        let _ = crate::api::screen_control::control_screen_session(
                                            &expired_target,
                                            ScreenControlAction::Release,
                                        )
                                        .await;
                                    });
                                    if let Some(tid) = thread_memo.try_get_untracked().flatten() {
                                        fetch_thread_computer(tid, false);
                                    }
                                }
                            });
                        }
                        if let Some(tid) = thread_memo.try_get_untracked().flatten() {
                            fetch_thread_computer(tid, false);
                        }
                        leptos::task::tick().await;
                        focus_element_by_id(BROWSER_CONTROL_ACTION_ID);
                    }
                    Err(err) => handle_control_or_input_error(err),
                }
            });
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = target;
            action_pending.set(false);
        }
    };

    let on_release = move |_| {
        if action_pending.get_untracked() {
            return;
        }
        let target = local_lease
            .try_update(|lease| lease.release_locally())
            .flatten()
            .or_else(|| discovered_target.get_untracked());
        let _ = input_reset_epoch.try_update(|n| *n = n.wrapping_add(1));
        let Some(target) = target else {
            return;
        };
        action_pending.set(true);
        control_notice.set(None);
        #[cfg(target_arch = "wasm32")]
        {
            let expected_epoch = poll_epoch.get_untracked();
            leptos::task::spawn_local_scoped_with_cancellation(async move {
                let result = crate::api::screen_control::control_screen_session(
                    &target,
                    ScreenControlAction::Release,
                )
                .await;
                if poll_epoch.try_get_untracked() != Some(expected_epoch) {
                    action_pending.set(false);
                    return;
                }
                action_pending.set(false);
                match result {
                    Ok(state) => {
                        computer_view.update(|slot| {
                            if let Some(view) = slot.as_mut() {
                                view.control = state.control;
                            }
                        });
                        if let Some(tid) = thread_memo.try_get_untracked().flatten() {
                            fetch_thread_computer(tid, false);
                        }
                        leptos::task::tick().await;
                        focus_element_by_id(BROWSER_CONTROL_ACTION_ID);
                    }
                    Err(err) => handle_control_or_input_error(err),
                }
            });
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = target;
            action_pending.set(false);
        }
    };

    let on_stop = move |_| {
        if action_pending.get_untracked() {
            return;
        }
        let Some(target) = discovered_target.get_untracked() else {
            return;
        };
        let _ = local_lease.try_update(|lease| lease.clear_without_release());
        let _ = input_reset_epoch.try_update(|n| *n = n.wrapping_add(1));
        action_pending.set(true);
        control_notice.set(None);
        #[cfg(target_arch = "wasm32")]
        {
            let expected_epoch = poll_epoch.get_untracked();
            leptos::task::spawn_local_scoped_with_cancellation(async move {
                let result = crate::api::screen_control::control_screen_session(
                    &target,
                    ScreenControlAction::Stop,
                )
                .await;
                if poll_epoch.try_get_untracked() != Some(expected_epoch) {
                    action_pending.set(false);
                    return;
                }
                action_pending.set(false);
                match result {
                    Ok(state) => {
                        if state.control == ScreenControlMode::None {
                            computer_view.set(Some(ThreadComputerView {
                                target: None,
                                url: None,
                                title: None,
                                control: ScreenControlMode::None,
                            }));
                        } else {
                            computer_view.update(|slot| {
                                if let Some(view) = slot.as_mut() {
                                    view.control = state.control;
                                }
                            });
                        }
                        if let Some(tid) = thread_memo.try_get_untracked().flatten() {
                            fetch_thread_computer(tid, false);
                        }
                    }
                    Err(err) => handle_control_or_input_error(err),
                }
            });
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = target;
            action_pending.set(false);
        }
    };

    let on_ws_disconnect = UnsyncCallback::new(move |()| {
        release_local_lease();
        if let Some(tid) = thread_memo.try_get_untracked().flatten() {
            fetch_thread_computer(tid, false);
        }
    });
    let on_input_error = UnsyncCallback::new(move |error: ApiError| {
        handle_control_or_input_error(error);
    });
    let on_lease_expired = UnsyncCallback::new(move |()| {
        release_local_lease();
        control_notice.set(Some(BrowserControlNotice::LeaseExpired));
        if let Some(tid) = thread_memo.try_get_untracked().flatten() {
            fetch_thread_computer(tid, false);
        }
    });
    let refresh_capabilities = move |_| {
        if let Some(directory) = capabilities {
            directory.reload();
        }
    };

    let notice_message = move |kind: BrowserControlNotice| -> String {
        match kind {
            BrowserControlNotice::LeaseExpired => {
                t_string!(i18n, computer.browser_notice_lease_expired).to_owned()
            }
            BrowserControlNotice::ConflictOrEnded => {
                t_string!(i18n, computer.browser_notice_conflict).to_owned()
            }
            BrowserControlNotice::ActionFailed => {
                t_string!(i18n, computer.browser_notice_action_failed).to_owned()
            }
            BrowserControlNotice::LoadFailed => {
                t_string!(i18n, computer.browser_notice_load_failed).to_owned()
            }
        }
    };

    view! {
        {move || match policy.get() {
            BrowserSurfacePolicy::WebReadOnly => view! {
                <div class="ob-computer-bar">
                    <span class="ob-computer-target-pill">
                        <IconView icon=Icon::Monitor size=IconSize::Inline />
                        <span>
                            {move || match explicit_target.get() {
                                Some(target) => target.computer_id.as_str().to_owned(),
                                None => t_string!(i18n, computer.target_idle).to_owned(),
                            }}
                        </span>
                    </span>
                    <span class="ob-computer-target-pill">
                        {move || t!(i18n, computer.status_readonly)}
                    </span>
                </div>
                <div class="ob-computer-stage">
                    <Show
                        when=move || explicit_target.get().is_some()
                        fallback=move || view! {
                            <span class="text-fg-muted" aria-hidden="true">
                                <IconView icon=Icon::Monitor size=IconSize::Navigation />
                            </span>
                            <p class="ob-computer-empty-hint">
                                {move || t!(i18n, computer.empty_hint)}
                            </p>
                        }
                    >
                        <ScreenViewer
                            target=explicit_target
                            active=active
                        />
                    </Show>
                </div>
            }
            .into_any(),
            BrowserSurfacePolicy::Loading => view! {
                <div class="ob-computer-bar">
                    <span class="ob-computer-target-pill">
                        <IconView icon=Icon::Monitor size=IconSize::Inline />
                        <span>{move || t!(i18n, computer.target_idle)}</span>
                    </span>
                </div>
                <div class="ob-computer-stage">
                    <p class="ob-computer-empty-hint" role="status">
                        {move || t!(i18n, common.loading)}
                    </p>
                </div>
            }
            .into_any(),
            BrowserSurfacePolicy::LoadFailed => view! {
                <div class="ob-computer-bar">
                    <span class="ob-computer-target-pill">
                        <IconView icon=Icon::Monitor size=IconSize::Inline />
                        <span>{move || t!(i18n, computer.target_idle)}</span>
                    </span>
                </div>
                <div class="ob-computer-stage">
                    <div class="ob-readonly-capability-bar" role="status">
                        <span>{move || t!(i18n, computer.browser_capability_load_error)}</span>
                        <Button
                            variant=ButtonVariant::Ghost
                            size=ButtonSize::Small
                            on_activate=refresh_capabilities
                        >
                            <IconView icon=Icon::RefreshCw size=IconSize::Inline />
                            {move || t!(i18n, common.retry)}
                        </Button>
                    </div>
                </div>
            }
            .into_any(),
            BrowserSurfacePolicy::ReadOnlyBlocked(reason) => view! {
                <div class="ob-computer-bar">
                    <span class="ob-computer-target-pill">
                        <IconView icon=Icon::Monitor size=IconSize::Inline />
                        <span>{move || t!(i18n, computer.target_idle)}</span>
                    </span>
                    <span class="ob-computer-target-pill">
                        {move || t!(i18n, computer.status_readonly)}
                    </span>
                </div>
                <div class="ob-computer-stage">
                    <div class="ob-readonly-capability-bar" role="status">
                        <span>{move || browser_capability_reason_text(i18n.get_locale(), reason)}</span>
                        <Show when=move || is_policy_configuration_block(reason) && is_admin.get()>
                            <a class="ob-plugin-link" href="/admin/boundaries">
                                {move || t!(i18n, computer.configure_policy)}
                            </a>
                        </Show>
                    </div>
                </div>
            }
            .into_any(),
            BrowserSurfacePolicy::DesktopInteractive => view! {
                <div class="ob-computer-bar" data-browser-control-bar="">
                    <div class="ob-compact-row-main">
                        <span class="ob-computer-target-pill" data-browser-page-title="">
                            <IconView icon=Icon::Monitor size=IconSize::Inline />
                            <span>
                                {move || {
                                    if let Some(title) = page_title.get().filter(|s| !s.is_empty()) {
                                        title
                                    } else if let Some(target) = discovered_target.get() {
                                        target.computer_id.as_str().to_owned()
                                    } else {
                                        t_string!(i18n, computer.target_idle).to_owned()
                                    }
                                }}
                            </span>
                        </span>
                        <Show when=move || page_url.get().is_some_and(|u| !u.is_empty())>
                            <span
                                class="ob-compact-row-meta"
                                data-browser-page-url=""
                                title=move || t_string!(i18n, computer.browser_untrusted_page_hint).to_owned()
                            >
                                {move || page_url.get().unwrap_or_default()}
                            </span>
                        </Show>
                    </div>
                    <div class="ob-compact-row-actions">
                        {move || {
                            let mode = control_mode.get();
                            let local = holds_local_lease.get();
                            match (mode, local) {
                                (ScreenControlMode::Human, true) => view! {
                                    <Badge tone=BadgeTone::Success>
                                        {move || t!(i18n, computer.browser_control_human_local)}
                                    </Badge>
                                }.into_any(),
                                (ScreenControlMode::Human, false) => view! {
                                    <Badge tone=BadgeTone::Caution>
                                        {move || t!(i18n, computer.browser_control_human_other)}
                                    </Badge>
                                }.into_any(),
                                (ScreenControlMode::Bot, _) => view! {
                                    <Badge tone=BadgeTone::Info>
                                        {move || t!(i18n, computer.browser_control_bot)}
                                    </Badge>
                                }.into_any(),
                                (ScreenControlMode::None, _) => view! {
                                    <span class="ob-computer-target-pill">
                                        {move || t!(i18n, computer.status_readonly)}
                                    </span>
                                }.into_any(),
                            }
                        }}
                        <Show when=move || discovered_target.get().is_some()>
                            <Show
                                when=move || holds_local_lease.get()
                                fallback=move || view! {
                                    <Button
                                        id=BROWSER_CONTROL_ACTION_ID
                                        variant=ButtonVariant::Primary
                                        size=ButtonSize::Small
                                        disabled=action_pending
                                        on_activate=on_take
                                    >
                                        {move || t!(i18n, computer.browser_take_control)}
                                    </Button>
                                }
                            >
                                <Button
                                    id=BROWSER_CONTROL_ACTION_ID
                                    variant=ButtonVariant::Chip
                                    size=ButtonSize::Small
                                    disabled=action_pending
                                    on_activate=on_release
                                >
                                    {move || t!(i18n, computer.browser_release_control)}
                                </Button>
                            </Show>
                            <Button
                                variant=ButtonVariant::Ghost
                                size=ButtonSize::Small
                                disabled=action_pending
                                on_activate=on_stop
                            >
                                {move || t!(i18n, computer.browser_stop_session)}
                            </Button>
                        </Show>
                    </div>
                </div>
                <div class="ob-computer-stage">
                    <Show when=move || control_notice.get().is_some()>
                        <Notice tone=NoticeTone::Status presentation=NoticePresentation::Inline>
                            <span>
                                {move || control_notice.get().map(notice_message).unwrap_or_default()}
                            </span>
                        </Notice>
                    </Show>
                    <Show when=move || control_mode.get() == ScreenControlMode::Human && !holds_local_lease.get()>
                        <p class="ob-computer-empty-hint" role="status" data-browser-other-window-hint="">
                            {move || t!(i18n, computer.browser_other_window_hint)}
                        </p>
                    </Show>
                    <Show
                        when=move || discovered_target.get().is_some()
                        fallback=move || view! {
                            <span class="text-fg-muted" aria-hidden="true">
                                <IconView icon=Icon::Monitor size=IconSize::Navigation />
                            </span>
                            <p class="ob-computer-empty-hint">
                                {move || t!(i18n, computer.empty_hint)}
                            </p>
                        }
                    >
                        <ScreenViewer
                            target=discovered_target.into()
                            active=active
                            input_enabled=holds_local_lease
                            input_reset_epoch=input_reset_epoch
                            lease_expires_at_ms=lease_expires_at_ms
                            on_input_disconnect=on_ws_disconnect
                            on_input_error=on_input_error
                            on_lease_expired=on_lease_expired
                        />
                    </Show>
                </div>
            }
            .into_any(),
        }}
    }
}

#[component]
pub(crate) fn ScreenViewer(
    target: Signal<Option<ScreenSessionTarget>>,
    active: Signal<bool>,
    #[prop(optional, into)] input_enabled: Signal<bool>,
    #[prop(optional, into)] input_reset_epoch: Signal<u64>,
    #[prop(optional, into)] lease_expires_at_ms: Signal<Option<i64>>,
    #[prop(optional)] on_input_disconnect: Option<UnsyncCallback<()>>,
    #[prop(optional)] on_input_error: Option<UnsyncCallback<ApiError>>,
    #[prop(optional)] on_lease_expired: Option<UnsyncCallback<()>>,
) -> impl IntoView {
    let i18n = use_i18n();
    let state = ViewerState::new();
    let reload = RwSignal::new(0_u64);
    let stage_ref = NodeRef::<html::Div>::new();
    install_viewer(target, active, reload, state, on_input_disconnect);

    #[cfg(target_arch = "wasm32")]
    let pipeline = StoredValue::new_local(std::rc::Rc::new(std::cell::RefCell::new(
        ScreenInputPipeline::new(on_input_error, on_lease_expired),
    )));
    #[cfg(target_arch = "wasm32")]
    let composing = StoredValue::new_local(std::cell::Cell::new(false));
    #[cfg(not(target_arch = "wasm32"))]
    let _ = (
        on_input_error,
        on_lease_expired,
        input_reset_epoch,
        lease_expires_at_ms,
    );

    #[cfg(target_arch = "wasm32")]
    {
        Effect::new(move |_| {
            let enabled = input_enabled.get();
            let current_target = target.get();
            let expires_at = lease_expires_at_ms.get();
            let _reset = input_reset_epoch.get();
            let pipe = pipeline.get_value();
            let mut guard = pipe.borrow_mut();
            if !enabled {
                guard.reset(None, None);
                composing.get_value().set(false);
            } else if guard.active_target != current_target {
                guard.reset(current_target, expires_at);
                composing.get_value().set(false);
            } else {
                guard.expires_at_ms = expires_at;
                guard.clear_queue_only();
            }
        });
        on_cleanup(move || {
            pipeline.get_value().borrow_mut().reset(None, None);
        });
    }

    let can_retry = Signal::derive(move || {
        target.get().is_some()
            && matches!(
                state.status.get(),
                ScreenStatus::Failed
                    | ScreenStatus::Disconnected
                    | ScreenStatus::Invalidated
                    | ScreenStatus::Stalled
            )
    });

    view! {
        <Show when=move || state.image.get().is_some() fallback=move || view! { <ComputerPlaceholder/> }>
            <div
                node_ref=stage_ref
                class="ob-computer-placeholder"
                tabindex=move || if input_enabled.get() { Some(0) } else { None }
                role=move || input_enabled.get().then_some("application")
                aria-label=move || t_string!(i18n, computer.screen).to_owned()
                data-screen-interactive=move || input_enabled.get().then_some("true")
                data-frame-generation=move || state.generation.get()
                data-frame-sequence=move || state.sequence.get()
                data-frame-received-sequence=move || state.received_sequence.get()
                data-frame-received-at-ms=move || state.received_at_ms.get()
                data-frame-loaded-at-ms=move || state.displayed_at_ms.get()
                on:mousedown=move |event| {
                    #[cfg(target_arch = "wasm32")]
                    {
                        if !input_enabled.get_untracked() {
                            return;
                        }
                        if let Some(stage) = stage_ref.get_untracked() {
                            let _ = stage.focus();
                        }
                        event.prevent_default();
                        if let Some(ev) = build_pointer_event(
                            stage_ref,
                            state,
                            ScreenPointerPhase::Down,
                            &event,
                        ) {
                            enqueue_input(&pipeline.get_value(), ev, true);
                        }
                    }
                    #[cfg(not(target_arch = "wasm32"))]
                    let _ = event;
                }
                on:mouseup=move |event| {
                    #[cfg(target_arch = "wasm32")]
                    {
                        if !input_enabled.get_untracked() {
                            return;
                        }
                        event.prevent_default();
                        if let Some(ev) = build_pointer_event(
                            stage_ref,
                            state,
                            ScreenPointerPhase::Up,
                            &event,
                        ) {
                            enqueue_input(&pipeline.get_value(), ev, true);
                        }
                    }
                    #[cfg(not(target_arch = "wasm32"))]
                    let _ = event;
                }
                on:mousemove=move |event| {
                    #[cfg(target_arch = "wasm32")]
                    {
                        if !input_enabled.get_untracked() {
                            return;
                        }
                        if let Some(ev) = build_pointer_event(
                            stage_ref,
                            state,
                            ScreenPointerPhase::Move,
                            &event,
                        ) {
                            enqueue_input(&pipeline.get_value(), ev, false);
                        }
                    }
                    #[cfg(not(target_arch = "wasm32"))]
                    let _ = event;
                }
                on:contextmenu=move |event| {
                    #[cfg(target_arch = "wasm32")]
                    if input_enabled.get_untracked() {
                        event.prevent_default();
                    }
                    #[cfg(not(target_arch = "wasm32"))]
                    let _ = event;
                }
                on:wheel=move |event| {
                    #[cfg(target_arch = "wasm32")]
                    {
                        if !input_enabled.get_untracked() {
                            return;
                        }
                        if let Some(ev) = build_wheel_event(stage_ref, state, &event) {
                            event.prevent_default();
                            enqueue_input(&pipeline.get_value(), ev, false);
                        }
                    }
                    #[cfg(not(target_arch = "wasm32"))]
                    let _ = event;
                }
                on:keydown=move |event| {
                    #[cfg(target_arch = "wasm32")]
                    {
                        if !input_enabled.get_untracked() || !stage_is_focused(stage_ref) {
                            return;
                        }
                        let key = event.key();
                        let shift = event.shift_key();
                        let alt = event.alt_key();
                        let ctrl = event.ctrl_key();
                        let meta = event.meta_key();
                        if is_stage_focus_escape(&key, shift, alt, ctrl, meta) {
                            event.prevent_default();
                            if let Some(stage) = stage_ref.get_untracked() {
                                let _ = stage.blur();
                            }
                            focus_element_by_id(BROWSER_CONTROL_ACTION_ID);
                            return;
                        }
                        if composing.get_value().get() || event.is_composing() || key == "Process" {
                            return;
                        }
                        if is_paste_shortcut(&key, ctrl, meta, alt) {
                            return;
                        }
                        let code = event.code();
                        if key.is_empty()
                            || key.len() > MAX_SCREEN_KEY_BYTES
                            || code.is_empty()
                            || code.len() > MAX_SCREEN_KEY_BYTES
                        {
                            return;
                        }
                        event.prevent_default();
                        let key_code = virtual_key_code(&key);
                        enqueue_input(
                            &pipeline.get_value(),
                            ScreenInputEvent::Key {
                                phase: ScreenKeyPhase::Down,
                                key,
                                code,
                                key_code,
                                modifiers: cdp_modifiers(alt, ctrl, meta, shift),
                            },
                            true,
                        );
                    }
                    #[cfg(not(target_arch = "wasm32"))]
                    let _ = event;
                }
                on:keyup=move |event| {
                    #[cfg(target_arch = "wasm32")]
                    {
                        if !input_enabled.get_untracked() || !stage_is_focused(stage_ref) {
                            return;
                        }
                        let key = event.key();
                        if composing.get_value().get() || event.is_composing() || key == "Process" {
                            return;
                        }
                        let alt = event.alt_key();
                        let ctrl = event.ctrl_key();
                        let meta = event.meta_key();
                        let shift = event.shift_key();
                        if is_stage_focus_escape(&key, shift, alt, ctrl, meta)
                            || is_paste_shortcut(&key, ctrl, meta, alt)
                        {
                            return;
                        }
                        let code = event.code();
                        if key.is_empty()
                            || key.len() > MAX_SCREEN_KEY_BYTES
                            || code.is_empty()
                            || code.len() > MAX_SCREEN_KEY_BYTES
                        {
                            return;
                        }
                        event.prevent_default();
                        let key_code = virtual_key_code(&key);
                        enqueue_input(
                            &pipeline.get_value(),
                            ScreenInputEvent::Key {
                                phase: ScreenKeyPhase::Up,
                                key,
                                code,
                                key_code,
                                modifiers: cdp_modifiers(alt, ctrl, meta, shift),
                            },
                            true,
                        );
                    }
                    #[cfg(not(target_arch = "wasm32"))]
                    let _ = event;
                }
                on:compositionstart=move |_| {
                    #[cfg(target_arch = "wasm32")]
                    composing.get_value().set(true);
                }
                on:compositionend=move |event| {
                    #[cfg(target_arch = "wasm32")]
                    {
                        composing.get_value().set(false);
                        if !input_enabled.get_untracked() || !stage_is_focused(stage_ref) {
                            return;
                        }
                        if let Some(text) = composition_event_text(event.as_ref()) {
                            let chunks = split_screen_text_chunks(&text);
                            for chunk in chunks {
                                enqueue_input(
                                    &pipeline.get_value(),
                                    ScreenInputEvent::Text { text: chunk },
                                    true,
                                );
                            }
                        }
                    }
                    #[cfg(not(target_arch = "wasm32"))]
                    let _ = event;
                }
                on:paste=move |event| {
                    #[cfg(target_arch = "wasm32")]
                    {
                        if !input_enabled.get_untracked() || !stage_is_focused(stage_ref) {
                            return;
                        }
                        event.prevent_default();
                        if let Some(text) = clipboard_event_plain_text(event.as_ref()) {
                            let chunks = split_screen_text_chunks(&text);
                            for chunk in chunks {
                                enqueue_input(
                                    &pipeline.get_value(),
                                    ScreenInputEvent::Text { text: chunk },
                                    true,
                                );
                            }
                        }
                    }
                    #[cfg(not(target_arch = "wasm32"))]
                    let _ = event;
                }
            >
                <For
                    each={move || state.image.get().into_iter().collect::<Vec<_>>()}
                    key=|image| image.identity
                    children=move |image| {
                        let identity = image.identity;
                        view! {
                            <img
                                class="ob-computer-placeholder-art object-contain"
                                src=image.src
                                alt=move || t_string!(i18n, computer.screen).to_owned()
                                draggable="false"
                                on:load=move |_| {
                                    #[cfg(target_arch = "wasm32")]
                                    state.image_completed(identity, false);
                                    #[cfg(not(target_arch = "wasm32"))]
                                    let _ = identity;
                                }
                                on:error=move |_| {
                                    #[cfg(target_arch = "wasm32")]
                                    state.image_completed(identity, true);
                                    #[cfg(not(target_arch = "wasm32"))]
                                    let _ = identity;
                                }
                            />
                        }
                    }
                />
            </div>
            <p class="ob-page-intro" data-screen-frame-caption="">{move || match state.visible_source() {
                Some(source) => match format_source_capture(source.captured_at_ms, i18n.get_locale()) {
                    Some((datetime, label)) => view! {
                        <span>{move || t!(i18n, computer.screen_last_loaded)} " · " {move || t!(i18n, computer.screen_source_capture)} " "
                            <time datetime=datetime data-frame-source-connection=source.identity.connection
                                data-frame-source-sequence=source.identity.sequence data-frame-source-captured-at-ms=source.captured_at_ms>{label}</time>
                        </span>
                    }.into_any(),
                    None => view! { <span>{move || t!(i18n, computer.screen_last_loaded)} " · " {move || t!(i18n, computer.screen_source_time_unavailable)}</span> }.into_any(),
                },
                None => view! { <span>{move || t!(i18n, computer.screen_frame_loading)}</span> }.into_any(),
            }}</p>
        </Show>
        <p class="ob-page-intro" role="status">{move || match state.status.get() {
            ScreenStatus::Waiting => t_string!(i18n, computer.no_target_body).to_owned(),
            ScreenStatus::Connecting => t_string!(i18n, computer.screen_connecting).to_owned(),
            ScreenStatus::Live if input_enabled.get() => {
                t_string!(i18n, computer.browser_screen_interactive).to_owned()
            }
            ScreenStatus::Live => t_string!(i18n, computer.screen_live).to_owned(),
            ScreenStatus::Stalled => t_string!(i18n, computer.screen_stalled).to_owned(),
            ScreenStatus::Disconnected => t_string!(i18n, computer.screen_disconnected).to_owned(),
            ScreenStatus::Invalidated => t_string!(i18n, computer.screen_invalidated).to_owned(),
            ScreenStatus::Unavailable => t_string!(i18n, computer.screen_unavailable).to_owned(),
            ScreenStatus::Failed => t_string!(i18n, computer.screen_failed).to_owned(),
        }}</p>
        <Show when=move || can_retry.get()><Button variant=ButtonVariant::Ghost size=ButtonSize::Small on_activate=move |_| { reload.update(|n| *n = n.saturating_add(1)); }>{move || t!(i18n, common.retry)}</Button></Show>
    }
}

fn format_source_capture(ms: i64, locale: Locale) -> Option<(String, String)> {
    let at = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .ok()
        .filter(|_| ms > 0)?;
    Some((
        at.format(&time::format_description::well_known::Rfc3339)
            .ok()?,
        localized_date_time(at, locale),
    ))
}

fn screen_url(origin: &str) -> Option<String> {
    let mut url = url::Url::parse(origin).ok()?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return None;
    }
    let scheme = if url.scheme() == "https" { "wss" } else { "ws" };
    url.set_scheme(scheme).ok()?;
    url.set_path("/api/screen");
    Some(url.to_string())
}

fn now_epoch_ms() -> i64 {
    #[cfg(target_arch = "wasm32")]
    {
        js_sys::Date::now() as i64
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        0
    }
}

#[cfg(target_arch = "wasm32")]
async fn sleep_ms(ms: i32) {
    let promise = js_sys::Promise::new(&mut |resolve, _| {
        if let Some(window) = web_sys::window() {
            let _ = window.set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, ms);
        }
    });
    let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
}

#[cfg(target_arch = "wasm32")]
fn focus_element_by_id(id: &str) {
    use wasm_bindgen::JsCast as _;
    if let Some(element) = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.get_element_by_id(id))
        .and_then(|e| e.dyn_into::<web_sys::HtmlElement>().ok())
    {
        let _ = element.focus();
    }
}

#[cfg(target_arch = "wasm32")]
fn stage_is_focused(stage_ref: NodeRef<html::Div>) -> bool {
    let Some(stage) = stage_ref.get_untracked() else {
        return false;
    };
    let Some(active) = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.active_element())
    else {
        return false;
    };
    let stage_node: &web_sys::Node = stage.as_ref();
    let active_node: &web_sys::Node = active.as_ref();
    stage_node.is_same_node(Some(active_node)) || stage_node.contains(Some(active_node))
}

#[cfg(target_arch = "wasm32")]
fn loaded_stage_geometry(
    stage_ref: NodeRef<html::Div>,
    state: ViewerState,
) -> Option<(u64, u32, u32, web_sys::DomRect)> {
    use wasm_bindgen::JsCast as _;
    let loaded = state.visible_source_untracked()?;
    let stage = stage_ref.get_untracked()?;
    let img = stage
        .query_selector("img")
        .ok()
        .flatten()?
        .dyn_into::<web_sys::HtmlImageElement>()
        .ok()?;
    let decoded_width = img.natural_width();
    let decoded_height = img.natural_height();
    if !(MIN_SCREEN_DECODED_AXIS..=MAX_SCREEN_DECODED_AXIS).contains(&decoded_width)
        || !(MIN_SCREEN_DECODED_AXIS..=MAX_SCREEN_DECODED_AXIS).contains(&decoded_height)
    {
        return None;
    }
    let rect = img.get_bounding_client_rect();
    Some((
        loaded.identity.sequence,
        decoded_width,
        decoded_height,
        rect,
    ))
}

#[cfg(target_arch = "wasm32")]
fn mouse_button_for_phase(
    phase: ScreenPointerPhase,
    button: i16,
    buttons: u16,
) -> Option<ScreenPointerButton> {
    match phase {
        ScreenPointerPhase::Move => Some(if buttons & 4 != 0 {
            ScreenPointerButton::Middle
        } else if buttons & 2 != 0 {
            ScreenPointerButton::Right
        } else {
            ScreenPointerButton::Left
        }),
        ScreenPointerPhase::Down | ScreenPointerPhase::Up => match button {
            0 => Some(ScreenPointerButton::Left),
            1 => Some(ScreenPointerButton::Middle),
            2 => Some(ScreenPointerButton::Right),
            _ => None,
        },
    }
}

#[cfg(target_arch = "wasm32")]
fn mouse_click_count(phase: ScreenPointerPhase, event: &wasm_bindgen::JsValue) -> u8 {
    if phase == ScreenPointerPhase::Move {
        return MIN_SCREEN_POINTER_CLICK_COUNT;
    }
    let raw = js_sys::Reflect::get(event, &wasm_bindgen::JsValue::from_str("detail"))
        .ok()
        .and_then(|v| v.as_f64())
        .unwrap_or(1.0);
    let clamped = (raw.round() as i64).clamp(
        i64::from(MIN_SCREEN_POINTER_CLICK_COUNT),
        i64::from(MAX_SCREEN_POINTER_CLICK_COUNT),
    );
    clamped as u8
}

#[cfg(target_arch = "wasm32")]
fn build_pointer_event(
    stage_ref: NodeRef<html::Div>,
    state: ViewerState,
    phase: ScreenPointerPhase,
    event: &web_sys::MouseEvent,
) -> Option<ScreenInputEvent> {
    let button = mouse_button_for_phase(phase, event.button(), event.buttons())?;
    let (frame_sequence, decoded_width, decoded_height, rect) =
        loaded_stage_geometry(stage_ref, state)?;
    let client_x = f64::from(event.client_x());
    let client_y = f64::from(event.client_y());
    if !contain_hit_test(
        client_x,
        client_y,
        rect.left(),
        rect.top(),
        rect.width(),
        rect.height(),
        decoded_width,
        decoded_height,
    ) {
        return None;
    }
    Some(ScreenInputEvent::Pointer {
        phase,
        x: FiniteF64::new(client_x)?,
        y: FiniteF64::new(client_y)?,
        button,
        click_count: mouse_click_count(phase, event.as_ref()),
        modifiers: cdp_modifiers(
            event.alt_key(),
            event.ctrl_key(),
            event.meta_key(),
            event.shift_key(),
        ),
        frame_sequence,
        decoded_width,
        decoded_height,
        canvas_left: FiniteF64::new(rect.left())?,
        canvas_top: FiniteF64::new(rect.top())?,
        canvas_width: FiniteF64::new(rect.width())?,
        canvas_height: FiniteF64::new(rect.height())?,
    })
}

#[cfg(target_arch = "wasm32")]
fn build_wheel_event(
    stage_ref: NodeRef<html::Div>,
    state: ViewerState,
    event: &web_sys::WheelEvent,
) -> Option<ScreenInputEvent> {
    let (frame_sequence, decoded_width, decoded_height, rect) =
        loaded_stage_geometry(stage_ref, state)?;
    let client_x = f64::from(event.client_x());
    let client_y = f64::from(event.client_y());
    if !contain_hit_test(
        client_x,
        client_y,
        rect.left(),
        rect.top(),
        rect.width(),
        rect.height(),
        decoded_width,
        decoded_height,
    ) {
        return None;
    }
    Some(ScreenInputEvent::Wheel {
        x: FiniteF64::new(client_x)?,
        y: FiniteF64::new(client_y)?,
        delta_x: FiniteF64::new(event.delta_x())?,
        delta_y: FiniteF64::new(event.delta_y())?,
        modifiers: cdp_modifiers(
            event.alt_key(),
            event.ctrl_key(),
            event.meta_key(),
            event.shift_key(),
        ),
        frame_sequence,
        decoded_width,
        decoded_height,
        canvas_left: FiniteF64::new(rect.left())?,
        canvas_top: FiniteF64::new(rect.top())?,
        canvas_width: FiniteF64::new(rect.width())?,
        canvas_height: FiniteF64::new(rect.height())?,
    })
}

#[cfg(target_arch = "wasm32")]
fn composition_event_text(event: &wasm_bindgen::JsValue) -> Option<String> {
    js_sys::Reflect::get(event, &wasm_bindgen::JsValue::from_str("data"))
        .ok()
        .and_then(|v| v.as_string())
        .filter(|s| !s.is_empty())
}

#[cfg(target_arch = "wasm32")]
fn clipboard_event_plain_text(event: &wasm_bindgen::JsValue) -> Option<String> {
    use wasm_bindgen::JsCast as _;
    let data =
        js_sys::Reflect::get(event, &wasm_bindgen::JsValue::from_str("clipboardData")).ok()?;
    let get_data = js_sys::Reflect::get(&data, &wasm_bindgen::JsValue::from_str("getData"))
        .ok()?
        .dyn_into::<js_sys::Function>()
        .ok()?;
    get_data
        .call1(&data, &wasm_bindgen::JsValue::from_str("text/plain"))
        .ok()
        .and_then(|v| v.as_string())
        .filter(|s| !s.is_empty())
}

#[cfg(target_arch = "wasm32")]
struct ScreenInputPipeline {
    queue: ScreenInputQueue,
    in_flight: bool,
    flush_scheduled: bool,
    active_target: Option<ScreenSessionTarget>,
    expires_at_ms: Option<i64>,
    epoch: u64,
    on_error: Option<UnsyncCallback<ApiError>>,
    on_lease_expired: Option<UnsyncCallback<()>>,
}

#[cfg(target_arch = "wasm32")]
impl ScreenInputPipeline {
    fn new(
        on_error: Option<UnsyncCallback<ApiError>>,
        on_lease_expired: Option<UnsyncCallback<()>>,
    ) -> Self {
        Self {
            queue: ScreenInputQueue::default(),
            in_flight: false,
            flush_scheduled: false,
            active_target: None,
            expires_at_ms: None,
            epoch: 0,
            on_error,
            on_lease_expired,
        }
    }

    fn reset(&mut self, next_target: Option<ScreenSessionTarget>, expires_at_ms: Option<i64>) {
        self.epoch = self.epoch.wrapping_add(1);
        self.queue.clear();
        self.in_flight = false;
        self.flush_scheduled = false;
        self.active_target = next_target;
        self.expires_at_ms = expires_at_ms;
    }

    fn clear_queue_only(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        self.queue.clear();
        self.in_flight = false;
        self.flush_scheduled = false;
    }
}

#[cfg(target_arch = "wasm32")]
fn enqueue_input(
    pipeline: &std::rc::Rc<std::cell::RefCell<ScreenInputPipeline>>,
    event: ScreenInputEvent,
    immediate: bool,
) {
    let expired_cb = {
        let mut guard = pipeline.borrow_mut();
        if guard.active_target.is_none() {
            return;
        }
        if guard.expires_at_ms.is_some_and(|exp| now_epoch_ms() >= exp) {
            guard.reset(None, None);
            guard.on_lease_expired
        } else {
            None
        }
    };
    if let Some(cb) = expired_cb {
        cb.run(());
        return;
    }
    let should_flush_now;
    let should_schedule_window;
    {
        let mut guard = pipeline.borrow_mut();
        if guard.active_target.is_none() {
            return;
        }
        guard.queue.push(event);
        if guard.in_flight {
            return;
        }
        if immediate {
            guard.flush_scheduled = false;
            should_flush_now = true;
            should_schedule_window = false;
        } else if !guard.flush_scheduled {
            guard.flush_scheduled = true;
            should_flush_now = false;
            should_schedule_window = true;
        } else {
            return;
        }
    }
    if should_flush_now {
        flush_input_pipeline(pipeline.clone());
    } else if should_schedule_window {
        let pipe = pipeline.clone();
        let expected_epoch = pipe.borrow().epoch;
        leptos::task::spawn_local_scoped_with_cancellation(async move {
            sleep_ms(INPUT_COALESCE_WINDOW_MS).await;
            let ready = {
                let mut guard = pipe.borrow_mut();
                if guard.epoch != expected_epoch {
                    false
                } else {
                    guard.flush_scheduled = false;
                    !guard.in_flight && !guard.queue.is_empty()
                }
            };
            if ready {
                flush_input_pipeline(pipe);
            }
        });
    }
}

#[cfg(target_arch = "wasm32")]
fn flush_input_pipeline(pipeline: std::rc::Rc<std::cell::RefCell<ScreenInputPipeline>>) {
    let (batch, expected_epoch) = {
        let mut guard = pipeline.borrow_mut();
        if guard.in_flight {
            return;
        }
        let Some(target) = guard.active_target.clone() else {
            guard.queue.clear();
            return;
        };
        let Some(batch) = guard.queue.take_batch(&target) else {
            return;
        };
        guard.in_flight = true;
        (batch, guard.epoch)
    };
    leptos::task::spawn_local_scoped_with_cancellation(async move {
        let result = crate::api::screen_control::send_screen_input(&batch).await;
        let (error_cb, err_to_report, flush_next) = {
            let mut guard = pipeline.borrow_mut();
            if guard.epoch != expected_epoch {
                return;
            }
            guard.in_flight = false;
            match result {
                Ok(receipt) if receipt.accepted => (None, None, !guard.queue.is_empty()),
                Ok(_) => {
                    guard.queue.clear();
                    guard.active_target = None;
                    (guard.on_error, Some(ApiError::Conflict), false)
                }
                Err(error) => {
                    guard.queue.clear();
                    guard.active_target = None;
                    (guard.on_error, Some(error), false)
                }
            }
        };
        if let (Some(cb), Some(error)) = (error_cb, err_to_report) {
            cb.run(error);
        } else if flush_next {
            flush_input_pipeline(pipeline);
        }
    });
}

#[cfg(target_arch = "wasm32")]
struct WindowLeaseLifecycleListener {
    window: web_sys::Window,
    document: web_sys::Document,
    blur_cb: wasm_bindgen::closure::Closure<dyn FnMut(web_sys::Event)>,
    focus_cb: wasm_bindgen::closure::Closure<dyn FnMut(web_sys::Event)>,
    visibility_cb: wasm_bindgen::closure::Closure<dyn FnMut(web_sys::Event)>,
}

#[cfg(target_arch = "wasm32")]
impl WindowLeaseLifecycleListener {
    fn new(
        visible: RwSignal<bool>,
        on_blur_or_hide: UnsyncCallback<()>,
        on_refocus: UnsyncCallback<()>,
    ) -> Option<Self> {
        use wasm_bindgen::JsCast as _;
        let window = web_sys::window()?;
        let document = window.document()?;
        visible.set(document.visibility_state() == web_sys::VisibilityState::Visible);

        let blur_cb = wasm_bindgen::closure::Closure::wrap(Box::new(move |_: web_sys::Event| {
            on_blur_or_hide.run(());
        }) as Box<dyn FnMut(_)>);
        window
            .add_event_listener_with_callback("blur", blur_cb.as_ref().unchecked_ref())
            .ok()?;

        let focus_cb = wasm_bindgen::closure::Closure::wrap(Box::new(move |_: web_sys::Event| {
            on_refocus.run(());
        }) as Box<dyn FnMut(_)>);
        window
            .add_event_listener_with_callback("focus", focus_cb.as_ref().unchecked_ref())
            .ok()?;

        let observed = document.clone();
        let visibility_cb =
            wasm_bindgen::closure::Closure::wrap(Box::new(move |_: web_sys::Event| {
                let is_visible = observed.visibility_state() == web_sys::VisibilityState::Visible;
                visible.set(is_visible);
                if is_visible {
                    on_refocus.run(());
                } else {
                    on_blur_or_hide.run(());
                }
            }) as Box<dyn FnMut(_)>);
        document
            .add_event_listener_with_callback(
                "visibilitychange",
                visibility_cb.as_ref().unchecked_ref(),
            )
            .ok()?;

        Some(Self {
            window,
            document,
            blur_cb,
            focus_cb,
            visibility_cb,
        })
    }
}

#[cfg(target_arch = "wasm32")]
impl Drop for WindowLeaseLifecycleListener {
    fn drop(&mut self) {
        use wasm_bindgen::JsCast as _;
        let _ = self
            .window
            .remove_event_listener_with_callback("blur", self.blur_cb.as_ref().unchecked_ref());
        let _ = self
            .window
            .remove_event_listener_with_callback("focus", self.focus_cb.as_ref().unchecked_ref());
        let _ = self.document.remove_event_listener_with_callback(
            "visibilitychange",
            self.visibility_cb.as_ref().unchecked_ref(),
        );
    }
}

fn install_viewer(
    target: Signal<Option<ScreenSessionTarget>>,
    active: Signal<bool>,
    reload: RwSignal<u64>,
    state: ViewerState,
    on_disconnect: Option<UnsyncCallback<()>>,
) {
    #[cfg(target_arch = "wasm32")]
    {
        let visible = RwSignal::new(true);
        let visibility = StoredValue::new_local(VisibilityListener::new(visible));
        on_cleanup(move || {
            visibility.update_value(|value| {
                value.take();
            })
        });
        Effect::new(move |_| {
            reload.track();
            let selected = target.get();
            let enabled = active.get() && visible.get();
            let Some(connection_id) = state.connection.get_untracked().checked_add(1) else {
                state.clear(ScreenStatus::Failed);
                return;
            };
            state.connection.set(connection_id);
            state.clear(ScreenStatus::Waiting);
            if !enabled {
                return;
            }
            let Some(selected) = selected else {
                return;
            };
            let connection = StoredValue::new_local(None::<ScreenConnection>);
            on_cleanup(move || {
                connection.update_value(|value| {
                    value.take();
                });
                state.renderer.update_value(|renderer| {
                    if renderer
                        .as_ref()
                        .is_some_and(|renderer| renderer.connection == connection_id)
                    {
                        renderer.take();
                    }
                });
            });
            state.status.set(ScreenStatus::Connecting);
            state.generation.set(selected.computer_generation.get());
            leptos::task::spawn_local_scoped_with_cancellation(async move {
                match connect_screen(selected, state, connection_id, on_disconnect).await {
                    Ok(socket) => {
                        let renderer = socket.renderer.clone();
                        state.renderer.set_value(Some(renderer.clone()));
                        connection.set_value(Some(socket));
                        loop {
                            sleep_ms(250).await;
                            if !renderer.is_current() {
                                connection.update_value(|value| {
                                    value.take();
                                });
                                break;
                            }
                            if renderer.progress_timed_out() {
                                renderer.close(Some(ScreenStatus::Stalled));
                                connection.update_value(|value| {
                                    value.take();
                                });
                                if let Some(cb) = on_disconnect {
                                    cb.run(());
                                }
                                break;
                            }
                        }
                    }
                    Err(status) => {
                        if state.connection.try_get_untracked() == Some(connection_id) {
                            state.clear(status);
                            if let Some(cb) = on_disconnect {
                                cb.run(());
                            }
                        }
                    }
                }
            });
        });
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (target, active, reload, on_disconnect);
        state.clear(ScreenStatus::Unavailable);
    }
}

#[cfg(target_arch = "wasm32")]
struct VisibilityListener {
    document: web_sys::Document,
    callback: wasm_bindgen::closure::Closure<dyn FnMut(web_sys::Event)>,
}
#[cfg(target_arch = "wasm32")]
impl VisibilityListener {
    fn new(visible: RwSignal<bool>) -> Option<Self> {
        use wasm_bindgen::JsCast as _;
        let document = web_sys::window()?.document()?;
        visible.set(document.visibility_state() == web_sys::VisibilityState::Visible);
        let observed = document.clone();
        let callback = wasm_bindgen::closure::Closure::wrap(Box::new(move |_: web_sys::Event| {
            visible.set(observed.visibility_state() == web_sys::VisibilityState::Visible);
        }) as Box<dyn FnMut(_)>);
        document
            .add_event_listener_with_callback("visibilitychange", callback.as_ref().unchecked_ref())
            .ok()?;
        Some(Self { document, callback })
    }
}
#[cfg(target_arch = "wasm32")]
impl Drop for VisibilityListener {
    fn drop(&mut self) {
        use wasm_bindgen::JsCast as _;
        _ = self.document.remove_event_listener_with_callback(
            "visibilitychange",
            self.callback.as_ref().unchecked_ref(),
        );
    }
}

#[cfg(target_arch = "wasm32")]
struct ObjectUrls {
    current: Option<String>,
}
#[cfg(target_arch = "wasm32")]
impl ObjectUrls {
    fn replace(&mut self, next: Option<String>) {
        if let Some(old) = self.current.take() {
            _ = web_sys::Url::revoke_object_url(&old);
        }
        self.current = next;
    }
}
#[cfg(target_arch = "wasm32")]
impl Drop for ObjectUrls {
    fn drop(&mut self) {
        self.replace(None);
    }
}

#[cfg(target_arch = "wasm32")]
struct ImageRenderer {
    state: ViewerState,
    connection: u64,
    socket: web_sys::WebSocket,
    frames: std::cell::RefCell<super::latest_frame::LatestFrame<ScreenImagePayload>>,
    urls: std::cell::RefCell<ObjectUrls>,
    connected_at_ms: f64,
    closed: std::cell::Cell<bool>,
}
#[cfg(target_arch = "wasm32")]
impl ImageRenderer {
    fn is_current(&self) -> bool {
        !self.closed.get() && self.state.connection.try_get_untracked() == Some(self.connection)
    }

    fn owns_image(&self, identity: ImageIdentity) -> bool {
        identity.connection == self.connection
            && image_callback_matches(
                self.state.connection.try_get_untracked(),
                self.closed.get(),
                self.state
                    .image
                    .try_get_untracked()
                    .flatten()
                    .map(|image| image.identity),
                identity,
            )
    }

    fn last_received_sequence(&self) -> u64 {
        self.frames
            .borrow()
            .received()
            .map_or(0, |frame| frame.sequence)
    }

    fn receive(&self, sequence: u64, captured_at_ms: i64, jpeg: &[u8]) {
        if !self.is_current() {
            return;
        }
        let now = monotonic_ms();
        let accepted = self.frames.borrow_mut().receive(
            sequence,
            now,
            ScreenImagePayload {
                jpeg: jpeg.to_vec(),
                captured_at_ms,
            },
        );
        let Ok(next) = accepted else {
            self.close(Some(ScreenStatus::Failed));
            return;
        };
        self.state.received_sequence.set(sequence);
        self.state.received_at_ms.set(now);
        if let Some(frame) = next {
            self.start_image(frame);
        }
    }

    fn start_image(&self, frame: super::latest_frame::Frame<ScreenImagePayload>) {
        if !self.is_current() {
            return;
        }
        let data = js_sys::Uint8Array::from(frame.payload.jpeg.as_slice());
        let parts = js_sys::Array::new();
        parts.push(&data);
        let options = web_sys::BlobPropertyBag::new();
        options.set_type("image/jpeg");
        let url = web_sys::Blob::new_with_u8_array_sequence_and_options(&parts, &options)
            .and_then(|blob| web_sys::Url::create_object_url_with_blob(&blob));
        let Ok(src) = url else {
            self.close(Some(ScreenStatus::Failed));
            return;
        };
        self.urls.borrow_mut().replace(Some(src.clone()));
        self.state.image.set(Some(ViewerImage {
            identity: ImageIdentity {
                connection: self.connection,
                sequence: frame.received.sequence,
            },
            src,
            captured_at_ms: frame.payload.captured_at_ms,
        }));
    }

    fn image_loaded(&self, identity: ImageIdentity) {
        let Some(source) =
            self.state
                .source_for_completion(self.connection, self.closed.get(), identity)
        else {
            return;
        };
        let completed = self
            .frames
            .borrow_mut()
            .complete(identity.sequence, monotonic_ms());
        let Some(completed) = completed else {
            return;
        };
        if !self.state.confirm_loaded(source, completed.displayed) {
            return;
        }
        if let Some(next) = completed.next {
            self.start_image(next);
        }
    }

    fn image_failed(&self, identity: ImageIdentity) {
        if self.owns_image(identity) {
            self.close(Some(ScreenStatus::Failed));
        }
    }

    fn progress_timed_out(&self) -> bool {
        self.frames
            .borrow()
            .progress_timed_out(self.connected_at_ms, monotonic_ms())
    }

    fn close(&self, status: Option<ScreenStatus>) {
        if self.closed.replace(true) {
            return;
        }
        self.frames.borrow_mut().close();
        self.urls.borrow_mut().replace(None);
        self.state.clear_connection(self.connection, status);
        _ = self.socket.close();
    }
}

#[cfg(target_arch = "wasm32")]
struct ScreenConnection {
    socket: web_sys::WebSocket,
    _message: wasm_bindgen::closure::Closure<dyn FnMut(web_sys::MessageEvent)>,
    _close: wasm_bindgen::closure::Closure<dyn FnMut(web_sys::CloseEvent)>,
    _error: wasm_bindgen::closure::Closure<dyn FnMut(web_sys::Event)>,
    renderer: std::rc::Rc<ImageRenderer>,
}
#[cfg(target_arch = "wasm32")]
impl Drop for ScreenConnection {
    fn drop(&mut self) {
        self.socket.set_onmessage(None);
        self.socket.set_onclose(None);
        self.socket.set_onerror(None);
        self.renderer.close(None);
    }
}

#[cfg(target_arch = "wasm32")]
async fn connect_screen(
    target: ScreenSessionTarget,
    state: ViewerState,
    connection: u64,
    on_disconnect: Option<UnsyncCallback<()>>,
) -> Result<ScreenConnection, ScreenStatus> {
    use std::{
        cell::{Cell, RefCell},
        rc::Rc,
    };
    use wasm_bindgen::{JsCast as _, closure::Closure};

    let is_tauri = crate::api::desktop_transport::is_tauri_host();
    let origin = web_sys::window()
        .ok_or(ScreenStatus::Unavailable)?
        .location()
        .origin()
        .map_err(|_| ScreenStatus::Unavailable)?;
    if !is_tauri && screen_url(&origin).is_none() {
        return Err(ScreenStatus::Unavailable);
    }
    let response = crate::api::request::Request::send(
        crate::api::request::Request::post("/api/screen/sessions")
            .json(&target)
            .map_err(|_| ScreenStatus::Failed)?,
    )
    .await
    .map_err(|_| ScreenStatus::Failed)?;
    if response.status() != 200 {
        return Err(match response.status() {
            401 | 403 | 404 => ScreenStatus::Invalidated,
            503 => ScreenStatus::Unavailable,
            _ => ScreenStatus::Failed,
        });
    }
    let ticket = crate::api::request::Request::decode::<
        openmybot_contracts::screen::ScreenSessionTicket,
    >(&response)
    .await
    .map_err(|_| ScreenStatus::Failed)?;
    if state.connection.try_get_untracked() != Some(connection) {
        return Err(ScreenStatus::Invalidated);
    }
    let url =
        resolve_screen_ws_url(is_tauri, &origin, ticket.ws_url()).ok_or(ScreenStatus::Failed)?;
    let Some(token) = ticket.ticket_protocol().strip_prefix("obot_screen_") else {
        return Err(ScreenStatus::Failed);
    };
    if ticket.base_protocol() != "openbot.screen.v1"
        || token.len() != 32
        || !token.bytes().all(|b| b.is_ascii_hexdigit())
        || (ticket.expires_at_ms() as f64) <= js_sys::Date::now()
    {
        return Err(ScreenStatus::Invalidated);
    }
    let protocols = js_sys::Array::new();
    protocols.push(&ticket.base_protocol().into());
    protocols.push(&ticket.ticket_protocol().into());
    let socket = web_sys::WebSocket::new_with_str_sequence(&url, &protocols)
        .map_err(|_| ScreenStatus::Failed)?;
    drop(ticket); // never retained in renderer signals, URL, logs, or retry state
    socket.set_binary_type(web_sys::BinaryType::Arraybuffer);
    let renderer = Rc::new(ImageRenderer {
        state,
        connection,
        socket: socket.clone(),
        frames: RefCell::new(super::latest_frame::LatestFrame::default()),
        urls: RefCell::new(ObjectUrls { current: None }),
        connected_at_ms: monotonic_ms(),
        closed: Cell::new(false),
    });
    let message_renderer = renderer.clone();
    let generation = target.computer_generation.get();
    let message = Closure::wrap(Box::new(move |event: web_sys::MessageEvent| {
        if !message_renderer.is_current() {
            return;
        }
        let reject = || {
            message_renderer.close(Some(ScreenStatus::Failed));
            if let Some(cb) = on_disconnect {
                cb.run(());
            }
        };
        if message_renderer.socket.protocol() != "openbot.screen.v1" {
            reject();
            return;
        }
        let Ok(buffer) = event.data().dyn_into::<js_sys::ArrayBuffer>() else {
            reject();
            return;
        };
        if buffer.byte_length() as usize > openmybot_contracts::engine::MAX_ENGINE_IMAGE_BYTES + 68
        {
            reject();
            return;
        }
        let bytes = js_sys::Uint8Array::new(&buffer).to_vec();
        let Ok(frame) = super::frame::decode_frame(
            &bytes,
            generation,
            message_renderer.last_received_sequence(),
        ) else {
            reject();
            return;
        };
        message_renderer.receive(frame.sequence, frame.captured_at_ms, frame.jpeg);
    }) as Box<dyn FnMut(_)>);
    socket.set_onmessage(Some(message.as_ref().unchecked_ref()));
    let close_renderer = renderer.clone();
    let close = Closure::wrap(Box::new(move |event: web_sys::CloseEvent| {
        close_renderer.close(Some(if event.code() == 1008 {
            ScreenStatus::Invalidated
        } else {
            ScreenStatus::Disconnected
        }));
        if let Some(cb) = on_disconnect {
            cb.run(());
        }
    }) as Box<dyn FnMut(_)>);
    socket.set_onclose(Some(close.as_ref().unchecked_ref()));
    let error_renderer = renderer.clone();
    let error = Closure::wrap(Box::new(move |_: web_sys::Event| {
        error_renderer.close(Some(ScreenStatus::Failed));
        if let Some(cb) = on_disconnect {
            cb.run(());
        }
    }) as Box<dyn FnMut(_)>);
    socket.set_onerror(Some(error.as_ref().unchecked_ref()));
    Ok(ScreenConnection {
        socket,
        _message: message,
        _close: close,
        _error: error,
        renderer,
    })
}

#[cfg(target_arch = "wasm32")]
fn monotonic_ms() -> f64 {
    web_sys::window()
        .and_then(|w| w.performance())
        .map_or_else(js_sys::Date::now, |p| p.now())
}

#[cfg(test)]
mod tests {
    use openmybot_contracts::ids::{ComputerGeneration, ComputerId, TabId};

    use super::super::latest_frame::{Frame, LatestFrame};
    use super::*;

    fn sample_target(generation: u64) -> ScreenSessionTarget {
        ScreenSessionTarget {
            computer_id: ComputerId::new("comp-1"),
            computer_generation: ComputerGeneration::new(generation),
            tab_id: TabId::new("tab-1"),
        }
    }

    fn payload(captured_at_ms: i64) -> ScreenImagePayload {
        ScreenImagePayload {
            jpeg: vec![1, 2, 3],
            captured_at_ms,
        }
    }

    fn install_image(
        state: ViewerState,
        connection: u64,
        frame: Frame<ScreenImagePayload>,
    ) -> ImageIdentity {
        let identity = ImageIdentity {
            connection,
            sequence: frame.received.sequence,
        };
        state.image.set(Some(ViewerImage {
            identity,
            src: format!("fixture-{}-{}", connection, identity.sequence),
            captured_at_ms: frame.payload.captured_at_ms,
        }));
        identity
    }

    #[test]
    fn source_time_waits_for_exact_final_pending_image_load() {
        Owner::new().with(|| {
            let state = ViewerState::new();
            state.connection.set(1);
            let mut frames = LatestFrame::default();
            let first = frames.receive(1, 10.0, payload(1_000)).unwrap().unwrap();
            let first = install_image(state, 1, first);
            assert_eq!(state.visible_source(), None);
            assert!(frames.receive(2, 20.0, payload(2_000)).unwrap().is_none());
            assert!(frames.receive(3, 25.0, payload(3_000)).unwrap().is_none());
            let final_identity = ImageIdentity {
                connection: 1,
                sequence: 3,
            };
            assert_eq!(state.source_for_completion(1, false, final_identity), None);
            assert!(frames.complete(3, 26.0).is_none());

            let first_source = state.source_for_completion(1, false, first).unwrap();
            let completed = frames.complete(1, 30.0).unwrap();
            assert!(state.confirm_loaded(first_source, completed.displayed));
            assert_eq!(state.visible_source().unwrap().captured_at_ms, 1_000);
            let next = completed.next.unwrap();
            assert_eq!(next.received.sequence, 3);
            assert_eq!(next.payload.captured_at_ms, 3_000);
            let final_image = install_image(state, 1, next);
            // The preceding loaded receipt remains A, while the actual DOM image is now C.
            assert_eq!(state.sequence.get_untracked(), 1);
            assert_eq!(state.loaded_source.get_untracked(), Some(first_source));
            assert_eq!(state.visible_source(), None);
            assert_eq!(state.source_for_completion(1, false, first), None);
            assert!(!state.confirm_loaded(first_source, completed.displayed));
            assert!(frames.complete(1, 31.0).is_none());

            // No further receive is needed to load and confirm the final pending image.
            let final_source = state.source_for_completion(1, false, final_image).unwrap();
            let completed = frames.complete(3, 40.0).unwrap();
            assert!(completed.next.is_none());
            assert!(state.confirm_loaded(final_source, completed.displayed));
            assert_eq!(
                state.visible_source(),
                Some(LoadedSourceFrame {
                    identity: final_identity,
                    captured_at_ms: 3_000,
                })
            );
            assert_eq!(state.displayed_at_ms.get_untracked(), 40.0);
        });
    }

    #[test]
    fn cleared_source_time_cannot_return_from_old_connection_with_same_sequence() {
        Owner::new().with(|| {
            let state = ViewerState::new();
            state.connection.set(1);
            let mut old_frames = LatestFrame::default();
            let old_frame = old_frames
                .receive(7, 10.0, payload(1_000))
                .unwrap()
                .unwrap();
            let old_image = install_image(state, 1, old_frame);
            let old_source = state.source_for_completion(1, false, old_image).unwrap();
            let old_completed = old_frames.complete(7, 20.0).unwrap();
            assert!(state.confirm_loaded(old_source, old_completed.displayed));
            assert_eq!(state.visible_source(), Some(old_source));

            // A target change increments the connection before clearing the old projection.
            state.connection.set(2);
            state.clear(ScreenStatus::Waiting);
            old_frames.close();
            assert_eq!(state.loaded_source.get_untracked(), None);
            assert!(state.image.get_untracked().is_none());
            assert_eq!(state.visible_source(), None);
            assert!(old_frames.complete(7, 30.0).is_none());
            assert!(old_frames.receive(8, 30.0, payload(1_500)).is_err());

            let mut new_frames = LatestFrame::default();
            let new_frame = new_frames
                .receive(7, 40.0, payload(2_000))
                .unwrap()
                .unwrap();
            let new_image = install_image(state, 2, new_frame);
            assert_eq!(state.source_for_completion(1, false, old_image), None);
            assert_eq!(state.source_for_completion(2, true, new_image), None);
            assert!(!state.confirm_loaded(old_source, old_completed.displayed));
            assert_eq!(state.visible_source(), None);
            let new_source = state.source_for_completion(2, false, new_image).unwrap();
            let new_completed = new_frames.complete(7, 50.0).unwrap();
            assert!(state.confirm_loaded(new_source, new_completed.displayed));
            assert_eq!(state.visible_source().unwrap().captured_at_ms, 2_000);
            assert!(!state.confirm_loaded(old_source, old_completed.displayed));
            assert!(!state.clear_connection(1, Some(ScreenStatus::Disconnected)));
            assert_eq!(state.visible_source(), Some(new_source));

            assert!(state.clear_connection(2, Some(ScreenStatus::Disconnected)));
            assert_eq!(state.loaded_source.get_untracked(), None);
            assert!(state.image.get_untracked().is_none());
            assert_eq!(state.visible_source(), None);
            assert_eq!(state.source_for_completion(2, false, new_image), None);
        });
    }

    #[test]
    fn image_callbacks_are_bound_to_connection_and_exact_image() {
        let old = ImageIdentity {
            connection: 1,
            sequence: 7,
        };
        let next = ImageIdentity {
            connection: 2,
            sequence: 7,
        };
        let newer = ImageIdentity {
            connection: 2,
            sequence: 8,
        };
        assert!(image_callback_matches(Some(2), false, Some(next), next));
        assert!(!image_callback_matches(Some(2), false, Some(next), old));
        assert!(!image_callback_matches(Some(2), false, Some(newer), next));
        assert!(!image_callback_matches(Some(2), true, Some(next), next));
        assert!(!image_callback_matches(Some(2), false, None, next));
        assert!(!image_callback_matches(None, false, Some(next), next));
    }

    #[test]
    fn screen_connection_url_never_contains_a_ticket_or_query() {
        assert_eq!(
            screen_url("https://example.test"),
            Some("wss://example.test/api/screen".into())
        );
        assert_eq!(
            screen_url("http://127.0.0.1:39027"),
            Some("ws://127.0.0.1:39027/api/screen".into())
        );
        for origin in [
            "https://user@example.test",
            "https://example.test/?ticket=secret",
            "https://example.test/#fragment",
            "file:///private/path",
            "https://example.test/path",
        ] {
            assert!(screen_url(origin).is_none());
        }
    }

    #[test]
    fn resolve_screen_ws_url_enforces_desktop_loopback_and_web_absence() {
        // Desktop requires exact ws://127.0.0.1:<port>/api/screen and never uses wrokbot:// origin.
        assert_eq!(
            resolve_screen_ws_url(
                true,
                "wrokbot://localhost",
                Some("ws://127.0.0.1:45123/api/screen")
            ),
            Some("ws://127.0.0.1:45123/api/screen".to_owned())
        );
        for bad in [
            None,
            Some("wss://127.0.0.1:45123/api/screen"),
            Some("ws://localhost:45123/api/screen"),
            Some("ws://127.0.0.2:45123/api/screen"),
            Some("ws://[::1]:45123/api/screen"),
            Some("ws://127.0.0.1/api/screen"),
            Some("ws://127.0.0.1:0/api/screen"),
            Some("ws://127.0.0.1:45123/api/screen/extra"),
            Some("ws://127.0.0.1:45123/api/screen?token=1"),
            Some("ws://127.0.0.1:45123/api/screen#frag"),
            Some("ws://user@127.0.0.1:45123/api/screen"),
            Some("ws://user:pass@127.0.0.1:45123/api/screen"),
            Some("wrokbot://localhost/api/screen"),
        ] {
            assert_eq!(
                resolve_screen_ws_url(true, "wrokbot://localhost", bad),
                None,
                "desktop must reject {bad:?}"
            );
        }

        // Web/Server requires wsUrl == None and derives same-origin ws(s).
        assert_eq!(
            resolve_screen_ws_url(false, "https://app.example.test", None),
            Some("wss://app.example.test/api/screen".to_owned())
        );
        assert_eq!(
            resolve_screen_ws_url(
                false,
                "https://app.example.test",
                Some("ws://127.0.0.1:45123/api/screen")
            ),
            None
        );
    }

    #[test]
    fn browser_surface_policy_gates_desktop_on_browser_control_and_preserves_web() {
        assert_eq!(
            browser_surface_policy(false, RuntimeCapabilitiesStatus::Failed, None),
            BrowserSurfacePolicy::WebReadOnly
        );
        assert_eq!(
            browser_surface_policy(true, RuntimeCapabilitiesStatus::Loading, None),
            BrowserSurfacePolicy::Loading
        );
        assert_eq!(
            browser_surface_policy(true, RuntimeCapabilitiesStatus::Failed, None),
            BrowserSurfacePolicy::LoadFailed
        );
        let ready = RuntimeCapabilityEntry::try_new(
            RuntimeCapabilityId::BrowserControl,
            RuntimeCapabilityState::Ready,
            RuntimeCapabilityReasonCode::CurrentChecksAvailable,
        )
        .unwrap();
        assert_eq!(
            browser_surface_policy(true, RuntimeCapabilitiesStatus::Ready, Some(ready)),
            BrowserSurfacePolicy::DesktopInteractive
        );
        let policy_blocked = RuntimeCapabilityEntry::try_new(
            RuntimeCapabilityId::BrowserControl,
            RuntimeCapabilityState::Unconfigured,
            RuntimeCapabilityReasonCode::PolicyUnconfigured,
        )
        .unwrap();
        assert_eq!(
            browser_surface_policy(true, RuntimeCapabilitiesStatus::Ready, Some(policy_blocked)),
            BrowserSurfacePolicy::ReadOnlyBlocked(RuntimeCapabilityReasonCode::PolicyUnconfigured)
        );
        assert!(is_policy_configuration_block(
            RuntimeCapabilityReasonCode::PolicyUnconfigured
        ));
        assert!(is_policy_configuration_block(
            RuntimeCapabilityReasonCode::PolicyEmpty
        ));
        assert!(is_policy_configuration_block(
            RuntimeCapabilityReasonCode::PolicyInvalid
        ));
        for locale in [Locale::en, Locale::zh_CN, Locale::ja, Locale::ko] {
            assert!(
                !browser_capability_reason_text(
                    locale,
                    RuntimeCapabilityReasonCode::PolicyUnconfigured
                )
                .is_empty()
            );
            assert!(
                !browser_capability_reason_text(
                    locale,
                    RuntimeCapabilityReasonCode::ReleaseDependencyMissing
                )
                .is_empty()
            );
        }
    }

    #[test]
    fn contain_hit_test_drops_letterbox_and_exclusive_edges_with_nonzero_canvas_origin() {
        // Canvas at (100, 50) sized 400x300 containing a 1600x800 (2:1) image:
        // contain_scale = min(400/1600, 300/800) = 0.25 -> image 400x200 at left=100, top=100..300.
        assert!(!contain_hit_test(
            150.0, 99.9, 100.0, 50.0, 400.0, 300.0, 1600, 800
        ));
        assert!(contain_hit_test(
            100.0, 100.0, 100.0, 50.0, 400.0, 300.0, 1600, 800
        ));
        assert!(contain_hit_test(
            499.9, 299.9, 100.0, 50.0, 400.0, 300.0, 1600, 800
        ));
        // Exclusive right (500.0) and bottom (300.0) edges reject just like ScreenCoordinateMap.
        assert!(!contain_hit_test(
            500.0, 200.0, 100.0, 50.0, 400.0, 300.0, 1600, 800
        ));
        assert!(!contain_hit_test(
            200.0, 300.0, 100.0, 50.0, 400.0, 300.0, 1600, 800
        ));
        // Pillarboxed tall image (400x800 in 400x400 canvas at (20, 10)):
        // image_width = 200, image_left = 120..320.
        assert!(!contain_hit_test(
            119.9, 200.0, 20.0, 10.0, 400.0, 400.0, 400, 800
        ));
        assert!(contain_hit_test(
            120.0, 200.0, 20.0, 10.0, 400.0, 400.0, 400, 800
        ));
        assert!(!contain_hit_test(
            320.0, 200.0, 20.0, 10.0, 400.0, 400.0, 400, 800
        ));
        // Invalid decoded / NaN bounds reject cleanly.
        assert!(!contain_hit_test(
            f64::NAN,
            100.0,
            0.0,
            0.0,
            400.0,
            300.0,
            800,
            600
        ));
        assert!(!contain_hit_test(
            100.0, 100.0, 0.0, 0.0, 400.0, 300.0, 8, 600
        ));
    }

    #[test]
    fn cdp_modifiers_virtual_key_codes_and_escape_hatch_match_contract() {
        assert_eq!(cdp_modifiers(false, false, false, false), 0);
        assert_eq!(cdp_modifiers(true, false, false, false), 1);
        assert_eq!(cdp_modifiers(false, true, false, false), 2);
        assert_eq!(cdp_modifiers(false, false, true, false), 4);
        assert_eq!(cdp_modifiers(false, false, false, true), 8);
        assert_eq!(cdp_modifiers(true, true, true, true), 15);

        assert_eq!(virtual_key_code("Backspace"), 8);
        assert_eq!(virtual_key_code("Enter"), 13);
        assert_eq!(virtual_key_code("Escape"), 27);
        assert_eq!(virtual_key_code(" "), 32);
        assert_eq!(virtual_key_code("ArrowDown"), 40);
        assert_eq!(virtual_key_code("Delete"), 46);
        assert_eq!(virtual_key_code("a"), b'A');
        assert_eq!(virtual_key_code("Z"), b'Z');
        assert_eq!(virtual_key_code("F12"), 0);
        assert_eq!(virtual_key_code("中"), 0);

        assert!(is_stage_focus_escape("Escape", true, false, false, false));
        assert!(!is_stage_focus_escape("Escape", false, false, false, false));
        assert!(!is_stage_focus_escape("Escape", true, true, false, false));
        assert!(is_paste_shortcut("v", false, true, false));
        assert!(is_paste_shortcut("V", true, false, false));
        assert!(!is_paste_shortcut("v", false, false, false));
    }

    #[test]
    fn split_screen_text_chunks_preserves_utf8_boundaries_and_whitespace() {
        assert!(split_screen_text_chunks("").is_empty());
        assert_eq!(
            split_screen_text_chunks("  hello  "),
            vec!["  hello  ".to_owned()]
        );
        // 200 CJK chars = 600 UTF-8 bytes -> splits into 170 chars (510 B) + 30 chars (90 B).
        let text = "汉".repeat(200);
        let chunks = split_screen_text_chunks(&text);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].len(), 510);
        assert_eq!(chunks[1].len(), 90);
        assert_eq!(chunks.concat(), text);
    }

    #[test]
    fn screen_input_queue_coalesces_moves_and_wheels_preserves_clicks_and_caps_batches() {
        let target = sample_target(2);
        let make_ptr = |phase, x: f64| ScreenInputEvent::Pointer {
            phase,
            x: FiniteF64::new(x).unwrap(),
            y: FiniteF64::new(200.0).unwrap(),
            button: ScreenPointerButton::Left,
            click_count: 1,
            modifiers: 0,
            frame_sequence: 5,
            decoded_width: 1280,
            decoded_height: 720,
            canvas_left: FiniteF64::new(100.0).unwrap(),
            canvas_top: FiniteF64::new(50.0).unwrap(),
            canvas_width: FiniteF64::new(640.0).unwrap(),
            canvas_height: FiniteF64::new(360.0).unwrap(),
        };
        let make_wheel = |dy: f64| ScreenInputEvent::Wheel {
            x: FiniteF64::new(150.0).unwrap(),
            y: FiniteF64::new(200.0).unwrap(),
            delta_x: FiniteF64::new(0.0).unwrap(),
            delta_y: FiniteF64::new(dy).unwrap(),
            modifiers: 0,
            frame_sequence: 5,
            decoded_width: 1280,
            decoded_height: 720,
            canvas_left: FiniteF64::new(100.0).unwrap(),
            canvas_top: FiniteF64::new(50.0).unwrap(),
            canvas_width: FiniteF64::new(640.0).unwrap(),
            canvas_height: FiniteF64::new(360.0).unwrap(),
        };

        let mut queue = ScreenInputQueue::default();
        // Raw client_x (150.0, 175.0) is retained verbatim alongside canvas_left (100.0).
        queue.push(make_ptr(ScreenPointerPhase::Move, 150.0));
        queue.push(make_ptr(ScreenPointerPhase::Move, 175.0));
        queue.push(make_ptr(ScreenPointerPhase::Down, 175.0));
        queue.push(make_ptr(ScreenPointerPhase::Up, 175.0));
        queue.push(make_wheel(40.0));
        queue.push(make_wheel(60.0));
        assert_eq!(queue.len(), 4);

        let batch = queue.take_batch(&target).unwrap();
        assert_eq!(batch.events().len(), 4);
        match &batch.events()[0] {
            ScreenInputEvent::Pointer {
                phase: ScreenPointerPhase::Move,
                x,
                canvas_left,
                ..
            } => {
                assert_eq!(x.get(), 175.0);
                assert_eq!(canvas_left.get(), 100.0);
            }
            other => panic!("expected coalesced move, got {other:?}"),
        }
        match &batch.events()[3] {
            ScreenInputEvent::Wheel { delta_y, .. } => assert_eq!(delta_y.get(), 100.0),
            other => panic!("expected summed wheel, got {other:?}"),
        }
        assert!(queue.is_empty());

        // Byte-budget slicing: 32 x 512 B text events exceed 16_384 B and split cleanly into batches.
        for _ in 0..MAX_SCREEN_INPUT_EVENTS {
            queue.push(ScreenInputEvent::Text {
                text: "a".repeat(MAX_SCREEN_TEXT_BYTES),
            });
        }
        let first = queue.take_batch(&target).unwrap();
        assert!(first.events().len() < MAX_SCREEN_INPUT_EVENTS);
        assert!(serde_json::to_vec(&first).unwrap().len() <= MAX_SCREEN_INPUT_BODY_BYTES);
        let second = queue.take_batch(&target).unwrap();
        assert_eq!(
            first.events().len() + second.events().len(),
            MAX_SCREEN_INPUT_EVENTS
        );
        assert!(serde_json::to_vec(&second).unwrap().len() <= MAX_SCREEN_INPUT_BODY_BYTES);
        assert!(queue.is_empty());
    }

    #[test]
    fn local_lease_state_enforces_window_fence_600s_expiry_release_and_conflict_recovery() {
        let t1 = sample_target(1);
        let t2 = sample_target(2);
        let mut lease = LocalLeaseState::default();

        // Observing Human without this window's own Take never grants local input.
        assert!(!lease.holds(&t1, ScreenControlMode::Human, 1_000));
        assert!(!lease.on_server_observation(
            &ThreadComputerView {
                target: Some(t1.clone()),
                url: None,
                title: None,
                control: ScreenControlMode::Human,
            },
            1_000
        ));
        assert!(!lease.holds(&t1, ScreenControlMode::Human, 1_000));

        // Explicit Take -> 200 Human grants local lease for strictly < 600_000 ms.
        let epoch1 = lease
            .on_take_succeeded(t1.clone(), ScreenControlMode::Human, 10_000)
            .expect("human take arms lease");
        assert!(lease.holds(&t1, ScreenControlMode::Human, 10_000));
        assert!(lease.holds(&t1, ScreenControlMode::Human, 609_999));
        assert!(!lease.holds(&t1, ScreenControlMode::Human, 610_000));
        assert!(!lease.holds(&t2, ScreenControlMode::Human, 10_000));
        assert!(!lease.holds(&t1, ScreenControlMode::Bot, 10_000));

        // Target generation change invalidates the local lease immediately.
        assert!(lease.on_server_observation(
            &ThreadComputerView {
                target: Some(t2.clone()),
                url: None,
                title: None,
                control: ScreenControlMode::Human,
            },
            20_000
        ));
        assert_ne!(lease.lease_epoch(), epoch1);
        assert!(!lease.holds(&t1, ScreenControlMode::Human, 20_000));
        assert!(!lease.holds(&t2, ScreenControlMode::Human, 20_000));

        // Explicit release_locally returns held target once and increments epoch.
        let _ = lease
            .on_take_succeeded(t2.clone(), ScreenControlMode::Human, 30_000)
            .unwrap();
        assert_eq!(lease.release_locally(), Some(t2.clone()));
        assert_eq!(lease.release_locally(), None);

        // Stop / error clears without returning a duplicate Release target.
        let _ = lease
            .on_take_succeeded(t2.clone(), ScreenControlMode::Human, 40_000)
            .unwrap();
        assert!(lease.clear_without_release());
        assert_eq!(lease.held_target(), None);
    }
}

#[cfg(feature = "design-gallery")]
#[component]
pub(crate) fn ScreenFixturePreview() -> impl IntoView {
    use openmybot_contracts::ids::{ComputerGeneration, ComputerId, TabId};
    let mode = RwSignal::new("valid".to_owned());
    let enabled = RwSignal::new(false);
    let target = Signal::derive(move || {
        Some(ScreenSessionTarget {
            computer_id: ComputerId::new("screen-fixture"),
            computer_generation: ComputerGeneration::new(7),
            tab_id: TabId::new(mode.get()),
        })
    });
    view! { <section class="ob-page" id="screen-fixture-preview"><h2>"Screen transport fixture"</h2><p>"Development fixture only. No production computer is connected."</p>
        <Button on_activate=move |_| enabled.update(|v| *v = !*v)>{move || if enabled.get() {"Pause viewer"}else{"Start viewer"}}</Button>
        <div class="ob-skill-chips">{["valid","oversize","stale-generation","stall"].into_iter().map(|name|view! {<Button variant=ButtonVariant::Ghost on_activate=move |_| {mode.set(name.to_owned());enabled.set(true);}>{name}</Button>}).collect_view()}</div>
        <ScreenViewer target active=Signal::derive(move || enabled.get())/>
    </section> }
}
