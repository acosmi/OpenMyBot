//! Typed ScreenSession, control, input, and thread-computer contracts
//! (`spec revision R487`; v4 §12.2–§12.4).

use core::fmt;
use core::hash::{Hash, Hasher};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize as _;

use crate::ids::{ComputerGeneration, ComputerId, TabId};

fn deserialize_required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// Maximum events accepted in one `POST /api/screen/input` request (`spec revision R487`).
pub const MAX_SCREEN_INPUT_EVENTS: usize = 32;
/// Maximum HTTP request body size for `POST /api/screen/input` (`spec revision R487`).
pub const MAX_SCREEN_INPUT_BODY_BYTES: usize = 16 * 1024;
/// Maximum absolute canvas coordinate or dimension accepted in screen input events.
pub const MAX_SCREEN_CANVAS_AXIS: f64 = 1_000_000.0;
/// Minimum decoded frame width or height accepted in screen input events.
pub const MIN_SCREEN_DECODED_AXIS: u32 = 16;
/// Maximum decoded frame width or height accepted in screen input events.
pub const MAX_SCREEN_DECODED_AXIS: u32 = 16_384;
/// Minimum pointer `clickCount` accepted in screen input events.
pub const MIN_SCREEN_POINTER_CLICK_COUNT: u8 = 1;
/// Maximum pointer `clickCount` accepted in screen input events.
pub const MAX_SCREEN_POINTER_CLICK_COUNT: u8 = 3;
/// Maximum 4-bit CDP modifier mask accepted in screen input events (`0..=15`).
pub const MAX_SCREEN_INPUT_MODIFIERS: u8 = 0b1111;
/// Maximum UTF-8 byte length for `key` and `code` in [`ScreenInputEvent::Key`].
pub const MAX_SCREEN_KEY_BYTES: usize = 32;
/// Maximum UTF-8 byte length for `text` in [`ScreenInputEvent::Text`].
pub const MAX_SCREEN_TEXT_BYTES: usize = 512;

/// Closed validation failure for screen input DTO construction and deserialization.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("screen_input_invalid field={field}")]
pub struct ScreenInputValidationError {
    field: &'static str,
}

impl ScreenInputValidationError {
    /// Static field name that failed closed contract validation.
    #[must_use]
    pub const fn field(self) -> &'static str {
        self.field
    }
}

/// Finite `f64` value with `-0.0` canonicalized to `0.0` so `Eq` and `Hash` are sound.
#[derive(Clone, Copy, Debug)]
pub struct FiniteF64(f64);

impl FiniteF64 {
    /// Construct from a finite `f64`, rejecting `NaN` and infinities and normalizing `-0.0`.
    #[must_use]
    pub fn new(value: f64) -> Option<Self> {
        if !value.is_finite() {
            return None;
        }
        let canonical = if value == 0.0 { 0.0 } else { value };
        Some(Self(canonical))
    }

    /// Return the underlying finite `f64`.
    #[must_use]
    pub const fn get(self) -> f64 {
        self.0
    }
}

impl PartialEq for FiniteF64 {
    fn eq(&self, other: &Self) -> bool {
        self.0.to_bits() == other.0.to_bits()
    }
}

impl Eq for FiniteF64 {}

impl Hash for FiniteF64 {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.to_bits().hash(state);
    }
}

impl Serialize for FiniteF64 {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_f64(self.0)
    }
}

impl<'de> Deserialize<'de> for FiniteF64 {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = f64::deserialize(deserializer)?;
        Self::new(value).ok_or_else(|| serde::de::Error::custom("expected finite f64"))
    }
}

/// Exact live screen identity requested by a transport.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScreenSessionTarget {
    /// Authority-minted computer identity.
    pub computer_id: ComputerId,
    /// Exact computer generation; stale generations are not visible.
    pub computer_generation: ComputerGeneration,
    /// Exact active tab/render-session identity.
    pub tab_id: TabId,
}

/// Host binding already derived by a trusted Rust transport boundary.
///
/// These values never grant screen visibility by themselves. The Computer port additionally
/// resolves the exact target under `AuthContext`; Server and Desktop must construct this value from
/// verified request/window state rather than accepting it in a request body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "host", rename_all = "snake_case", deny_unknown_fields)]
pub enum ScreenViewerBindingRequest {
    /// Same-origin Server browser connection.
    Server {
        /// Exact trusted `Origin` header.
        origin: String,
    },
    /// Desktop loopback connection bound to one native window generation.
    Desktop {
        /// Exact trusted Tauri origin.
        origin: String,
        /// Rust-resolved native window label.
        window_label: String,
        /// Non-zero host binding generation.
        window_binding: u64,
    },
}

/// Application command payload assembled only after host authentication/origin verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScreenSessionRequest {
    /// Requested live target.
    pub target: ScreenSessionTarget,
    /// Trusted host binding, never copied from the JSON body by Server.
    pub binding: ScreenViewerBindingRequest,
}

/// One-time screen ticket returned to the already authenticated viewer.
#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScreenSessionTicket {
    base_protocol: String,
    ticket_protocol: String,
    expires_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ws_url: Option<String>,
}

impl ScreenSessionTicket {
    /// Construct a ticket from the Computer authority implementation.
    #[must_use]
    pub fn new(
        base_protocol: impl Into<String>,
        ticket_protocol: impl Into<String>,
        expires_at_ms: i64,
    ) -> Self {
        Self {
            base_protocol: base_protocol.into(),
            ticket_protocol: ticket_protocol.into(),
            expires_at_ms,
            ws_url: None,
        }
    }

    /// Attach the Desktop loopback WebSocket URL (`ws://127.0.0.1:<port>/api/screen`).
    #[must_use]
    pub fn with_ws_url(mut self, ws_url: impl Into<String>) -> Self {
        self.ws_url = Some(ws_url.into());
        self
    }

    /// Non-secret WebSocket protocol that the upgrade response must select.
    #[must_use]
    pub fn base_protocol(&self) -> &str {
        self.base_protocol.as_str()
    }

    /// Secret requested protocol. It must not enter URL/query/log or the upgrade response.
    #[must_use]
    pub fn ticket_protocol(&self) -> &str {
        self.ticket_protocol.as_str()
    }

    /// Ticket expiry as Unix milliseconds.
    #[must_use]
    pub const fn expires_at_ms(&self) -> i64 {
        self.expires_at_ms
    }

    /// Optional loopback WebSocket URL populated by Desktop only; absent on Server.
    #[must_use]
    pub fn ws_url(&self) -> Option<&str> {
        self.ws_url.as_deref()
    }
}

impl fmt::Debug for ScreenSessionTicket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ScreenSessionTicket")
            .field("base_protocol", &self.base_protocol)
            .field("ticket_protocol", &"[REDACTED]")
            .field("expires_at_ms", &self.expires_at_ms)
            .field("ws_url", &self.ws_url)
            .finish()
    }
}

impl Drop for ScreenSessionTicket {
    fn drop(&mut self) {
        self.ticket_protocol.zeroize();
    }
}

/// Closed screen control action accepted by `POST /api/screen/control` (`spec revision R487`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreenControlAction {
    /// Take human control of the active browser instance.
    Take,
    /// Release the caller window's active human control lease.
    Release,
    /// Stop and retire the active browser instance.
    Stop,
}

/// Closed screen control mode reported by control and thread-computer responses (`spec revision R487`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreenControlMode {
    /// No active browser instance exists for the scope (or after `stop`).
    None,
    /// The active browser instance is under Bot control.
    Bot,
    /// The active browser instance is under human lease control.
    Human,
}

/// HTTP request body for `POST /api/screen/control` (`spec revision R487`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScreenControlBody {
    /// Exact live screen target.
    pub target: ScreenSessionTarget,
    /// Closed control transition requested by the user.
    pub action: ScreenControlAction,
}

/// Application command payload for `POST /api/screen/control` assembled by the trusted host
/// (`spec revision R487`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScreenControlRequest {
    /// Exact live screen target.
    pub target: ScreenSessionTarget,
    /// Closed control transition requested by the user.
    pub action: ScreenControlAction,
    /// Trusted host binding derived by Rust, never taken from the JSON body.
    pub binding: ScreenViewerBindingRequest,
}

/// Response DTO for [`crate::command::AppCommand::ControlScreenSession`] (`spec revision R487`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScreenControlState {
    /// Resulting control mode (`none`, `bot`, or `human`).
    pub control: ScreenControlMode,
}

/// Closed pointer event phase (`spec revision R487`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreenPointerPhase {
    /// Pointer movement.
    Move,
    /// Pointer button press.
    Down,
    /// Pointer button release.
    Up,
}

/// Closed pointer button identifier (`spec revision R487`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreenPointerButton {
    /// Primary (left) button.
    Left,
    /// Middle button.
    Middle,
    /// Secondary (right) button.
    Right,
}

/// Closed keyboard event phase (`spec revision R487`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreenKeyPhase {
    /// Key press.
    Down,
    /// Key release.
    Up,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum RawScreenInputEvent {
    #[serde(rename_all = "camelCase")]
    Pointer {
        phase: ScreenPointerPhase,
        x: FiniteF64,
        y: FiniteF64,
        button: ScreenPointerButton,
        click_count: u8,
        modifiers: u8,
        frame_sequence: u64,
        decoded_width: u32,
        decoded_height: u32,
        canvas_left: FiniteF64,
        canvas_top: FiniteF64,
        canvas_width: FiniteF64,
        canvas_height: FiniteF64,
    },
    #[serde(rename_all = "camelCase")]
    Wheel {
        x: FiniteF64,
        y: FiniteF64,
        delta_x: FiniteF64,
        delta_y: FiniteF64,
        modifiers: u8,
        frame_sequence: u64,
        decoded_width: u32,
        decoded_height: u32,
        canvas_left: FiniteF64,
        canvas_top: FiniteF64,
        canvas_width: FiniteF64,
        canvas_height: FiniteF64,
    },
    #[serde(rename_all = "camelCase")]
    Key {
        phase: ScreenKeyPhase,
        key: String,
        code: String,
        key_code: u8,
        modifiers: u8,
    },
    #[serde(rename_all = "camelCase")]
    Text { text: String },
}

/// Closed human screen input event union (`spec revision R487`).
///
/// `Debug` redacts user keystrokes and text payloads to UTF-8 byte lengths only.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "snake_case",
    try_from = "RawScreenInputEvent"
)]
pub enum ScreenInputEvent {
    /// Pointer move, down, or up event in viewer client coordinates.
    #[serde(rename_all = "camelCase")]
    Pointer {
        /// Closed pointer phase (`move`, `down`, `up`).
        phase: ScreenPointerPhase,
        /// Viewer client X coordinate (finite `f64`; letterbox coordinates are dropped later).
        x: FiniteF64,
        /// Viewer client Y coordinate (finite `f64`; letterbox coordinates are dropped later).
        y: FiniteF64,
        /// Closed mouse button (`left`, `middle`, `right`).
        button: ScreenPointerButton,
        /// Click count (`1..=3`).
        click_count: u8,
        /// 4-bit CDP modifier mask (`0..=15`).
        modifiers: u8,
        /// Decoded frame sequence observed by the viewer.
        frame_sequence: u64,
        /// Decoded frame width in pixels (`16..=16_384`).
        decoded_width: u32,
        /// Decoded frame height in pixels (`16..=16_384`).
        decoded_height: u32,
        /// Viewer canvas client left offset (`|v| <= 1_000_000.0`).
        canvas_left: FiniteF64,
        /// Viewer canvas client top offset (`|v| <= 1_000_000.0`).
        canvas_top: FiniteF64,
        /// Viewer canvas CSS width (`0.0 < v <= 1_000_000.0`).
        canvas_width: FiniteF64,
        /// Viewer canvas CSS height (`0.0 < v <= 1_000_000.0`).
        canvas_height: FiniteF64,
    },
    /// Mouse wheel event in viewer client coordinates.
    #[serde(rename_all = "camelCase")]
    Wheel {
        /// Viewer client X coordinate (finite `f64`).
        x: FiniteF64,
        /// Viewer client Y coordinate (finite `f64`).
        y: FiniteF64,
        /// Horizontal scroll delta (finite `f64`).
        delta_x: FiniteF64,
        /// Vertical scroll delta (finite `f64`).
        delta_y: FiniteF64,
        /// 4-bit CDP modifier mask (`0..=15`).
        modifiers: u8,
        /// Decoded frame sequence observed by the viewer.
        frame_sequence: u64,
        /// Decoded frame width in pixels (`16..=16_384`).
        decoded_width: u32,
        /// Decoded frame height in pixels (`16..=16_384`).
        decoded_height: u32,
        /// Viewer canvas client left offset (`|v| <= 1_000_000.0`).
        canvas_left: FiniteF64,
        /// Viewer canvas client top offset (`|v| <= 1_000_000.0`).
        canvas_top: FiniteF64,
        /// Viewer canvas CSS width (`0.0 < v <= 1_000_000.0`).
        canvas_width: FiniteF64,
        /// Viewer canvas CSS height (`0.0 < v <= 1_000_000.0`).
        canvas_height: FiniteF64,
    },
    /// Key press or release event.
    #[serde(rename_all = "camelCase")]
    Key {
        /// Closed key phase (`down`, `up`).
        phase: ScreenKeyPhase,
        /// DOM `KeyboardEvent.key` (`1..=32` UTF-8 bytes, never trimmed).
        key: String,
        /// DOM `KeyboardEvent.code` (`1..=32` UTF-8 bytes, never trimmed).
        code: String,
        /// Virtual key code (`0..=255`).
        key_code: u8,
        /// 4-bit CDP modifier mask (`0..=15`).
        modifiers: u8,
    },
    /// Completed text insertion (paste or IME commit).
    #[serde(rename_all = "camelCase")]
    Text {
        /// UTF-8 text payload (`1..=512` bytes, non-empty, never trimmed).
        text: String,
    },
}

fn validate_canvas_and_decoded(
    decoded_width: u32,
    decoded_height: u32,
    canvas_left: FiniteF64,
    canvas_top: FiniteF64,
    canvas_width: FiniteF64,
    canvas_height: FiniteF64,
) -> Result<(), ScreenInputValidationError> {
    if !(MIN_SCREEN_DECODED_AXIS..=MAX_SCREEN_DECODED_AXIS).contains(&decoded_width) {
        return Err(ScreenInputValidationError {
            field: "decodedWidth",
        });
    }
    if !(MIN_SCREEN_DECODED_AXIS..=MAX_SCREEN_DECODED_AXIS).contains(&decoded_height) {
        return Err(ScreenInputValidationError {
            field: "decodedHeight",
        });
    }
    if canvas_left.get().abs() > MAX_SCREEN_CANVAS_AXIS {
        return Err(ScreenInputValidationError {
            field: "canvasLeft",
        });
    }
    if canvas_top.get().abs() > MAX_SCREEN_CANVAS_AXIS {
        return Err(ScreenInputValidationError { field: "canvasTop" });
    }
    if !(canvas_width.get() > 0.0 && canvas_width.get() <= MAX_SCREEN_CANVAS_AXIS) {
        return Err(ScreenInputValidationError {
            field: "canvasWidth",
        });
    }
    if !(canvas_height.get() > 0.0 && canvas_height.get() <= MAX_SCREEN_CANVAS_AXIS) {
        return Err(ScreenInputValidationError {
            field: "canvasHeight",
        });
    }
    Ok(())
}

impl ScreenInputEvent {
    /// Validate closed bounds for every field of this event.
    pub fn validate(&self) -> Result<(), ScreenInputValidationError> {
        match self {
            Self::Pointer {
                click_count,
                modifiers,
                decoded_width,
                decoded_height,
                canvas_left,
                canvas_top,
                canvas_width,
                canvas_height,
                ..
            } => {
                if !(MIN_SCREEN_POINTER_CLICK_COUNT..=MAX_SCREEN_POINTER_CLICK_COUNT)
                    .contains(click_count)
                {
                    return Err(ScreenInputValidationError {
                        field: "clickCount",
                    });
                }
                if *modifiers > MAX_SCREEN_INPUT_MODIFIERS {
                    return Err(ScreenInputValidationError { field: "modifiers" });
                }
                validate_canvas_and_decoded(
                    *decoded_width,
                    *decoded_height,
                    *canvas_left,
                    *canvas_top,
                    *canvas_width,
                    *canvas_height,
                )
            }
            Self::Wheel {
                modifiers,
                decoded_width,
                decoded_height,
                canvas_left,
                canvas_top,
                canvas_width,
                canvas_height,
                ..
            } => {
                if *modifiers > MAX_SCREEN_INPUT_MODIFIERS {
                    return Err(ScreenInputValidationError { field: "modifiers" });
                }
                validate_canvas_and_decoded(
                    *decoded_width,
                    *decoded_height,
                    *canvas_left,
                    *canvas_top,
                    *canvas_width,
                    *canvas_height,
                )
            }
            Self::Key {
                key,
                code,
                modifiers,
                ..
            } => {
                if key.is_empty() || key.len() > MAX_SCREEN_KEY_BYTES {
                    return Err(ScreenInputValidationError { field: "key" });
                }
                if code.is_empty() || code.len() > MAX_SCREEN_KEY_BYTES {
                    return Err(ScreenInputValidationError { field: "code" });
                }
                if *modifiers > MAX_SCREEN_INPUT_MODIFIERS {
                    return Err(ScreenInputValidationError { field: "modifiers" });
                }
                Ok(())
            }
            Self::Text { text } => {
                if text.is_empty() || text.len() > MAX_SCREEN_TEXT_BYTES {
                    return Err(ScreenInputValidationError { field: "text" });
                }
                Ok(())
            }
        }
    }
}

impl TryFrom<RawScreenInputEvent> for ScreenInputEvent {
    type Error = ScreenInputValidationError;

    fn try_from(raw: RawScreenInputEvent) -> Result<Self, Self::Error> {
        let event = match raw {
            RawScreenInputEvent::Pointer {
                phase,
                x,
                y,
                button,
                click_count,
                modifiers,
                frame_sequence,
                decoded_width,
                decoded_height,
                canvas_left,
                canvas_top,
                canvas_width,
                canvas_height,
            } => Self::Pointer {
                phase,
                x,
                y,
                button,
                click_count,
                modifiers,
                frame_sequence,
                decoded_width,
                decoded_height,
                canvas_left,
                canvas_top,
                canvas_width,
                canvas_height,
            },
            RawScreenInputEvent::Wheel {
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
            } => Self::Wheel {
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
            RawScreenInputEvent::Key {
                phase,
                key,
                code,
                key_code,
                modifiers,
            } => Self::Key {
                phase,
                key,
                code,
                key_code,
                modifiers,
            },
            RawScreenInputEvent::Text { text } => Self::Text { text },
        };
        event.validate()?;
        Ok(event)
    }
}

impl fmt::Debug for ScreenInputEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pointer {
                phase,
                x,
                y,
                button,
                click_count,
                modifiers,
                frame_sequence,
                decoded_width,
                decoded_height,
                canvas_left,
                canvas_top,
                canvas_width,
                canvas_height,
            } => formatter
                .debug_struct("ScreenInputEvent::Pointer")
                .field("phase", phase)
                .field("x", x)
                .field("y", y)
                .field("button", button)
                .field("click_count", click_count)
                .field("modifiers", modifiers)
                .field("frame_sequence", frame_sequence)
                .field("decoded_width", decoded_width)
                .field("decoded_height", decoded_height)
                .field("canvas_left", canvas_left)
                .field("canvas_top", canvas_top)
                .field("canvas_width", canvas_width)
                .field("canvas_height", canvas_height)
                .finish(),
            Self::Wheel {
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
            } => formatter
                .debug_struct("ScreenInputEvent::Wheel")
                .field("x", x)
                .field("y", y)
                .field("delta_x", delta_x)
                .field("delta_y", delta_y)
                .field("modifiers", modifiers)
                .field("frame_sequence", frame_sequence)
                .field("decoded_width", decoded_width)
                .field("decoded_height", decoded_height)
                .field("canvas_left", canvas_left)
                .field("canvas_top", canvas_top)
                .field("canvas_width", canvas_width)
                .field("canvas_height", canvas_height)
                .finish(),
            Self::Key {
                phase,
                key,
                code,
                key_code: _,
                modifiers,
            } => formatter
                .debug_struct("ScreenInputEvent::Key")
                .field("phase", phase)
                .field("key_bytes", &key.len())
                .field("code_bytes", &code.len())
                .field("modifiers", modifiers)
                .finish(),
            Self::Text { text } => formatter
                .debug_struct("ScreenInputEvent::Text")
                .field("text_bytes", &text.len())
                .finish(),
        }
    }
}

fn validate_event_batch(events: &[ScreenInputEvent]) -> Result<(), ScreenInputValidationError> {
    if events.is_empty() || events.len() > MAX_SCREEN_INPUT_EVENTS {
        return Err(ScreenInputValidationError { field: "events" });
    }
    for event in events {
        event.validate()?;
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawScreenInputBody {
    target: ScreenSessionTarget,
    events: Vec<ScreenInputEvent>,
}

/// HTTP request body for `POST /api/screen/input` (`spec revision R487`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", try_from = "RawScreenInputBody")]
pub struct ScreenInputBody {
    target: ScreenSessionTarget,
    events: Vec<ScreenInputEvent>,
}

impl ScreenInputBody {
    /// Construct a validated input batch (`1..=32` validated events).
    pub fn new(
        target: ScreenSessionTarget,
        events: Vec<ScreenInputEvent>,
    ) -> Result<Self, ScreenInputValidationError> {
        validate_event_batch(&events)?;
        Ok(Self { target, events })
    }

    /// Exact live screen target.
    #[must_use]
    pub const fn target(&self) -> &ScreenSessionTarget {
        &self.target
    }

    /// Validated input events (`1..=32`).
    #[must_use]
    pub fn events(&self) -> &[ScreenInputEvent] {
        &self.events
    }

    /// Consume into owned target and validated events.
    #[must_use]
    pub fn into_parts(self) -> (ScreenSessionTarget, Vec<ScreenInputEvent>) {
        (self.target, self.events)
    }
}

impl TryFrom<RawScreenInputBody> for ScreenInputBody {
    type Error = ScreenInputValidationError;

    fn try_from(raw: RawScreenInputBody) -> Result<Self, Self::Error> {
        Self::new(raw.target, raw.events)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawScreenInputRequest {
    target: ScreenSessionTarget,
    events: Vec<ScreenInputEvent>,
    binding: ScreenViewerBindingRequest,
}

/// Application command payload for `POST /api/screen/input` assembled by the trusted host
/// (`spec revision R487`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", try_from = "RawScreenInputRequest")]
pub struct ScreenInputRequest {
    target: ScreenSessionTarget,
    events: Vec<ScreenInputEvent>,
    binding: ScreenViewerBindingRequest,
}

impl ScreenInputRequest {
    /// Construct a validated application input request (`1..=32` validated events).
    pub fn new(
        target: ScreenSessionTarget,
        events: Vec<ScreenInputEvent>,
        binding: ScreenViewerBindingRequest,
    ) -> Result<Self, ScreenInputValidationError> {
        validate_event_batch(&events)?;
        Ok(Self {
            target,
            events,
            binding,
        })
    }

    /// Assemble from an already-validated HTTP [`ScreenInputBody`] and trusted host binding.
    #[must_use]
    pub fn from_body(body: ScreenInputBody, binding: ScreenViewerBindingRequest) -> Self {
        Self {
            target: body.target,
            events: body.events,
            binding,
        }
    }

    /// Exact live screen target.
    #[must_use]
    pub const fn target(&self) -> &ScreenSessionTarget {
        &self.target
    }

    /// Validated input events (`1..=32`).
    #[must_use]
    pub fn events(&self) -> &[ScreenInputEvent] {
        &self.events
    }

    /// Trusted host binding injected by Rust.
    #[must_use]
    pub const fn binding(&self) -> &ScreenViewerBindingRequest {
        &self.binding
    }

    /// Consume into owned target, validated events, and trusted host binding.
    #[must_use]
    pub fn into_parts(
        self,
    ) -> (
        ScreenSessionTarget,
        Vec<ScreenInputEvent>,
        ScreenViewerBindingRequest,
    ) {
        (self.target, self.events, self.binding)
    }
}

impl TryFrom<RawScreenInputRequest> for ScreenInputRequest {
    type Error = ScreenInputValidationError;

    fn try_from(raw: RawScreenInputRequest) -> Result<Self, Self::Error> {
        Self::new(raw.target, raw.events, raw.binding)
    }
}

/// Response DTO for [`crate::command::AppCommand::ApplyScreenInput`] (`spec revision R487`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScreenInputAccepted {
    /// Whether the host accepted the input batch for the active human lease.
    pub accepted: bool,
}

/// Read-only browser computer snapshot for one visible thread (`spec revision R487`).
///
/// Nullable fields serialize as explicit JSON `null` and are required on deserialization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ThreadComputerView {
    /// Active screen target, or `null` when this thread has no live browser instance.
    #[serde(deserialize_with = "deserialize_required_option")]
    pub target: Option<ScreenSessionTarget>,
    /// Current external page URL, or `null` when absent or still on the internal boot document.
    #[serde(deserialize_with = "deserialize_required_option")]
    pub url: Option<String>,
    /// Current external page title, or `null` when absent or still on the internal boot document.
    #[serde(deserialize_with = "deserialize_required_option")]
    pub title: Option<String>,
    /// Current control mode (`none`, `bot`, or `human`).
    pub control: ScreenControlMode,
}

#[cfg(test)]
mod tests {
    use std::collections::hash_map::DefaultHasher;

    use serde_json::json;

    use super::*;

    fn sample_target() -> ScreenSessionTarget {
        ScreenSessionTarget {
            computer_id: ComputerId::new("comp-1"),
            computer_generation: ComputerGeneration::new(2),
            tab_id: TabId::new("tab-1"),
        }
    }

    fn sample_desktop_binding() -> ScreenViewerBindingRequest {
        ScreenViewerBindingRequest::Desktop {
            origin: "wrokbot://localhost".to_owned(),
            window_label: "main".to_owned(),
            window_binding: 7,
        }
    }

    fn sample_pointer_json() -> serde_json::Value {
        json!({
            "kind": "pointer",
            "phase": "move",
            "x": -12.5,
            "y": 900.25,
            "button": "left",
            "clickCount": 1,
            "modifiers": 15,
            "frameSequence": 42,
            "decodedWidth": 1280,
            "decodedHeight": 720,
            "canvasLeft": -10.0,
            "canvasTop": 20.0,
            "canvasWidth": 640.0,
            "canvasHeight": 360.0
        })
    }

    fn sample_wheel_json() -> serde_json::Value {
        json!({
            "kind": "wheel",
            "x": 100.0,
            "y": 200.0,
            "deltaX": -40.5,
            "deltaY": 120.25,
            "modifiers": 0,
            "frameSequence": 43,
            "decodedWidth": 16,
            "decodedHeight": 16384,
            "canvasLeft": 0.0,
            "canvasTop": 0.0,
            "canvasWidth": 1000000.0,
            "canvasHeight": 1.0
        })
    }

    #[test]
    fn ticket_wire_contains_secret_omits_absent_ws_url_and_debug_redacts_secret() {
        let ticket = ScreenSessionTicket::new(
            "openbot.screen.v1",
            "obot_screen_00112233445566778899aabbccddeeff",
            1_788_499_230_000,
        );
        let wire = serde_json::to_string(&ticket).expect("ticket wire");
        assert_eq!(
            wire,
            r#"{"baseProtocol":"openbot.screen.v1","ticketProtocol":"obot_screen_00112233445566778899aabbccddeeff","expiresAtMs":1788499230000}"#
        );
        assert_eq!(ticket.ws_url(), None);
        let roundtrip: ScreenSessionTicket = serde_json::from_str(&wire).expect("server wire");
        assert_eq!(roundtrip, ticket);

        let desktop_ticket = ticket.with_ws_url("ws://127.0.0.1:41234/api/screen");
        assert_eq!(
            desktop_ticket.ws_url(),
            Some("ws://127.0.0.1:41234/api/screen")
        );
        let desktop_wire = serde_json::to_string(&desktop_ticket).expect("desktop wire");
        assert_eq!(
            desktop_wire,
            r#"{"baseProtocol":"openbot.screen.v1","ticketProtocol":"obot_screen_00112233445566778899aabbccddeeff","expiresAtMs":1788499230000,"wsUrl":"ws://127.0.0.1:41234/api/screen"}"#
        );
        let desktop_roundtrip: ScreenSessionTicket =
            serde_json::from_str(&desktop_wire).expect("desktop roundtrip");
        assert_eq!(desktop_roundtrip, desktop_ticket);

        let debug = format!("{desktop_ticket:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("00112233445566778899aabbccddeeff"));
        assert!(debug.contains("ws://127.0.0.1:41234/api/screen"));
    }

    #[test]
    fn finite_f64_rejects_non_finite_and_canonicalizes_negative_zero() {
        assert!(FiniteF64::new(f64::NAN).is_none());
        assert!(FiniteF64::new(f64::INFINITY).is_none());
        assert!(FiniteF64::new(f64::NEG_INFINITY).is_none());
        let neg_zero = FiniteF64::new(-0.0).expect("-0.0");
        let pos_zero = FiniteF64::new(0.0).expect("0.0");
        assert_eq!(neg_zero, pos_zero);
        assert_eq!(neg_zero.get().to_bits(), 0.0_f64.to_bits());

        let mut h1 = DefaultHasher::new();
        let mut h2 = DefaultHasher::new();
        neg_zero.hash(&mut h1);
        pos_zero.hash(&mut h2);
        assert_eq!(h1.finish(), h2.finish());

        let from_wire: FiniteF64 = serde_json::from_str("-0.0").expect("deserialize -0.0");
        assert_eq!(from_wire, pos_zero);
    }

    #[test]
    fn control_and_thread_computer_dtos_enforce_closed_schema_and_explicit_nulls() {
        let control_body = ScreenControlBody {
            target: sample_target(),
            action: ScreenControlAction::Take,
        };
        let encoded = serde_json::to_string(&control_body).unwrap();
        assert_eq!(
            serde_json::from_str::<ScreenControlBody>(&encoded).unwrap(),
            control_body
        );
        assert!(
            serde_json::from_value::<ScreenControlBody>(json!({
                "target": sample_target(),
                "action": "pause"
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<ScreenControlBody>(json!({
                "target": sample_target(),
                "action": "take",
                "extra": true
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<ScreenControlBody>(json!({
                "target": sample_target()
            }))
            .is_err()
        );

        let state = ScreenControlState {
            control: ScreenControlMode::Human,
        };
        assert_eq!(
            serde_json::to_string(&state).unwrap(),
            r#"{"control":"human"}"#
        );
        assert!(serde_json::from_str::<ScreenControlState>(r#"{"control":"other"}"#).is_err());
        assert!(serde_json::from_str::<ScreenControlState>(r#"{}"#).is_err());

        let empty_view = ThreadComputerView {
            target: None,
            url: None,
            title: None,
            control: ScreenControlMode::None,
        };
        let empty_wire = serde_json::to_string(&empty_view).unwrap();
        assert_eq!(
            empty_wire,
            r#"{"target":null,"url":null,"title":null,"control":"none"}"#
        );
        assert_eq!(
            serde_json::from_str::<ThreadComputerView>(&empty_wire).unwrap(),
            empty_view
        );

        let active_view = ThreadComputerView {
            target: Some(sample_target()),
            url: Some("https://example.com/".to_owned()),
            title: Some("Example".to_owned()),
            control: ScreenControlMode::Bot,
        };
        let active_wire = serde_json::to_string(&active_view).unwrap();
        assert_eq!(
            serde_json::from_str::<ThreadComputerView>(&active_wire).unwrap(),
            active_view
        );

        // Missing any nullable key or adding unknown keys must be rejected.
        for bad in [
            r#"{"control":"none"}"#,
            r#"{"url":null,"title":null,"control":"none"}"#,
            r#"{"target":null,"title":null,"control":"none"}"#,
            r#"{"target":null,"url":null,"control":"none"}"#,
            r#"{"target":null,"url":null,"title":null}"#,
            r#"{"target":null,"url":null,"title":null,"control":"none","extra":1}"#,
        ] {
            assert!(
                serde_json::from_str::<ThreadComputerView>(bad).is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn screen_input_event_validates_every_variant_bound_and_redacts_debug() {
        // Valid pointer (including out-of-canvas letterbox x/y coordinates).
        let pointer: ScreenInputEvent =
            serde_json::from_value(sample_pointer_json()).expect("valid pointer");
        assert_eq!(
            serde_json::from_str::<ScreenInputEvent>(&serde_json::to_string(&pointer).unwrap())
                .unwrap(),
            pointer
        );

        // Valid wheel.
        let wheel: ScreenInputEvent =
            serde_json::from_value(sample_wheel_json()).expect("valid wheel");
        assert_eq!(
            serde_json::from_str::<ScreenInputEvent>(&serde_json::to_string(&wheel).unwrap())
                .unwrap(),
            wheel
        );

        // Valid key with single space (never trimmed!) and redacted Debug.
        let space_key: ScreenInputEvent = serde_json::from_value(json!({
            "kind": "key",
            "phase": "down",
            "key": " ",
            "code": "Space",
            "keyCode": 32,
            "modifiers": 0
        }))
        .expect("space key valid");
        assert_eq!(
            serde_json::from_str::<ScreenInputEvent>(&serde_json::to_string(&space_key).unwrap())
                .unwrap(),
            space_key
        );

        let secret_key: ScreenInputEvent = serde_json::from_value(json!({
            "kind": "key",
            "phase": "up",
            "key": "SecretKeyValue",
            "code": "KeyS",
            "keyCode": 83,
            "modifiers": 2
        }))
        .expect("key valid");
        let key_debug = format!("{secret_key:?}");
        assert!(!key_debug.contains("SecretKeyValue"));
        assert!(!key_debug.contains("KeyS"));
        assert!(!key_debug.contains("83"));
        assert!(key_debug.contains("key_bytes: 14"));
        assert!(key_debug.contains("code_bytes: 4"));

        // Valid text at 512 bytes exact boundary, spaces preserved, and redacted Debug.
        let text_512 = "x".repeat(MAX_SCREEN_TEXT_BYTES);
        let valid_text: ScreenInputEvent = serde_json::from_value(json!({
            "kind": "text",
            "text": text_512
        }))
        .expect("512-byte text");
        assert_eq!(
            serde_json::from_str::<ScreenInputEvent>(&serde_json::to_string(&valid_text).unwrap())
                .unwrap(),
            valid_text
        );
        let sensitive_text: ScreenInputEvent = serde_json::from_value(json!({
            "kind": "text",
            "text": "  top-secret-password  "
        }))
        .expect("whitespace-only or padded text preserved");
        let text_debug = format!("{sensitive_text:?}");
        assert!(!text_debug.contains("top-secret-password"));
        assert!(text_debug.contains("text_bytes: 23"));

        // Pointer per-field negatives.
        for (field, bad_value) in [
            ("phase", json!("drag")),
            ("button", json!("back")),
            ("clickCount", json!(0)),
            ("clickCount", json!(4)),
            ("modifiers", json!(16)),
            ("decodedWidth", json!(15)),
            ("decodedWidth", json!(16_385)),
            ("decodedHeight", json!(15)),
            ("decodedHeight", json!(16_385)),
            ("canvasLeft", json!(1_000_000.1)),
            ("canvasLeft", json!(-1_000_000.1)),
            ("canvasTop", json!(1_000_000.1)),
            ("canvasTop", json!(-1_000_000.1)),
            ("canvasWidth", json!(0.0)),
            ("canvasWidth", json!(-1.0)),
            ("canvasWidth", json!(1_000_000.1)),
            ("canvasHeight", json!(0.0)),
            ("canvasHeight", json!(-1.0)),
            ("canvasHeight", json!(1_000_000.1)),
        ] {
            let mut candidate = sample_pointer_json();
            candidate
                .as_object_mut()
                .unwrap()
                .insert(field.to_owned(), bad_value);
            assert!(
                serde_json::from_value::<ScreenInputEvent>(candidate).is_err(),
                "expected pointer rejection for {field}"
            );
        }
        // Unknown and missing fields on pointer.
        let mut extra_pointer = sample_pointer_json();
        extra_pointer
            .as_object_mut()
            .unwrap()
            .insert("extra".to_owned(), json!(1));
        assert!(serde_json::from_value::<ScreenInputEvent>(extra_pointer).is_err());
        let mut missing_pointer = sample_pointer_json();
        missing_pointer
            .as_object_mut()
            .unwrap()
            .remove("frameSequence");
        assert!(serde_json::from_value::<ScreenInputEvent>(missing_pointer).is_err());

        // Wheel per-field negatives.
        for (field, bad_value) in [
            ("modifiers", json!(16)),
            ("decodedWidth", json!(15)),
            ("decodedWidth", json!(16_385)),
            ("decodedHeight", json!(15)),
            ("decodedHeight", json!(16_385)),
            ("canvasLeft", json!(1_000_001.0)),
            ("canvasTop", json!(-1_000_001.0)),
            ("canvasWidth", json!(0.0)),
            ("canvasWidth", json!(1_000_001.0)),
            ("canvasHeight", json!(0.0)),
            ("canvasHeight", json!(1_000_001.0)),
        ] {
            let mut candidate = sample_wheel_json();
            candidate
                .as_object_mut()
                .unwrap()
                .insert(field.to_owned(), bad_value);
            assert!(
                serde_json::from_value::<ScreenInputEvent>(candidate).is_err(),
                "expected wheel rejection for {field}"
            );
        }
        let mut extra_wheel = sample_wheel_json();
        extra_wheel
            .as_object_mut()
            .unwrap()
            .insert("extra".to_owned(), json!(true));
        assert!(serde_json::from_value::<ScreenInputEvent>(extra_wheel).is_err());
        let mut missing_wheel = sample_wheel_json();
        missing_wheel.as_object_mut().unwrap().remove("deltaY");
        assert!(serde_json::from_value::<ScreenInputEvent>(missing_wheel).is_err());

        // Key per-field negatives.
        let over_32 = "a".repeat(MAX_SCREEN_KEY_BYTES + 1);
        for bad in [
            json!({"kind":"key","phase":"press","key":"a","code":"KeyA","keyCode":65,"modifiers":0}),
            json!({"kind":"key","phase":"down","key":"","code":"KeyA","keyCode":65,"modifiers":0}),
            json!({"kind":"key","phase":"down","key":over_32,"code":"KeyA","keyCode":65,"modifiers":0}),
            json!({"kind":"key","phase":"down","key":"a","code":"","keyCode":65,"modifiers":0}),
            json!({"kind":"key","phase":"down","key":"a","code":over_32,"keyCode":65,"modifiers":0}),
            json!({"kind":"key","phase":"down","key":"a","code":"KeyA","keyCode":256,"modifiers":0}),
            json!({"kind":"key","phase":"down","key":"a","code":"KeyA","keyCode":65,"modifiers":16}),
            json!({"kind":"key","phase":"down","key":"a","code":"KeyA","keyCode":65,"modifiers":0,"extra":1}),
            json!({"kind":"key","phase":"down","key":"a","code":"KeyA","modifiers":0}),
        ] {
            assert!(
                serde_json::from_value::<ScreenInputEvent>(bad.clone()).is_err(),
                "expected key rejection for {bad}"
            );
        }

        // Text per-field negatives & unknown kind.
        let over_512 = "b".repeat(MAX_SCREEN_TEXT_BYTES + 1);
        for bad in [
            json!({"kind":"text","text":""}),
            json!({"kind":"text","text":over_512}),
            json!({"kind":"text","text":"ok","extra":true}),
            json!({"kind":"text"}),
            json!({"kind":"secret","text":"nope"}),
        ] {
            assert!(
                serde_json::from_value::<ScreenInputEvent>(bad.clone()).is_err(),
                "expected text rejection for {bad}"
            );
        }
    }

    #[test]
    fn screen_input_body_and_request_enforce_1_to_32_batch_bounds() {
        let one_event = ScreenInputEvent::Text {
            text: "hello".to_owned(),
        };
        let empty = ScreenInputBody::new(sample_target(), Vec::new());
        assert_eq!(empty.unwrap_err().field(), "events");

        let too_many = ScreenInputBody::new(
            sample_target(),
            vec![one_event.clone(); MAX_SCREEN_INPUT_EVENTS + 1],
        );
        assert_eq!(too_many.unwrap_err().field(), "events");

        let invalid_item = ScreenInputBody::new(
            sample_target(),
            vec![ScreenInputEvent::Text {
                text: String::new(),
            }],
        );
        assert_eq!(invalid_item.unwrap_err().field(), "text");

        let exact_32 = ScreenInputBody::new(
            sample_target(),
            vec![one_event.clone(); MAX_SCREEN_INPUT_EVENTS],
        )
        .expect("32 events accepted");
        assert_eq!(exact_32.events().len(), MAX_SCREEN_INPUT_EVENTS);
        let body_wire = serde_json::to_string(&exact_32).unwrap();
        assert_eq!(
            serde_json::from_str::<ScreenInputBody>(&body_wire).unwrap(),
            exact_32
        );

        let request = ScreenInputRequest::from_body(exact_32, sample_desktop_binding());
        let request_wire = serde_json::to_string(&request).unwrap();
        assert_eq!(
            serde_json::from_str::<ScreenInputRequest>(&request_wire).unwrap(),
            request
        );

        // Deserialization rejects empty batch, >32 batch, missing fields, unknown fields.
        assert!(
            serde_json::from_value::<ScreenInputBody>(json!({
                "target": sample_target(),
                "events": []
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<ScreenInputBody>(json!({
                "target": sample_target(),
                "events": vec![json!({"kind":"text","text":"a"}); MAX_SCREEN_INPUT_EVENTS + 1]
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<ScreenInputBody>(json!({
                "target": sample_target(),
                "events": [json!({"kind":"text","text":"a"})],
                "extra": true
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<ScreenInputRequest>(json!({
                "target": sample_target(),
                "events": [] ,
                "binding": sample_desktop_binding()
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<ScreenInputRequest>(json!({
                "target": sample_target(),
                "events": [json!({"kind":"text","text":"a"})]
            }))
            .is_err()
        );
    }
}
