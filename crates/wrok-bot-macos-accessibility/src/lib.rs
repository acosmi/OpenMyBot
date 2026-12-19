//! Narrow macOS Accessibility, window identity, code signing, and session fact boundary
//! (`spec revision R491`).
//!
//! All CoreFoundation and Accessibility objects stay on a single dedicated worker thread. Cross-
//! thread calls pass only integer handles and owned Rust data; no raw pointer escapes and no
//! `unsafe impl Send`/`Sync` is declared. On non-macOS targets every API returns
//! [`AccessibilityError::UnsupportedPlatform`].

#![cfg_attr(target_os = "macos", allow(unsafe_code))]

use core::fmt;
#[cfg(not(target_os = "macos"))]
use core::marker::PhantomData;
#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(target_os = "macos")]
mod ffi;
#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "macos")]
static OWNER_HELD: AtomicBool = AtomicBool::new(false);

/// Closed error set returned by [`AccessibilityBoundary`] without OS error strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessibilityError {
    /// Current target platform is not macOS.
    UnsupportedPlatform,
    /// Another [`AccessibilityBoundary`] owner is already active in this process.
    Busy,
    /// Current host process does not have macOS Accessibility permission.
    NotTrusted,
    /// Referenced window or AX element handle is invalid, closed, or no longer matches its PID.
    InvalidElement,
    /// Target application timed out or failed to complete the AX IPC message.
    CannotComplete,
    /// Normal-priority enumeration or observation yielded to a queued high-priority action.
    YieldedForAction,
    /// Caller supplied an invalid argument (e.g., non-positive PID or unrepresentable length).
    InvalidInput,
    /// An AX write (`AXPress` or `AXSelectedText`) returned a non-zero integer `AXError` code.
    WriteFailed {
        /// Pure integer macOS `AXError` code for bounded local diagnostic logging (no OS text).
        raw_ax_error: i32,
    },
    /// Any other closed OS or worker failure.
    Unavailable,
}

impl fmt::Display for AccessibilityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedPlatform => f.write_str("unsupported_platform"),
            Self::Busy => f.write_str("accessibility_boundary_busy"),
            Self::NotTrusted => f.write_str("accessibility_not_trusted"),
            Self::InvalidElement => f.write_str("accessibility_invalid_element"),
            Self::CannotComplete => f.write_str("accessibility_cannot_complete"),
            Self::YieldedForAction => f.write_str("accessibility_yielded_for_action"),
            Self::InvalidInput => f.write_str("accessibility_invalid_input"),
            Self::WriteFailed { raw_ax_error } => {
                write!(f, "accessibility_write_failed({raw_ax_error})")
            }
            Self::Unavailable => f.write_str("accessibility_unavailable"),
        }
    }
}

impl std::error::Error for AccessibilityError {}

/// Opaque worker-thread handle for a retained macOS AX window element.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WindowHandle(pub(crate) u64);

/// Opaque worker-thread handle for a retained macOS AX UI element.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ElementHandle(pub(crate) u64);

/// Closed OS console/lock session state derived from `CGSessionCopyCurrentDictionary`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OsSessionState {
    /// Active unlocked console session.
    Active,
    /// Console session is locked or switched off-console (fast user switch).
    Locked,
    /// Session dictionary is unavailable or terminated.
    Terminated,
}

/// Pure helper mapping `CGSessionCopyCurrentDictionary` presence and flags into [`OsSessionState`].
#[must_use]
pub const fn classify_session_flags(
    dict_present: bool,
    on_console: bool,
    screen_locked: bool,
) -> OsSessionState {
    if !dict_present {
        OsSessionState::Terminated
    } else if !on_console || screen_locked {
        OsSessionState::Locked
    } else {
        OsSessionState::Active
    }
}

/// Paired unadjusted Mach monotonic/uptime nanosecond sample (`CLOCK_MONOTONIC_RAW` & `CLOCK_UPTIME_RAW`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SleepClockSample {
    /// `clock_gettime(CLOCK_MONOTONIC_RAW)` in nanoseconds (advances during sleep, no NTP slew).
    pub monotonic_raw_ns: i128,
    /// `clock_gettime(CLOCK_UPTIME_RAW)` in nanoseconds (pauses during sleep, no NTP slew).
    pub uptime_raw_ns: i128,
}

impl SleepClockSample {
    /// Signed cumulative sleep offset (`monotonic_raw_ns - uptime_raw_ns`) in nanoseconds.
    #[must_use]
    pub const fn sleep_offset_ns(self) -> i128 {
        self.monotonic_raw_ns - self.uptime_raw_ns
    }

    /// Returns `true` when the cumulative sleep offset increased by strictly more than 1 second
    /// relative to an earlier sample.
    #[must_use]
    pub const fn sleep_detected_since(self, previous: Self) -> bool {
        self.sleep_offset_ns() - previous.sleep_offset_ns() > 1_000_000_000_i128
    }
}

/// Code-signing identity and executable path observed via Security.framework and `proc_pidpath`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeSigningIdentity {
    /// Observed process ID.
    pub pid: i32,
    /// Executable path returned by `proc_pidpath`, if available.
    pub executable_path: Option<String>,
    /// `kSecCodeInfoIdentifier`, if present.
    pub signing_identifier: Option<String>,
    /// `kSecCodeInfoTeamIdentifier`, if present.
    pub team_identifier: Option<String>,
    /// True when `SecCodeCopySigningInformation` succeeded.
    pub signing_verified: bool,
}

/// One on-screen layer-0 window owner ordered front-to-back from `CGWindowListCopyWindowInfo`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnScreenWindowOwner {
    /// Owning process ID.
    pub pid: i32,
    /// Untrusted `kCGWindowOwnerName` display string.
    pub owner_name: String,
}

/// Snapshot of one AX window enumerated for a process.
#[derive(Clone, Debug, PartialEq)]
pub struct AxWindowSnapshot {
    /// Opaque worker handle (interned via `CFEqual` for live windows).
    pub handle: WindowHandle,
    /// Owning PID.
    pub pid: i32,
    /// Optional `AXSubrole` (e.g., `"AXStandardWindow"`, `"AXDialog"`).
    pub subrole: Option<String>,
    /// Untrusted `AXTitle`.
    pub title: String,
    /// Whether `AXMinimized` is true.
    pub minimized: bool,
    /// Global window top-left X coordinate in logical points.
    pub x: f64,
    /// Global window top-left Y coordinate in logical points.
    pub y: f64,
    /// Window width in logical points.
    pub width: f64,
    /// Window height in logical points.
    pub height: f64,
    /// Display ID reported by `CGGetDisplaysWithPoint` for `(x, y)`.
    pub display_id: Option<u32>,
}

/// Revalidated metadata for an authorized live window.
#[derive(Clone, Debug, PartialEq)]
pub struct AxWindowMetadata {
    /// Current untrusted `AXTitle`.
    pub title: String,
    /// Global window top-left X coordinate in logical points.
    pub x: f64,
    /// Global window top-left Y coordinate in logical points.
    pub y: f64,
    /// Window width in logical points.
    pub width: f64,
    /// Window height in logical points.
    pub height: f64,
    /// Current display ID containing `(x, y)`.
    pub display_id: u32,
}

/// Raw AX node captured during breadth-first window tree traversal.
#[derive(Clone, PartialEq)]
pub struct AxObservedNodeRaw {
    /// Worker-retained handle for this node (for `CFEqual`, action checks, and writes).
    pub handle: ElementHandle,
    /// Parent index in [`AxObservedTree::nodes`], or `None` for the window root.
    pub parent: Option<u16>,
    /// Raw `AXRole` string.
    pub role: String,
    /// Optional raw `AXSubrole` string.
    pub subrole: Option<String>,
    /// Optional raw `AXTitle`.
    pub title: Option<String>,
    /// Optional raw `AXDescription`.
    pub description: Option<String>,
    /// Optional raw `AXValue` (always `None` when `AXSubrole == "AXSecureTextField"`).
    pub value: Option<String>,
    /// `AXEnabled` boolean.
    pub enabled: bool,
    /// `AXFocused` boolean.
    pub focused: bool,
    /// Global element X coordinate in logical points.
    pub x: f64,
    /// Global element Y coordinate in logical points.
    pub y: f64,
    /// Element width in logical points.
    pub width: f64,
    /// Element height in logical points.
    pub height: f64,
}

impl fmt::Debug for AxObservedNodeRaw {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AxObservedNodeRaw")
            .field("handle", &self.handle)
            .field("parent", &self.parent)
            .field("role", &self.role)
            .field("subrole", &self.subrole)
            .field("title_bytes", &self.title.as_ref().map(String::len))
            .field(
                "description_bytes",
                &self.description.as_ref().map(String::len),
            )
            .field("value_bytes", &self.value.as_ref().map(String::len))
            .field("enabled", &self.enabled)
            .field("focused", &self.focused)
            .finish()
    }
}

/// Breadth-first accessibility tree captured from an authorized window.
#[derive(Clone, Debug, PartialEq)]
pub struct AxObservedTree {
    /// Nodes visited in breadth-first order (`nodes[0]` is the window root).
    pub nodes: Vec<AxObservedNodeRaw>,
    /// True when node/depth/deadline/foreign-PID bounds cut traversal short.
    pub truncated: bool,
}

/// Element-level AX verification snapshot captured inside [`AxActionRecheck`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AxElementRecheck {
    /// True when `AXUIElementGetPid(element) == expected_pid`.
    pub pid_matches: bool,
    /// True when `CFEqual(AXWindow(element), authorized_window)` holds.
    pub belongs_to_window: bool,
    /// Current `AXRole` of the element.
    pub role: String,
    /// Current `AXEnabled` state of the element.
    pub enabled: bool,
}

/// Combined single-roundtrip pre-write verification snapshot returned on the high-priority queue.
///
/// OS-level trust, session, sleep-clock, hardware-idle, and frontmost-owner facts are collected
/// independently of element AX queries so screen lock, sleep, or human takeover signals are never
/// dropped when the target element becomes invalid or unresponsive.
#[derive(Clone, Debug, PartialEq)]
pub struct AxActionRecheck {
    /// Result of `AXIsProcessTrusted`.
    pub trusted: bool,
    /// Current OS session state.
    pub session_state: OsSessionState,
    /// Paired sleep clock sample.
    pub sleep_clocks: SleepClockSample,
    /// Minimum seconds since last hardware mouse/keyboard down event.
    pub hardware_idle_seconds: Result<f64, AccessibilityError>,
    /// PID owning the frontmost on-screen layer-0 window, if any.
    pub frontmost_pid: Result<Option<i32>, AccessibilityError>,
    /// Element-level PID/window/role/enabled check (skipped without AX IPC if untrusted or locked).
    pub element: Result<AxElementRecheck, AccessibilityError>,
}

/// RAII guard holding the worker's action-priority window open across pre-write recheck and write.
///
/// While at least one guard is active, normal-priority enumeration and observation steps yield
/// with [`AccessibilityError::YieldedForAction`]. Dropping the last guard automatically wakes
/// waiting normal-priority work, preventing starvation on early return or task cancellation.
pub struct ActionPriorityGuard<'a> {
    #[cfg(target_os = "macos")]
    _inner: macos::ActionPriorityInnerGuard<'a>,
    #[cfg(not(target_os = "macos"))]
    _marker: PhantomData<&'a ()>,
}

impl fmt::Debug for ActionPriorityGuard<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ActionPriorityGuard")
    }
}

/// Process-unique safe owner of the macOS Accessibility worker thread.
pub struct AccessibilityBoundary {
    #[cfg(target_os = "macos")]
    worker: Option<macos::WorkerBridge>,
}

impl AccessibilityBoundary {
    #[cfg(target_os = "macos")]
    fn worker(&self) -> Result<&macos::WorkerBridge, AccessibilityError> {
        self.worker.as_ref().ok_or(AccessibilityError::Unavailable)
    }
}

impl fmt::Debug for AccessibilityBoundary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessibilityBoundary(<worker>)")
    }
}

impl AccessibilityBoundary {
    /// Acquire the sole in-process owner of the macOS Accessibility boundary.
    ///
    /// A second concurrent acquisition returns [`AccessibilityError::Busy`]. Non-macOS targets
    /// return [`AccessibilityError::UnsupportedPlatform`].
    pub fn acquire() -> Result<Self, AccessibilityError> {
        #[cfg(target_os = "macos")]
        {
            if OWNER_HELD
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return Err(AccessibilityError::Busy);
            }
            match macos::WorkerBridge::spawn() {
                Ok(worker) => Ok(Self {
                    worker: Some(worker),
                }),
                Err(err) => {
                    OWNER_HELD.store(false, Ordering::Release);
                    Err(err)
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(AccessibilityError::UnsupportedPlatform)
        }
    }

    /// Enter a reentrant RAII action-priority window so normal enumeration/observation yields
    /// until the guard is dropped.
    #[must_use]
    pub fn enter_action_priority(&self) -> ActionPriorityGuard<'_> {
        #[cfg(target_os = "macos")]
        {
            ActionPriorityGuard {
                _inner: macos::ActionPriorityInnerGuard::new(self.worker.as_ref()),
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            ActionPriorityGuard {
                _marker: PhantomData,
            }
        }
    }

    /// Return current OS UID (`getuid`).
    pub fn current_uid(&self) -> Result<u32, AccessibilityError> {
        #[cfg(target_os = "macos")]
        {
            Ok(self.worker()?.current_uid())
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(AccessibilityError::UnsupportedPlatform)
        }
    }

    /// Read current macOS Accessibility trust state without prompting.
    pub fn is_trusted(&self) -> Result<bool, AccessibilityError> {
        #[cfg(target_os = "macos")]
        {
            self.worker()?.is_trusted()
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(AccessibilityError::UnsupportedPlatform)
        }
    }

    /// Prompt the OS for macOS Accessibility permission (`AXIsProcessTrustedWithOptions`).
    pub fn request_accessibility_permission(&self) -> Result<bool, AccessibilityError> {
        #[cfg(target_os = "macos")]
        {
            self.worker()?.request_accessibility_permission()
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(AccessibilityError::UnsupportedPlatform)
        }
    }

    /// Query current console/lock session state (`CGSessionCopyCurrentDictionary`).
    pub fn query_session_state(&self) -> Result<OsSessionState, AccessibilityError> {
        #[cfg(target_os = "macos")]
        {
            self.worker()?.query_session_state()
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(AccessibilityError::UnsupportedPlatform)
        }
    }

    /// Sample unadjusted `(CLOCK_MONOTONIC_RAW, CLOCK_UPTIME_RAW)` clocks for sleep detection.
    pub fn read_sleep_clocks(&self) -> Result<SleepClockSample, AccessibilityError> {
        #[cfg(target_os = "macos")]
        {
            self.worker()?.read_sleep_clocks()
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(AccessibilityError::UnsupportedPlatform)
        }
    }

    /// Read minimum seconds since last hardware mouse or keyboard down event.
    pub fn seconds_since_last_hardware_input(&self) -> Result<f64, AccessibilityError> {
        #[cfg(target_os = "macos")]
        {
            self.worker()?.seconds_since_last_hardware_input()
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(AccessibilityError::UnsupportedPlatform)
        }
    }

    /// Read current process code-signing identity and executable path.
    pub fn self_code_identity(&self) -> Result<CodeSigningIdentity, AccessibilityError> {
        #[cfg(target_os = "macos")]
        {
            self.worker()?.self_code_identity()
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(AccessibilityError::UnsupportedPlatform)
        }
    }

    /// Read another process's code-signing identity and executable path.
    pub fn process_code_identity(
        &self,
        _pid: i32,
    ) -> Result<CodeSigningIdentity, AccessibilityError> {
        #[cfg(target_os = "macos")]
        {
            self.worker()?.process_code_identity(_pid)
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(AccessibilityError::UnsupportedPlatform)
        }
    }

    /// Enumerate on-screen layer-0 window owners ordered front-to-back.
    pub fn list_on_screen_layer0_windows(
        &self,
    ) -> Result<Vec<OnScreenWindowOwner>, AccessibilityError> {
        #[cfg(target_os = "macos")]
        {
            self.worker()?.list_on_screen_layer0_windows()
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(AccessibilityError::UnsupportedPlatform)
        }
    }

    /// Enumerate AX windows belonging to `pid`.
    pub fn list_application_windows(
        &self,
        _pid: i32,
    ) -> Result<Vec<AxWindowSnapshot>, AccessibilityError> {
        #[cfg(target_os = "macos")]
        {
            self.worker()?.list_application_windows(_pid)
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(AccessibilityError::UnsupportedPlatform)
        }
    }

    /// Revalidate that `handle` is still live, non-minimized, owned by `expected_pid`, and on a display.
    pub fn revalidate_window(
        &self,
        _handle: WindowHandle,
        _expected_pid: i32,
    ) -> Result<AxWindowMetadata, AccessibilityError> {
        #[cfg(target_os = "macos")]
        {
            self.worker()?.revalidate_window(_handle, _expected_pid)
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(AccessibilityError::UnsupportedPlatform)
        }
    }

    /// Release one retained window handle on the worker thread.
    pub fn release_window(&self, _handle: WindowHandle) -> Result<(), AccessibilityError> {
        #[cfg(target_os = "macos")]
        {
            self.worker()?.release_window(_handle)
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(AccessibilityError::UnsupportedPlatform)
        }
    }

    /// Release a batch of retained element handles on the worker thread.
    pub fn release_elements(&self, _handles: Vec<ElementHandle>) -> Result<(), AccessibilityError> {
        #[cfg(target_os = "macos")]
        {
            self.worker()?.release_elements(_handles)
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(AccessibilityError::UnsupportedPlatform)
        }
    }

    /// Release all retained window and element handles on the worker thread.
    pub fn clear_all_handles(&self) -> Result<(), AccessibilityError> {
        #[cfg(target_os = "macos")]
        {
            self.worker()?.clear_all_handles()
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(AccessibilityError::UnsupportedPlatform)
        }
    }

    /// Capture a bounded breadth-first accessibility tree for `window`.
    pub fn observe_window_tree(
        &self,
        _window: WindowHandle,
        _expected_pid: i32,
        _max_nodes: usize,
        _max_depth: usize,
        _deadline_ms: u64,
    ) -> Result<AxObservedTree, AccessibilityError> {
        #[cfg(target_os = "macos")]
        {
            self.worker()?.observe_window_tree(
                _window,
                _expected_pid,
                _max_nodes,
                _max_depth,
                _deadline_ms,
            )
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(AccessibilityError::UnsupportedPlatform)
        }
    }

    /// Locate `needle` inside `candidates` by OS element identity (`CFEqual`).
    pub fn find_matching_element_index(
        &self,
        _needle: ElementHandle,
        _candidates: Vec<ElementHandle>,
    ) -> Result<Option<usize>, AccessibilityError> {
        #[cfg(target_os = "macos")]
        {
            self.worker()?
                .find_matching_element_index(_needle, _candidates)
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(AccessibilityError::UnsupportedPlatform)
        }
    }

    /// Query whether `element` advertises `AXPress` via `AXUIElementCopyActionNames`.
    pub fn element_supports_ax_press(
        &self,
        _element: ElementHandle,
    ) -> Result<bool, AccessibilityError> {
        #[cfg(target_os = "macos")]
        {
            self.worker()?.element_supports_ax_press(_element)
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(AccessibilityError::UnsupportedPlatform)
        }
    }

    /// Query whether `AXSelectedText` is settable on `element`.
    pub fn element_supports_insert_text(
        &self,
        _element: ElementHandle,
    ) -> Result<bool, AccessibilityError> {
        #[cfg(target_os = "macos")]
        {
            self.worker()?.element_supports_insert_text(_element)
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(AccessibilityError::UnsupportedPlatform)
        }
    }

    /// Execute the high-priority pre-write recheck roundtrip on the worker thread.
    pub fn recheck_element_for_action(
        &self,
        _element: ElementHandle,
        _window: WindowHandle,
        _expected_pid: i32,
    ) -> Result<AxActionRecheck, AccessibilityError> {
        #[cfg(target_os = "macos")]
        {
            self.worker()?
                .recheck_element_for_action(_element, _window, _expected_pid)
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(AccessibilityError::UnsupportedPlatform)
        }
    }

    /// Execute `AXPress` on `element` via the high-priority queue.
    ///
    /// When `element` is held in the worker handle table, `AXUIElementPerformAction` is invoked
    /// directly and any non-zero `AXError` (including `-25204` or `-25211`) is returned verbatim
    /// as [`AccessibilityError::WriteFailed`] without downgrading to `NotTrusted`. Once the
    /// adapter's kernel has recorded `sent`, any `Err(_)` returned here must be treated as
    /// `Unknown` (never `NotCommitted`), logging `raw_ax_error` as an integer.
    pub fn perform_ax_press(&self, _element: ElementHandle) -> Result<(), AccessibilityError> {
        #[cfg(target_os = "macos")]
        {
            self.worker()?.perform_ax_press(_element)
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(AccessibilityError::UnsupportedPlatform)
        }
    }

    /// Execute write-only `AXSelectedText` replacement on `element` via the high-priority queue.
    ///
    /// When `element` is held in the worker handle table, `AXUIElementSetAttributeValue` is
    /// invoked directly and any non-zero `AXError` (including `-25204` or `-25211`) is returned
    /// verbatim as [`AccessibilityError::WriteFailed`] without downgrading to `NotTrusted`. Once
    /// the adapter's kernel has recorded `sent`, any `Err(_)` returned here must be treated as
    /// `Unknown` (never `NotCommitted`), logging `raw_ax_error` as an integer.
    pub fn perform_insert_text(
        &self,
        _element: ElementHandle,
        _text: String,
    ) -> Result<(), AccessibilityError> {
        #[cfg(target_os = "macos")]
        {
            self.worker()?.perform_insert_text(_element, _text)
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(AccessibilityError::UnsupportedPlatform)
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for AccessibilityBoundary {
    fn drop(&mut self) {
        // Drop and join the worker thread completely before releasing the single-owner latch.
        drop(self.worker.take());
        OWNER_HELD.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_flag_classification_matches_closed_rules() {
        assert_eq!(
            classify_session_flags(false, true, false),
            OsSessionState::Terminated
        );
        assert_eq!(
            classify_session_flags(true, false, false),
            OsSessionState::Locked
        );
        assert_eq!(
            classify_session_flags(true, true, true),
            OsSessionState::Locked
        );
        assert_eq!(
            classify_session_flags(true, true, false),
            OsSessionState::Active
        );
    }

    #[test]
    fn sleep_clock_sample_detects_strictly_over_one_second_sleep_and_ignores_awake_jitter() {
        let t0 = SleepClockSample {
            monotonic_raw_ns: 100_000_000_000,
            uptime_raw_ns: 100_000_000_000,
        };
        let awake = SleepClockSample {
            monotonic_raw_ns: 110_000_000_500,
            uptime_raw_ns: 110_000_000_000,
        };
        assert!(!awake.sleep_detected_since(t0));

        let exactly_1s = SleepClockSample {
            monotonic_raw_ns: 111_000_000_000,
            uptime_raw_ns: 110_000_000_000,
        };
        assert!(!exactly_1s.sleep_detected_since(t0));

        let slept_2s = SleepClockSample {
            monotonic_raw_ns: 112_000_000_001,
            uptime_raw_ns: 110_000_000_000,
        };
        assert!(slept_2s.sleep_detected_since(t0));

        // Long-running Macs legitimately accumulate >24h of prior sleep; detection must depend
        // strictly on the delta between samples, never on an upper bound on cumulative offset.
        let thirty_days_ns: i128 = 30 * 86_400 * 1_000_000_000;
        let baseline_after_long_uptime = SleepClockSample {
            monotonic_raw_ns: thirty_days_ns + 500_000_000_000,
            uptime_raw_ns: 500_000_000_000,
        };
        assert!(baseline_after_long_uptime.sleep_offset_ns() > 86_400_000_000_000_i128);
        let awake_after_long_uptime = SleepClockSample {
            monotonic_raw_ns: baseline_after_long_uptime.monotonic_raw_ns + 5_000_000_000,
            uptime_raw_ns: baseline_after_long_uptime.uptime_raw_ns + 5_000_000_000,
        };
        assert!(!awake_after_long_uptime.sleep_detected_since(baseline_after_long_uptime));
        let exact_1s_after_long_uptime = SleepClockSample {
            monotonic_raw_ns: baseline_after_long_uptime.monotonic_raw_ns + 2_000_000_000,
            uptime_raw_ns: baseline_after_long_uptime.uptime_raw_ns + 1_000_000_000,
        };
        assert!(!exact_1s_after_long_uptime.sleep_detected_since(baseline_after_long_uptime));
        let slept_after_long_uptime = SleepClockSample {
            monotonic_raw_ns: baseline_after_long_uptime.monotonic_raw_ns + 2_000_000_001,
            uptime_raw_ns: baseline_after_long_uptime.uptime_raw_ns + 1_000_000_000,
        };
        assert!(slept_after_long_uptime.sleep_detected_since(baseline_after_long_uptime));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn single_owner_enforces_busy_and_reads_basic_os_facts() {
        let boundary = AccessibilityBoundary::acquire().expect("first owner succeeds");
        assert_eq!(
            AccessibilityBoundary::acquire().unwrap_err(),
            AccessibilityError::Busy
        );
        let uid = boundary.current_uid().expect("uid");
        assert!(uid < u32::MAX);
        let s1 = boundary.read_sleep_clocks().expect("sleep clocks 1");
        let s2 = boundary.read_sleep_clocks().expect("sleep clocks 2");
        assert!(!s2.sleep_detected_since(s1));
        let session = boundary.query_session_state().expect("session state");
        assert!(matches!(
            session,
            OsSessionState::Active | OsSessionState::Locked | OsSessionState::Terminated
        ));
        let self_id = boundary.self_code_identity().expect("self identity");
        assert!(self_id.pid > 0);
        assert!(self_id.executable_path.is_some());

        // Verify RAII action-priority guard is reentrant and cleanly unblocks normal work on drop.
        {
            let _g1 = boundary.enter_action_priority();
            let _g2 = boundary.enter_action_priority();
            assert_eq!(
                boundary.list_application_windows(self_id.pid).unwrap_err(),
                AccessibilityError::YieldedForAction
            );
        }
        // Normal-priority request succeeds after guards drop.
        let _ = boundary.self_code_identity().expect("unblocked after drop");

        // Two-thread concurrency regression: rapid action-priority drop must never lose a
        // Condvar wakeup for concurrent normal-priority requests.
        std::thread::scope(|s| {
            let b = &boundary;
            let t_prio = s.spawn(move || {
                for _ in 0..100 {
                    let guard = b.enter_action_priority();
                    std::thread::yield_now();
                    drop(guard);
                }
            });
            let t_normal = s.spawn(move || {
                for _ in 0..100 {
                    b.release_window(WindowHandle(u64::MAX))
                        .expect("normal request completes without lost wakeup");
                }
            });
            t_prio.join().expect("priority thread");
            t_normal.join().expect("normal thread");
        });
        drop(boundary);

        // Re-acquiring after drop succeeds cleanly.
        let reacquired = AccessibilityBoundary::acquire().expect("second owner after drop");
        drop(reacquired);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn write_status_mapping_preserves_every_nonzero_ax_error_for_unknown_classification() {
        assert_eq!(macos::map_ax_write_status(0), Ok(()));
        for code in [-25204, -25211, -25202, -25205, -25212] {
            assert_eq!(
                macos::map_ax_write_status(code),
                Err(AccessibilityError::WriteFailed { raw_ax_error: code })
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn cf_number_and_boolean_values_project_without_extra_framework_symbols() {
        macos::assert_cf_value_conversion_rules();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn symbol_guard_rejects_disallowed_symbol_in_temp_rlib() {
        use std::path::PathBuf;
        use std::process::Command;

        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let script = manifest_dir
            .join("../../tools/check-macos-native-symbols.sh")
            .canonicalize()
            .expect("symbol guard script");
        let tmp_dir =
            std::env::temp_dir().join(format!("wrok-macos-ax-symguard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).expect("temp dir");

        let c_src = tmp_dir.join("bad.c");
        let obj = tmp_dir.join("bad.o");
        let rlib = tmp_dir.join("libbad.rlib");
        std::fs::write(
            &c_src,
            "extern int AXUIElementPostKeyboardEvent(void *e, int c, int k, int d);\n\
             int trigger_disallowed(void *e) { return AXUIElementPostKeyboardEvent(e, 0, 0, 1); }\n",
        )
        .expect("write c stub");

        let cc = Command::new("/usr/bin/cc")
            .args(["-c", "-o"])
            .arg(&obj)
            .arg(&c_src)
            .status()
            .expect("invoke cc");
        assert!(cc.success(), "cc failed");

        let ar = Command::new("/usr/bin/ar")
            .args(["rcs"])
            .arg(&rlib)
            .arg(&obj)
            .status()
            .expect("invoke ar");
        assert!(ar.success(), "ar failed");

        let out = Command::new("/bin/bash")
            .arg(&script)
            .arg(&rlib)
            .output()
            .expect("run symbol guard");
        let _ = std::fs::remove_dir_all(&tmp_dir);

        assert!(
            !out.status.success(),
            "symbol guard unexpectedly accepted disallowed symbol"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("disallowed undefined symbols")
                && stderr.contains("_AXUIElementPostKeyboardEvent"),
            "unexpected stderr: {stderr}"
        );
    }

    #[cfg(target_os = "macos")]
    #[ignore = "run inside an isolated untrusted macOS .app bundle where AXIsProcessTrusted() == false"]
    #[test]
    fn untrusted_host_process_returns_not_trusted_on_read_and_write() {
        let boundary = AccessibilityBoundary::acquire().expect("owner");
        assert!(!boundary.is_trusted().expect("is_trusted"));
        let pid = i32::try_from(std::process::id()).expect("pid");
        assert_eq!(
            boundary.list_application_windows(pid).unwrap_err(),
            AccessibilityError::NotTrusted
        );
        assert_eq!(
            boundary.perform_ax_press(ElementHandle(1)).unwrap_err(),
            AccessibilityError::NotTrusted
        );
        assert_eq!(
            boundary
                .perform_insert_text(ElementHandle(1), "hi".to_owned())
                .unwrap_err(),
            AccessibilityError::NotTrusted
        );
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn non_macos_returns_unsupported_platform() {
        assert_eq!(
            AccessibilityBoundary::acquire().unwrap_err(),
            AccessibilityError::UnsupportedPlatform
        );
    }
}
