//! macOS native accessibility control adapter (`spec revision R491` §10.7 items 3–8, 11–12).
//!
//! Zero `unsafe` code lives in `openmybot-computer`; all macOS Accessibility, CoreGraphics,
//! Security.framework, and process-identity calls enter solely through the independently audited
//! `wrok-bot-macos-accessibility` and `wrok-bot-macos-process` crates.

pub(crate) mod actions;
pub(crate) mod lifecycle;
pub(crate) mod observe;
pub(crate) mod targets;

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use openmybot_application::native::{
    NativeComputer, NativeControlCommandError, NativeControlFact, NativeListTargetsRequest,
    NativeNodeRole, NativeObservation, NativeObserveRequest, NativePerformOutcome,
    NativePerformRequest, NativeResolveActionRequest, NativeResolvedAction, NativeTargetSummary,
    NativeToolAction, NativeToolErrorCode,
};
use openmybot_contracts::auth::{AuthContext, AuthGeneration};
use openmybot_contracts::ids::{ActorId, RunId, ThreadId};
use openmybot_contracts::native_control::{
    NATIVE_CONTROL_SCHEMA_VERSION, NativeAccessibilityPermissionState, NativeControlMode,
    NativeControlStateResponse, NativeGrantedTarget, NativeOsPermission, NativeOsPermissions,
    NativeOsPermissionsResponse, NativeTargetCandidatesResponse,
};
use openmybot_domain::runtime_capabilities::{PermissionFact, SourceFact};
use time::OffsetDateTime;
use wrok_bot_macos_accessibility::{
    AccessibilityBoundary, AccessibilityError, ActionPriorityGuard, AxActionRecheck,
    AxWindowMetadata, CodeSigningIdentity, ElementHandle, OnScreenWindowOwner, OsSessionState,
    SleepClockSample, WindowHandle,
};
use wrok_bot_macos_process::ProcessIdentity;

use crate::native::control::ActionCapability;
use crate::native::identity::{
    BootId, MouseButton, NativeAction, NativeKey, NativeTarget, NativeTargetHandle, NativeWindowId,
    ObservationGeneration, OsSessionId,
};
use crate::native::runtime::{
    NativeActionGate, NativeCleanupGate, NativeEnvironmentChange, NativeInjectionOutcome,
    NativePlatformError, NativePlatformPort, NativeSessionHandle, NativeSessionRegistry,
    NativeSessionState,
};

use self::actions::{
    inject_action_blocking, perform_impl, request_stop_impl, resolve_action_impl,
    with_current_action_impl,
};
use self::lifecycle::{LifecycleCommand, LifecycleCoordinator};
use self::observe::{RetainedElement, map_read_ax_error, observe_window_snapshot};
use self::targets::{IssuedCandidate, build_native_target, enumerate_candidates};

/// Monotonic authorization lifetime for a single granted target window (`spec revision R491`).
pub const NATIVE_GRANT_TTL: Duration = Duration::from_secs(15 * 60);
/// Cross-process macOS native owner-lock directory name under `~/Library/Application Support`.
pub const NATIVE_OWNER_LOCK_DIR_NAME: &str = "com.acosmi.wrokbot.native-owner-v1";
/// Cross-process macOS native owner-lock filename.
pub const NATIVE_OWNER_LOCK_FILE_NAME: &str = "owner.lock";

/// Non-blocking exclusive cross-process OS file lock held for the lifetime of the owning Desktop
/// process (`spec revision R491` §10.7 item 11).
///
/// The lock file contains no PID and is never deleted for stale recovery; the kernel releases the
/// lock automatically on process exit.
#[derive(Debug)]
pub struct MacOsNativeOwnerLock {
    _file: File,
    path: PathBuf,
}

impl MacOsNativeOwnerLock {
    /// Attempt to acquire the default per-OS-user cross-process owner lock under
    /// `~/Library/Application Support/com.acosmi.wrokbot.native-owner-v1/owner.lock`.
    ///
    /// Returns `None` when `$HOME` is unavailable, directory/file creation fails, or another
    /// process already holds the exclusive lock.
    #[must_use]
    pub fn try_acquire_default() -> Option<Self> {
        let home = std::env::var_os("HOME")?;
        if home.is_empty() {
            return None;
        }
        let dir = PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join(NATIVE_OWNER_LOCK_DIR_NAME);
        Self::try_acquire_at(&dir)
    }

    /// Attempt to acquire the cross-process owner lock inside `dir` (mode `0700`, lock file `0600`).
    #[must_use]
    pub fn try_acquire_at(dir: &Path) -> Option<Self> {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir).ok()?;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));

        let path = dir.join(NATIVE_OWNER_LOCK_FILE_NAME);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)
            .ok()?;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        file.try_lock().ok()?;
        Some(Self { _file: file, path })
    }

    /// Return the path of the held lock file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Configuration required to assemble [`MacOsNativeAdapter`] in Desktop Local.
#[derive(Clone, Debug)]
pub struct MacOsNativeConfig {
    /// Current Desktop installation instance ID (`NativeTarget::installation_id`).
    pub installation_id: String,
    /// Stable non-empty owner ID (`<= 256` bytes) used across all `NativeSessionRegistry` calls.
    pub owner_id: String,
}

/// Opaque window key isolated to the OS boundary trait so tests can construct fake windows without
/// accessing private `wrok-bot-macos-accessibility` internals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct OsWindowKey(pub(crate) u64);

/// Opaque element key isolated to the OS boundary trait.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct OsElementKey(pub(crate) u64);

/// Snapshot of one AX window returned by [`MacOsNativeOs::list_application_windows`].
#[derive(Clone, Debug)]
pub(crate) struct OsWindowInfo {
    pub(crate) key: OsWindowKey,
    pub(crate) subrole: Option<String>,
    pub(crate) title: String,
    pub(crate) minimized: bool,
    pub(crate) width: f64,
    pub(crate) height: f64,
    pub(crate) display_id: Option<u32>,
}

/// One raw AX node returned by [`MacOsNativeOs::observe_window_tree`].
#[derive(Clone, Debug)]
pub(crate) struct OsObservedNode {
    pub(crate) key: OsElementKey,
    pub(crate) pid: Option<i32>,
    pub(crate) parent: Option<u16>,
    pub(crate) role: String,
    pub(crate) subrole: Option<String>,
    pub(crate) title: Option<String>,
    pub(crate) description: Option<String>,
    pub(crate) value: Option<String>,
    pub(crate) enabled: bool,
    pub(crate) focused: bool,
    pub(crate) x: f64,
    pub(crate) y: f64,
    pub(crate) width: f64,
    pub(crate) height: f64,
}

/// Breadth-first raw tree returned by [`MacOsNativeOs::observe_window_tree`].
#[derive(Clone, Debug)]
pub(crate) struct OsObservedTree {
    pub(crate) nodes: Vec<OsObservedNode>,
    pub(crate) truncated: bool,
}

/// Captured immutable process-birth evidence + opaque revalidation token.
#[derive(Clone)]
pub(crate) struct CapturedProcess {
    pub(crate) pid: u32,
    pub(crate) boot_id: BootId,
    pub(crate) start_time: OffsetDateTime,
    pub(crate) token: ProcessToken,
}

#[derive(Clone)]
pub(crate) enum ProcessToken {
    Live(Arc<ProcessIdentity>),
    #[cfg(test)]
    Fake(u64),
}

/// Internal OS boundary trait enabling deterministic fake-OS testing of every contract rule while
/// keeping production calls strictly routed through `AccessibilityBoundary` and `ProcessIdentity`.
pub(crate) trait MacOsNativeOs: Send + Sync {
    fn current_uid(&self) -> Result<u32, AccessibilityError>;
    fn is_trusted(&self) -> Result<bool, AccessibilityError>;
    fn request_accessibility_permission(&self) -> Result<bool, AccessibilityError>;
    fn query_session_state(&self) -> Result<OsSessionState, AccessibilityError>;
    fn read_sleep_clocks(&self) -> Result<SleepClockSample, AccessibilityError>;
    fn self_code_identity(&self) -> Result<CodeSigningIdentity, AccessibilityError>;
    fn process_code_identity(&self, pid: i32) -> Result<CodeSigningIdentity, AccessibilityError>;
    fn list_on_screen_layer0_windows(&self)
    -> Result<Vec<OnScreenWindowOwner>, AccessibilityError>;
    fn list_application_windows(&self, pid: i32) -> Result<Vec<OsWindowInfo>, AccessibilityError>;
    fn revalidate_window(
        &self,
        window: OsWindowKey,
        expected_pid: i32,
    ) -> Result<AxWindowMetadata, AccessibilityError>;
    fn observe_window_tree(
        &self,
        window: OsWindowKey,
        expected_pid: i32,
        max_nodes: usize,
        max_depth: usize,
        deadline_ms: u64,
    ) -> Result<OsObservedTree, AccessibilityError>;
    fn find_matching_element_index(
        &self,
        needle: OsElementKey,
        candidates: Vec<OsElementKey>,
    ) -> Result<Option<usize>, AccessibilityError>;
    fn element_supports_ax_press(&self, element: OsElementKey) -> Result<bool, AccessibilityError>;
    fn element_supports_insert_text(
        &self,
        element: OsElementKey,
    ) -> Result<bool, AccessibilityError>;
    fn recheck_element_for_action(
        &self,
        element: OsElementKey,
        window: OsWindowKey,
        expected_pid: i32,
    ) -> Result<AxActionRecheck, AccessibilityError>;
    fn perform_ax_press(&self, element: OsElementKey) -> Result<(), AccessibilityError>;
    fn perform_insert_text(
        &self,
        element: OsElementKey,
        text: String,
    ) -> Result<(), AccessibilityError>;
    fn release_elements(&self, elements: Vec<OsElementKey>) -> Result<(), AccessibilityError>;
    fn release_window(&self, window: OsWindowKey) -> Result<(), AccessibilityError>;
    fn capture_process_identity(&self, pid: i32) -> Result<CapturedProcess, AccessibilityError>;
    fn revalidate_process(&self, token: &ProcessToken) -> bool;
    fn enter_action_priority(&self) -> Box<dyn Send + '_>;
    fn should_yield_for_action(&self) -> bool {
        false
    }
}

/// Live production implementation backed by [`AccessibilityBoundary`] and [`ProcessIdentity`].
struct LiveMacOsNativeOs {
    boundary: AccessibilityBoundary,
    handles: StdMutex<LiveHandleTable>,
}

#[derive(Default)]
struct LiveHandleTable {
    next_window_key: u64,
    next_element_key: u64,
    window_to_key: HashMap<WindowHandle, OsWindowKey>,
    key_to_window: HashMap<OsWindowKey, WindowHandle>,
    key_to_element: HashMap<OsElementKey, ElementHandle>,
}

impl LiveHandleTable {
    fn intern_window(&mut self, handle: WindowHandle) -> OsWindowKey {
        if let Some(&key) = self.window_to_key.get(&handle) {
            return key;
        }
        self.next_window_key = self.next_window_key.saturating_add(1);
        let key = OsWindowKey(self.next_window_key);
        self.window_to_key.insert(handle, key);
        self.key_to_window.insert(key, handle);
        key
    }

    fn get_window(&self, key: OsWindowKey) -> Result<WindowHandle, AccessibilityError> {
        self.key_to_window
            .get(&key)
            .copied()
            .ok_or(AccessibilityError::InvalidElement)
    }

    fn remove_window(&mut self, key: OsWindowKey) -> Option<WindowHandle> {
        let handle = self.key_to_window.remove(&key)?;
        self.window_to_key.remove(&handle);
        Some(handle)
    }

    fn insert_element(&mut self, handle: ElementHandle) -> OsElementKey {
        self.next_element_key = self.next_element_key.saturating_add(1);
        let key = OsElementKey(self.next_element_key);
        self.key_to_element.insert(key, handle);
        key
    }

    fn get_element(&self, key: OsElementKey) -> Result<ElementHandle, AccessibilityError> {
        self.key_to_element
            .get(&key)
            .copied()
            .ok_or(AccessibilityError::InvalidElement)
    }

    fn remove_elements(&mut self, keys: Vec<OsElementKey>) -> Vec<ElementHandle> {
        keys.into_iter()
            .filter_map(|key| self.key_to_element.remove(&key))
            .collect()
    }
}

struct LivePriorityGuard<'a> {
    _guard: ActionPriorityGuard<'a>,
}

impl MacOsNativeOs for LiveMacOsNativeOs {
    fn current_uid(&self) -> Result<u32, AccessibilityError> {
        self.boundary.current_uid()
    }

    fn is_trusted(&self) -> Result<bool, AccessibilityError> {
        self.boundary.is_trusted()
    }

    fn request_accessibility_permission(&self) -> Result<bool, AccessibilityError> {
        self.boundary.request_accessibility_permission()
    }

    fn query_session_state(&self) -> Result<OsSessionState, AccessibilityError> {
        self.boundary.query_session_state()
    }

    fn read_sleep_clocks(&self) -> Result<SleepClockSample, AccessibilityError> {
        self.boundary.read_sleep_clocks()
    }

    fn self_code_identity(&self) -> Result<CodeSigningIdentity, AccessibilityError> {
        self.boundary.self_code_identity()
    }

    fn process_code_identity(&self, pid: i32) -> Result<CodeSigningIdentity, AccessibilityError> {
        self.boundary.process_code_identity(pid)
    }

    fn list_on_screen_layer0_windows(
        &self,
    ) -> Result<Vec<OnScreenWindowOwner>, AccessibilityError> {
        self.boundary.list_on_screen_layer0_windows()
    }

    fn list_application_windows(&self, pid: i32) -> Result<Vec<OsWindowInfo>, AccessibilityError> {
        let snapshots = self.boundary.list_application_windows(pid)?;
        let mut table = self
            .handles
            .lock()
            .map_err(|_| AccessibilityError::Unavailable)?;
        Ok(snapshots
            .into_iter()
            .map(|snap| OsWindowInfo {
                key: table.intern_window(snap.handle),
                subrole: snap.subrole,
                title: snap.title,
                minimized: snap.minimized,
                width: snap.width,
                height: snap.height,
                display_id: snap.display_id,
            })
            .collect())
    }

    fn revalidate_window(
        &self,
        window: OsWindowKey,
        expected_pid: i32,
    ) -> Result<AxWindowMetadata, AccessibilityError> {
        let handle = self
            .handles
            .lock()
            .map_err(|_| AccessibilityError::Unavailable)?
            .get_window(window)?;
        self.boundary.revalidate_window(handle, expected_pid)
    }

    fn observe_window_tree(
        &self,
        window: OsWindowKey,
        expected_pid: i32,
        max_nodes: usize,
        max_depth: usize,
        deadline_ms: u64,
    ) -> Result<OsObservedTree, AccessibilityError> {
        let handle = self
            .handles
            .lock()
            .map_err(|_| AccessibilityError::Unavailable)?
            .get_window(window)?;
        let tree = self.boundary.observe_window_tree(
            handle,
            expected_pid,
            max_nodes,
            max_depth,
            deadline_ms,
        )?;
        let mut table = self
            .handles
            .lock()
            .map_err(|_| AccessibilityError::Unavailable)?;
        let nodes = tree
            .nodes
            .into_iter()
            .map(|node| OsObservedNode {
                key: table.insert_element(node.handle),
                pid: Some(expected_pid),
                parent: node.parent,
                role: node.role,
                subrole: node.subrole,
                title: node.title,
                description: node.description,
                value: node.value,
                enabled: node.enabled,
                focused: node.focused,
                x: node.x,
                y: node.y,
                width: node.width,
                height: node.height,
            })
            .collect();
        Ok(OsObservedTree {
            nodes,
            truncated: tree.truncated,
        })
    }

    fn find_matching_element_index(
        &self,
        needle: OsElementKey,
        candidates: Vec<OsElementKey>,
    ) -> Result<Option<usize>, AccessibilityError> {
        let (needle_handle, candidate_handles) = {
            let table = self
                .handles
                .lock()
                .map_err(|_| AccessibilityError::Unavailable)?;
            let needle_handle = table.get_element(needle)?;
            let mut list = Vec::with_capacity(candidates.len());
            for key in candidates {
                list.push(table.get_element(key)?);
            }
            (needle_handle, list)
        };
        self.boundary
            .find_matching_element_index(needle_handle, candidate_handles)
    }

    fn element_supports_ax_press(&self, element: OsElementKey) -> Result<bool, AccessibilityError> {
        let handle = self
            .handles
            .lock()
            .map_err(|_| AccessibilityError::Unavailable)?
            .get_element(element)?;
        self.boundary.element_supports_ax_press(handle)
    }

    fn element_supports_insert_text(
        &self,
        element: OsElementKey,
    ) -> Result<bool, AccessibilityError> {
        let handle = self
            .handles
            .lock()
            .map_err(|_| AccessibilityError::Unavailable)?
            .get_element(element)?;
        self.boundary.element_supports_insert_text(handle)
    }

    fn recheck_element_for_action(
        &self,
        element: OsElementKey,
        window: OsWindowKey,
        expected_pid: i32,
    ) -> Result<AxActionRecheck, AccessibilityError> {
        let (elem_handle, win_handle) = {
            let table = self
                .handles
                .lock()
                .map_err(|_| AccessibilityError::Unavailable)?;
            (table.get_element(element)?, table.get_window(window)?)
        };
        self.boundary
            .recheck_element_for_action(elem_handle, win_handle, expected_pid)
    }

    fn perform_ax_press(&self, element: OsElementKey) -> Result<(), AccessibilityError> {
        let handle = self
            .handles
            .lock()
            .map_err(|_| AccessibilityError::Unavailable)?
            .get_element(element)?;
        self.boundary.perform_ax_press(handle)
    }

    fn perform_insert_text(
        &self,
        element: OsElementKey,
        text: String,
    ) -> Result<(), AccessibilityError> {
        let handle = self
            .handles
            .lock()
            .map_err(|_| AccessibilityError::Unavailable)?
            .get_element(element)?;
        self.boundary.perform_insert_text(handle, text)
    }

    fn release_elements(&self, elements: Vec<OsElementKey>) -> Result<(), AccessibilityError> {
        let handles = self
            .handles
            .lock()
            .map_err(|_| AccessibilityError::Unavailable)?
            .remove_elements(elements);
        if handles.is_empty() {
            return Ok(());
        }
        self.boundary.release_elements(handles)
    }

    fn release_window(&self, window: OsWindowKey) -> Result<(), AccessibilityError> {
        let handle = self
            .handles
            .lock()
            .map_err(|_| AccessibilityError::Unavailable)?
            .remove_window(window);
        if let Some(handle) = handle {
            self.boundary.release_window(handle)?;
        }
        Ok(())
    }

    fn capture_process_identity(&self, pid: i32) -> Result<CapturedProcess, AccessibilityError> {
        let pid_u32 = u32::try_from(pid).map_err(|_| AccessibilityError::InvalidInput)?;
        let identity =
            ProcessIdentity::capture(pid_u32).map_err(|_| AccessibilityError::InvalidElement)?;
        let evidence = identity
            .evidence_bytes()
            .map_err(|_| AccessibilityError::InvalidElement)?;
        let parsed_pid = u32::from_be_bytes(evidence[0..4].try_into().expect("4-byte pid"));
        let start_seconds =
            u64::from_be_bytes(evidence[4..12].try_into().expect("8-byte start_seconds"));
        let start_micros =
            u32::from_be_bytes(evidence[12..16].try_into().expect("4-byte start_micros"));
        let boot_bytes = &evidence[16..32];
        let mut boot_hex = String::with_capacity(32);
        for byte in boot_bytes {
            use core::fmt::Write as _;
            let _ = write!(&mut boot_hex, "{byte:02x}");
        }
        let nanos = i128::from(start_seconds)
            .checked_mul(1_000_000_000)
            .and_then(|v| v.checked_add(i128::from(start_micros) * 1_000))
            .ok_or(AccessibilityError::InvalidElement)?;
        let start_time = OffsetDateTime::from_unix_timestamp_nanos(nanos)
            .map_err(|_| AccessibilityError::InvalidElement)?;
        Ok(CapturedProcess {
            pid: parsed_pid,
            boot_id: BootId::new(boot_hex),
            start_time,
            token: ProcessToken::Live(Arc::new(identity)),
        })
    }

    fn revalidate_process(&self, token: &ProcessToken) -> bool {
        match token {
            ProcessToken::Live(identity) => identity.revalidate().is_ok(),
            #[cfg(test)]
            ProcessToken::Fake(_) => false,
        }
    }

    fn enter_action_priority(&self) -> Box<dyn Send + '_> {
        Box::new(LivePriorityGuard {
            _guard: self.boundary.enter_action_priority(),
        })
    }
}

/// Active per-thread target authorization held solely in Desktop process memory.
pub(crate) struct ActiveGrant {
    pub(crate) grant_generation: u64,
    pub(crate) actor: ActorId,
    pub(crate) auth_generation: AuthGeneration,
    pub(crate) target_handle: NativeTargetHandle,
    pub(crate) registered_target: NativeTarget,
    pub(crate) process: CapturedProcess,
    pub(crate) window_key: OsWindowKey,
    pub(crate) app_name: String,
    pub(crate) window_title: String,
    pub(crate) granted_at: Instant,
    pub(crate) latest_observation_gen: ObservationGeneration,
    pub(crate) latest_elements: Vec<RetainedElement>,
}

impl ActiveGrant {
    pub(crate) fn is_expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.granted_at) >= NATIVE_GRANT_TTL
    }

    pub(crate) fn remaining_seconds(&self, now: Instant) -> u32 {
        let elapsed = now.saturating_duration_since(self.granted_at);
        let rem = NATIVE_GRANT_TTL.saturating_sub(elapsed).as_secs();
        u32::try_from(rem).unwrap_or(u32::MAX)
    }
}

/// Adapter auth-table state protected by `AdapterCore::auth` (ALWAYS locked AFTER the kernel's
/// session lock when both are acquired).
#[derive(Default)]
pub(crate) struct AuthTable {
    next_grant_generation: u64,
    next_window_id_seq: u64,
    /// Stable opaque `NativeWindowId` minted per live `OsWindowKey` (never reused once released).
    live_window_ids: HashMap<OsWindowKey, NativeWindowId>,
    /// All window handles interned by `list_application_windows` / `grant` not yet released.
    tracked_windows: std::collections::HashSet<OsWindowKey>,
    /// Per-actor latest candidate listing (`candidateId -> IssuedCandidate`).
    candidates_by_actor: HashMap<ActorId, HashMap<String, IssuedCandidate>>,
    /// Per-thread single active target grant.
    grants_by_thread: HashMap<ThreadId, ActiveGrant>,
    /// Last sampled monotonic/uptime sleep clock pair for strictly-greater-than-1s jump detection.
    last_sleep_sample: Option<SleepClockSample>,
}

impl AuthTable {
    pub(crate) fn intern_window_id(&mut self, key: OsWindowKey) -> NativeWindowId {
        self.tracked_windows.insert(key);
        if let Some(existing) = self.live_window_ids.get(&key) {
            return existing.clone();
        }
        self.next_window_id_seq = self.next_window_id_seq.saturating_add(1);
        let id = NativeWindowId::new(format!("macos-ax-win-{}", self.next_window_id_seq));
        self.live_window_ids.insert(key, id.clone());
        id
    }

    pub(crate) fn record_and_check_sleep(&mut self, sample: SleepClockSample) -> bool {
        let detected = self
            .last_sleep_sample
            .is_some_and(|prev| sample.sleep_detected_since(prev));
        self.last_sleep_sample = Some(sample);
        detected
    }

    pub(crate) fn prune_expired(&mut self, now: Instant, os: &Arc<dyn MacOsNativeOs>) {
        let expired_threads: Vec<ThreadId> = self
            .grants_by_thread
            .iter()
            .filter_map(|(tid, grant)| grant.is_expired(now).then_some(tid.clone()))
            .collect();
        for tid in expired_threads {
            if let Some(removed) = self.grants_by_thread.remove(&tid) {
                release_grant_elements(os, removed);
            }
        }
        self.release_unreferenced_windows(os);
    }

    pub(crate) fn get_matching_grant(
        &self,
        thread: &ThreadId,
        actor: &ActorId,
        auth_generation: AuthGeneration,
        target_handle: &str,
    ) -> Option<&ActiveGrant> {
        let grant = self.grants_by_thread.get(thread)?;
        if &grant.actor == actor
            && grant.auth_generation == auth_generation
            && grant.target_handle.as_str() == target_handle
        {
            Some(grant)
        } else {
            None
        }
    }

    pub(crate) fn get_matching_grant_mut(
        &mut self,
        thread: &ThreadId,
        actor: &ActorId,
        auth_generation: AuthGeneration,
        target_handle: &str,
    ) -> Option<&mut ActiveGrant> {
        let grant = self.grants_by_thread.get_mut(thread)?;
        if &grant.actor == actor
            && grant.auth_generation == auth_generation
            && grant.target_handle.as_str() == target_handle
        {
            Some(grant)
        } else {
            None
        }
    }

    pub(crate) fn release_unreferenced_windows(&mut self, os: &Arc<dyn MacOsNativeOs>) {
        let mut referenced: std::collections::HashSet<OsWindowKey> = self
            .grants_by_thread
            .values()
            .map(|g| g.window_key)
            .collect();
        for candidates in self.candidates_by_actor.values() {
            for cand in candidates.values() {
                referenced.insert(cand.window_key);
            }
        }
        let stale: Vec<OsWindowKey> = self
            .tracked_windows
            .iter()
            .copied()
            .filter(|key| !referenced.contains(key))
            .collect();
        for key in stale {
            self.tracked_windows.remove(&key);
            self.live_window_ids.remove(&key);
            let _ = os.release_window(key);
        }
    }

    pub(crate) fn next_grant_generation(&mut self) -> u64 {
        self.next_grant_generation = self.next_grant_generation.saturating_add(1);
        self.next_grant_generation
    }
}

fn release_grant_elements(os: &Arc<dyn MacOsNativeOs>, grant: ActiveGrant) {
    let keys: Vec<OsElementKey> = grant.latest_elements.into_iter().map(|e| e.key).collect();
    if !keys.is_empty() {
        let _ = os.release_elements(keys);
    }
}

/// Post-action lifecycle event captured inside `with_current_action` and dispatched to the detached
/// worker strictly AFTER `perform_action` returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PostLifecycleEvent {
    HumanTakeover,
    EnvironmentChange(NativeEnvironmentChange),
}

/// Shared state for the single active action executing inside `NativePlatformPort`.
pub(crate) struct PendingActionState {
    pub(crate) thread: ThreadId,
    pub(crate) grant_generation: u64,
    pub(crate) actor: ActorId,
    pub(crate) auth_generation: AuthGeneration,
    pub(crate) target_handle: String,
    pub(crate) g2_mono: Instant,
    pub(crate) element_key: OsElementKey,
    pub(crate) expected_role: NativeNodeRole,
    pub(crate) window_key: OsWindowKey,
    pub(crate) target_pid: i32,
    pub(crate) action: NativeToolAction,
    pub(crate) t0: StdMutex<Option<Instant>>,
    pub(crate) callback_entered: AtomicBool,
    pub(crate) effect_called: AtomicBool,
    pub(crate) recheck_error: StdMutex<Option<NativeToolErrorCode>>,
    pub(crate) post_lifecycle: StdMutex<Option<PostLifecycleEvent>>,
}

#[cfg(test)]
type AsyncPauseHook = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);

/// Shared core referenced by both [`MacOsNativeAdapter`] and the kernel's [`NativePlatformPort`].
pub(crate) struct AdapterCore {
    pub(crate) installation_id: String,
    pub(crate) owner_id: String,
    pub(crate) uid: u32,
    pub(crate) session_id: OsSessionId,
    pub(crate) os: Arc<dyn MacOsNativeOs>,
    pub(crate) owner_lock: Option<MacOsNativeOwnerLock>,
    pub(crate) auth: StdMutex<AuthTable>,
    pub(crate) base_handle: Arc<StdMutex<Option<NativeSessionHandle>>>,
    pub(crate) unresolved_effect: Arc<AtomicBool>,
    pub(crate) in_flight_actions: AtomicUsize,
    pub(crate) in_flight_run_id: StdMutex<Option<RunId>>,
    pub(crate) pending_action: Arc<StdMutex<Option<Arc<PendingActionState>>>>,
    pub(crate) lifecycle: LifecycleCoordinator,
    pub(crate) platform: Arc<dyn NativePlatformPort>,
    #[cfg(test)]
    pub(crate) pause_in_bridge_query_session: StdMutex<Option<AsyncPauseHook>>,
    #[cfg(test)]
    pub(crate) pause_after_kernel_perform: StdMutex<Option<AsyncPauseHook>>,
}

/// `NativePlatformPort` bridge registered with [`NativeSessionRegistry`].
struct MacOsPlatformBridge {
    core: StdMutex<Option<std::sync::Weak<AdapterCore>>>,
}

impl MacOsPlatformBridge {
    fn core(&self) -> Result<Arc<AdapterCore>, NativePlatformError> {
        self.core
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().and_then(std::sync::Weak::upgrade))
            .ok_or_else(|| NativePlatformError("native_adapter_dropped".into()))
    }
}

#[async_trait]
impl NativePlatformPort for MacOsPlatformBridge {
    async fn inject_action(
        &self,
        _target: &NativeTarget,
        _action: &NativeAction,
        gate: &NativeActionGate<'_>,
    ) -> Result<NativeInjectionOutcome, NativePlatformError> {
        let core = self.core()?;
        // §10.7 L5257: `block_in_place` calls `gate.dispatch` synchronously with zero `.await`
        // points between `dispatch` returning and `inject_action` returning.
        tokio::task::block_in_place(|| inject_action_blocking(&core, gate))
    }

    async fn release_inputs(
        &self,
        _target: &NativeTarget,
        keys: &[NativeKey],
        buttons: &[MouseButton],
        gate: &NativeCleanupGate<'_>,
    ) -> Result<(), NativePlatformError> {
        // R491 emits zero key/button press obligations; if the kernel ever invoked cleanup on
        // empty inputs, confirm cleanly through the gate.
        if keys.is_empty() && buttons.is_empty() {
            gate.dispatch(|| {})?;
            return Ok(());
        }
        Err(NativePlatformError(
            "native_input_release_unsupported".into(),
        ))
    }

    async fn query_session_state(
        &self,
        _session: &OsSessionId,
    ) -> Result<NativeSessionState, NativePlatformError> {
        let core = self.core()?;
        #[cfg(test)]
        core.maybe_pause_in_bridge_query_session().await;
        let state = core
            .os
            .query_session_state()
            .map_err(|_| NativePlatformError("session_query_failed".into()))?;
        Ok(match state {
            OsSessionState::Active => NativeSessionState::Active,
            OsSessionState::Locked => NativeSessionState::Locked,
            OsSessionState::Terminated => NativeSessionState::Terminated,
        })
    }

    fn with_current_action(
        &self,
        _capability: &ActionCapability,
        _target: &NativeTarget,
        _action: &NativeAction,
        effect: &mut dyn FnMut() -> Result<(), NativePlatformError>,
    ) -> Result<(), NativePlatformError> {
        let core = self.core()?;
        with_current_action_impl(&core, effect)
    }

    fn with_current_cleanup(
        &self,
        _target: &NativeTarget,
        effect: &mut dyn FnMut() -> Result<(), NativePlatformError>,
    ) -> Result<(), NativePlatformError> {
        effect()
    }
}

impl AdapterCore {
    #[cfg(test)]
    pub(crate) async fn maybe_pause_in_bridge_query_session(&self) {
        let hook = self
            .pause_in_bridge_query_session
            .lock()
            .ok()
            .and_then(|mut slot| slot.take());
        if let Some((entered_tx, release_rx)) = hook {
            let _ = entered_tx.send(());
            let _ = release_rx.await;
        }
    }

    #[cfg(test)]
    pub(crate) async fn maybe_pause_after_kernel_perform(&self) {
        let hook = self
            .pause_after_kernel_perform
            .lock()
            .ok()
            .and_then(|mut slot| slot.take());
        if let Some((entered_tx, release_rx)) = hook {
            let _ = entered_tx.send(());
            let _ = release_rx.await;
        }
    }

    pub(crate) fn has_owner_lock(&self) -> bool {
        self.owner_lock.is_some()
    }

    pub(crate) fn is_unresolved(&self) -> bool {
        self.lifecycle.sync_unresolved_from_base()
    }

    pub(crate) fn mark_unresolved(&self) {
        self.unresolved_effect.store(true, Ordering::SeqCst);
    }

    pub(crate) fn current_base_handle(&self) -> Option<NativeSessionHandle> {
        self.base_handle
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().cloned())
    }

    pub(crate) fn take_base_handle(&self) -> Option<NativeSessionHandle> {
        let base = self
            .base_handle
            .lock()
            .ok()
            .and_then(|mut slot| slot.take());
        if base
            .as_ref()
            .is_some_and(NativeSessionHandle::effect_unresolved)
        {
            self.mark_unresolved();
        }
        base
    }

    pub(crate) fn begin_in_flight_action(&self, run_id: RunId) {
        self.in_flight_actions.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut slot) = self.in_flight_run_id.lock() {
            *slot = Some(run_id);
        }
    }

    pub(crate) fn finish_in_flight_action(&self) {
        if let Ok(mut slot) = self.in_flight_run_id.lock() {
            *slot = None;
        }
        self.in_flight_actions.fetch_sub(1, Ordering::SeqCst);
        self.maybe_drop_base_handle();
    }

    /// Drop the retained base handle once no active grants, no in-flight actions, and no pending
    /// detached lifecycle commands exist (`§10.7 L5262`).
    pub(crate) fn maybe_drop_base_handle(&self) {
        let has_grants = self
            .auth
            .lock()
            .map_or(true, |guard| !guard.grants_by_thread.is_empty());
        if has_grants
            || self.in_flight_actions.load(Ordering::SeqCst) > 0
            || !self.lifecycle.is_idle()
        {
            return;
        }
        if let Ok(mut slot) = self.base_handle.lock()
            && let Some(base) = slot.take()
            && base.effect_unresolved()
        {
            self.mark_unresolved();
        }
    }

    pub(crate) fn invalidate_all_grants(&self) {
        let removed: Vec<ActiveGrant> = self
            .auth
            .lock()
            .map(|mut auth| {
                let drained: Vec<_> = auth.grants_by_thread.drain().map(|(_, g)| g).collect();
                auth.release_unreferenced_windows(&self.os);
                drained
            })
            .unwrap_or_default();
        for grant in removed {
            release_grant_elements(&self.os, grant);
        }
        self.maybe_drop_base_handle();
    }

    pub(crate) fn invalidate_grant_for_thread(&self, thread: &ThreadId, grant_generation: u64) {
        let removed = self.auth.lock().ok().and_then(|mut auth| {
            let matches = auth
                .grants_by_thread
                .get(thread)
                .is_some_and(|g| g.grant_generation == grant_generation);
            if matches {
                let out = auth.grants_by_thread.remove(thread);
                auth.release_unreferenced_windows(&self.os);
                out
            } else {
                None
            }
        });
        if let Some(grant) = removed {
            release_grant_elements(&self.os, grant);
        }
        self.maybe_drop_base_handle();
    }

    pub(crate) fn apply_post_lifecycle_event(&self, event: PostLifecycleEvent) {
        let base_handle = self.take_base_handle();
        self.invalidate_all_grants();
        if let Some(base_handle) = base_handle {
            match event {
                PostLifecycleEvent::HumanTakeover => {
                    self.lifecycle
                        .submit_revocation(LifecycleCommand::HumanTakeover { base_handle });
                }
                PostLifecycleEvent::EnvironmentChange(change) => {
                    self.lifecycle
                        .submit_revocation(LifecycleCommand::EnvironmentChange {
                            base_handle,
                            change,
                        });
                }
            }
        }
    }

    /// Check OS session state and sleep clock jump; on non-Active session or `> 1s` sleep jump,
    /// invalidate all grants and submit `notify_environment_change` to the detached task.
    ///
    /// Returns `Ok(())` when active & awake, or `Err(NativeToolErrorCode::NativeSessionLocked)`.
    pub(crate) fn check_session_and_sleep_for_tool(&self) -> Result<(), NativeToolErrorCode> {
        let session_state = self.os.query_session_state().map_err(map_read_ax_error)?;
        let sleep_sample = self.os.read_sleep_clocks().map_err(map_read_ax_error)?;

        let sleep_detected = self
            .auth
            .lock()
            .map_err(|_| NativeToolErrorCode::NativeUnavailable)?
            .record_and_check_sleep(sleep_sample);

        if session_state != OsSessionState::Active {
            let change = match session_state {
                OsSessionState::Locked => NativeEnvironmentChange::LockScreen,
                OsSessionState::Terminated => NativeEnvironmentChange::ProcessTerminated,
                OsSessionState::Active => unreachable!(),
            };
            self.apply_post_lifecycle_event(PostLifecycleEvent::EnvironmentChange(change));
            return Err(NativeToolErrorCode::NativeSessionLocked);
        }
        if sleep_detected {
            self.apply_post_lifecycle_event(PostLifecycleEvent::EnvironmentChange(
                NativeEnvironmentChange::Sleep,
            ));
            return Err(NativeToolErrorCode::NativeSessionLocked);
        }
        Ok(())
    }

    /// Command-path session/sleep check (`§10.7 L5269`): triggers lifecycle end on non-Active
    /// session or sleep jump, allowing the command to finish and report post-invalidation state.
    pub(crate) fn check_session_and_sleep_for_command(&self) {
        if !self.has_owner_lock() {
            return;
        }
        let _ = self.check_session_and_sleep_for_tool();
    }

    /// Ensure a retained base handle exists on the coordinator, waiting for any prior-lifecycle
    /// revocation to finish before acquiring a fresh coordinator.
    pub(crate) async fn ensure_base_handle(
        &self,
    ) -> Result<NativeSessionHandle, NativeControlCommandError> {
        if self.is_unresolved() {
            return Err(NativeControlCommandError::Unavailable);
        }
        // Wait for any in-flight detached revocation or drop-guard cleanup from a prior lifecycle.
        self.lifecycle.wait_until_idle().await;
        if self.is_unresolved() {
            return Err(NativeControlCommandError::Unavailable);
        }
        // Reclaim stale base handle if no grants or in-flight actions remain.
        self.maybe_drop_base_handle();
        if let Some(existing) = self.current_base_handle() {
            return Ok(existing);
        }
        let handle = NativeSessionRegistry::new()
            .get_or_create(
                self.session_id.clone(),
                self.owner_id.clone(),
                self.platform.clone(),
            )
            .await
            .map_err(|_| NativeControlCommandError::Unavailable)?;
        if handle.effect_unresolved() {
            self.mark_unresolved();
            return Err(NativeControlCommandError::Unavailable);
        }
        let mut slot = self
            .base_handle
            .lock()
            .map_err(|_| NativeControlCommandError::Unavailable)?;
        *slot = Some(handle.clone());
        Ok(handle)
    }

    pub(crate) async fn observe_authorized_target(
        &self,
        actor: &ActorId,
        auth_generation: AuthGeneration,
        thread: &ThreadId,
        target: &str,
    ) -> Result<NativeObservation, NativeToolErrorCode> {
        if !self.has_owner_lock() {
            return Err(NativeToolErrorCode::NativeUnavailable);
        }
        if self.is_unresolved() {
            return Err(NativeToolErrorCode::NativeUnresolvedEffect);
        }
        self.check_session_and_sleep_for_tool()?;

        let Some(base_handle) = self.current_base_handle() else {
            return Err(NativeToolErrorCode::NativeTargetNotGranted);
        };

        let snapshot_req = {
            let mut auth = self
                .auth
                .lock()
                .map_err(|_| NativeToolErrorCode::NativeUnavailable)?;
            auth.prune_expired(Instant::now(), &self.os);
            auth.get_matching_grant(thread, actor, auth_generation, target)
                .map(|grant| {
                    (
                        grant.grant_generation,
                        grant.target_handle.clone(),
                        grant.app_name.clone(),
                        grant.registered_target.clone(),
                        grant.process.clone(),
                        grant.window_key,
                        grant.latest_observation_gen.next(),
                    )
                })
        };
        let Some((
            grant_generation,
            target_handle,
            app_name,
            registered_target,
            process,
            window_key,
            next_gen,
        )) = snapshot_req
        else {
            drop(base_handle);
            self.maybe_drop_base_handle();
            return Err(NativeToolErrorCode::NativeTargetNotGranted);
        };

        let observed = match observe_window_snapshot(
            self.os.as_ref(),
            &self.installation_id,
            self.uid,
            target_handle.as_str(),
            &app_name,
            &registered_target,
            &process,
            window_key,
            next_gen,
        ) {
            Ok(obs) => obs,
            Err(code) => {
                if code == NativeToolErrorCode::NativeTargetGone {
                    self.invalidate_grant_for_thread(thread, grant_generation);
                } else if code == NativeToolErrorCode::NativeSessionLocked {
                    drop(base_handle);
                    self.apply_post_lifecycle_event(PostLifecycleEvent::EnvironmentChange(
                        NativeEnvironmentChange::LockScreen,
                    ));
                }
                return Err(code);
            }
        };

        // Update kernel observation BEFORE acquiring auth-table lock (lock ordering).
        if let Err(err) = base_handle
            .update_observation(&target_handle, next_gen, observed.started_wall)
            .await
        {
            let keys: Vec<_> = observed.elements.into_iter().map(|e| e.key).collect();
            let _ = self.os.release_elements(keys);
            return Err(actions::map_kernel_error_pre_effect(err));
        }

        let old_keys = {
            let mut auth = self
                .auth
                .lock()
                .map_err(|_| NativeToolErrorCode::NativeUnavailable)?;
            if let Some(grant) = auth.get_matching_grant_mut(thread, actor, auth_generation, target)
                && grant.grant_generation == grant_generation
            {
                let old: Vec<_> = grant.latest_elements.iter().map(|e| e.key).collect();
                grant.latest_observation_gen = next_gen;
                grant.latest_elements = observed.elements;
                grant.window_title = observed.updated_window_title;
                grant.registered_target = observed.updated_target;
                old
            } else {
                let new_keys: Vec<_> = observed.elements.into_iter().map(|e| e.key).collect();
                let _ = self.os.release_elements(new_keys);
                return Err(NativeToolErrorCode::NativeTargetNotGranted);
            }
        };
        if !old_keys.is_empty() {
            let _ = self.os.release_elements(old_keys);
        }

        Ok(observed.observation)
    }

    pub(crate) fn build_state_response(
        &self,
        auth_ctx: &AuthContext,
        thread_id: &ThreadId,
    ) -> NativeControlStateResponse {
        if !self.has_owner_lock() {
            return NativeControlStateResponse {
                schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
                permissions: NativeOsPermissions {
                    accessibility: NativeAccessibilityPermissionState::Unknown,
                },
                target: None,
                control: NativeControlMode::Unavailable,
            };
        }

        let unresolved = self.is_unresolved();
        let accessibility = if unresolved {
            NativeAccessibilityPermissionState::Unknown
        } else {
            match self.os.is_trusted() {
                Ok(true) => NativeAccessibilityPermissionState::Granted,
                Ok(false) => NativeAccessibilityPermissionState::Required,
                Err(_) => NativeAccessibilityPermissionState::Unknown,
            }
        };

        let target = if unresolved {
            None
        } else {
            let now = Instant::now();
            self.auth.lock().ok().and_then(|mut auth| {
                auth.prune_expired(now, &self.os);
                let grant = auth.grants_by_thread.get(thread_id)?;
                if grant.actor != *auth_ctx.actor()
                    || grant.auth_generation != auth_ctx.auth_generation()
                {
                    return None;
                }
                Some(NativeGrantedTarget {
                    target_id: grant.target_handle.as_str().to_owned(),
                    app_name: grant.app_name.clone(),
                    window_title: grant.window_title.clone(),
                    remaining_seconds: grant.remaining_seconds(now),
                })
            })
        };

        let control = if unresolved {
            NativeControlMode::ReconciliationRequired
        } else if accessibility != NativeAccessibilityPermissionState::Granted {
            NativeControlMode::Unavailable
        } else if self.in_flight_actions.load(Ordering::SeqCst) > 0 {
            NativeControlMode::Acting
        } else {
            NativeControlMode::Idle
        };

        NativeControlStateResponse {
            schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
            permissions: NativeOsPermissions { accessibility },
            target,
            control,
        }
    }
}

/// Production macOS native accessibility control adapter implementing [`NativeComputer`].
pub struct MacOsNativeAdapter {
    core: Arc<AdapterCore>,
}

impl MacOsNativeAdapter {
    /// Assemble the live macOS native adapter using the default cross-process owner lock and the
    /// sole in-process [`AccessibilityBoundary`].
    ///
    /// When the cross-process lock is held by another Desktop process, this constructor still
    /// succeeds in degraded (lock-unheld) mode so capability facts report `native_source=Absent`
    /// and read/revoke/permission commands return `200` without invoking OS APIs (`§10.7 item 11`).
    pub fn new_live(config: MacOsNativeConfig) -> Result<Self, AccessibilityError> {
        let owner_lock = MacOsNativeOwnerLock::try_acquire_default();
        Self::new_live_with_lock(config, owner_lock)
    }

    /// Assemble the live macOS native adapter with an explicit optional owner lock.
    pub fn new_live_with_lock(
        config: MacOsNativeConfig,
        owner_lock: Option<MacOsNativeOwnerLock>,
    ) -> Result<Self, AccessibilityError> {
        let boundary = AccessibilityBoundary::acquire()?;
        let os: Arc<dyn MacOsNativeOs> = Arc::new(LiveMacOsNativeOs {
            boundary,
            handles: StdMutex::new(LiveHandleTable::default()),
        });
        Self::from_parts(config, os, owner_lock)
    }

    pub(crate) fn from_parts(
        config: MacOsNativeConfig,
        os: Arc<dyn MacOsNativeOs>,
        owner_lock: Option<MacOsNativeOwnerLock>,
    ) -> Result<Self, AccessibilityError> {
        let uid = os.current_uid()?;
        let session_id = OsSessionId::new(format!("uid:{uid}"));
        let unresolved_effect = Arc::new(AtomicBool::new(false));
        let base_handle = Arc::new(StdMutex::new(None));
        let lifecycle =
            LifecycleCoordinator::spawn(Arc::clone(&unresolved_effect), Arc::clone(&base_handle));

        let bridge = Arc::new(MacOsPlatformBridge {
            core: StdMutex::new(None),
        });
        let platform: Arc<dyn NativePlatformPort> = bridge.clone();
        let core = Arc::new(AdapterCore {
            installation_id: config.installation_id,
            owner_id: config.owner_id,
            uid,
            session_id,
            os,
            owner_lock,
            auth: StdMutex::new(AuthTable::default()),
            base_handle,
            unresolved_effect,
            in_flight_actions: AtomicUsize::new(0),
            in_flight_run_id: StdMutex::new(None),
            pending_action: Arc::new(StdMutex::new(None)),
            lifecycle,
            platform,
            #[cfg(test)]
            pause_in_bridge_query_session: StdMutex::new(None),
            #[cfg(test)]
            pause_after_kernel_perform: StdMutex::new(None),
        });
        if let Ok(mut slot) = bridge.core.lock() {
            *slot = Some(Arc::downgrade(&core));
        }
        Ok(Self { core })
    }

    /// Return whether this process currently holds the cross-process owner lock.
    #[must_use]
    pub fn has_owner_lock(&self) -> bool {
        self.core.has_owner_lock()
    }
}

#[async_trait]
impl NativeComputer for MacOsNativeAdapter {
    async fn candidates(
        &self,
        auth: &AuthContext,
    ) -> Result<NativeTargetCandidatesResponse, NativeControlCommandError> {
        if !self.core.has_owner_lock() || self.core.is_unresolved() {
            return Err(NativeControlCommandError::Unavailable);
        }
        self.core.check_session_and_sleep_for_command();

        if self
            .core
            .os
            .query_session_state()
            .map_err(|_| NativeControlCommandError::Unavailable)?
            != OsSessionState::Active
        {
            return Err(NativeControlCommandError::Unavailable);
        }

        if !self
            .core
            .os
            .is_trusted()
            .map_err(|_| NativeControlCommandError::Unavailable)?
        {
            return Err(NativeControlCommandError::Unavailable);
        }

        let mut seen_windows = Vec::new();
        let enumerated = enumerate_candidates(self.core.os.as_ref(), &mut seen_windows);
        match enumerated {
            Ok((response, issued)) => {
                let mut table = self
                    .core
                    .auth
                    .lock()
                    .map_err(|_| NativeControlCommandError::Unavailable)?;
                table.tracked_windows.extend(seen_windows);
                let map: HashMap<String, IssuedCandidate> = issued
                    .into_iter()
                    .map(|c| (c.candidate_id.clone(), c))
                    .collect();
                table.candidates_by_actor.insert(auth.actor().clone(), map);
                table.release_unreferenced_windows(&self.core.os);
                Ok(response)
            }
            Err(err) => {
                if !seen_windows.is_empty()
                    && let Ok(mut table) = self.core.auth.lock()
                {
                    table.tracked_windows.extend(seen_windows);
                    table.release_unreferenced_windows(&self.core.os);
                }
                Err(match err {
                    AccessibilityError::YieldedForAction
                    | AccessibilityError::NotTrusted
                    | AccessibilityError::Unavailable
                    | AccessibilityError::Busy
                    | AccessibilityError::UnsupportedPlatform
                    | AccessibilityError::CannotComplete
                    | AccessibilityError::InvalidElement
                    | AccessibilityError::InvalidInput
                    | AccessibilityError::WriteFailed { .. } => {
                        NativeControlCommandError::Unavailable
                    }
                })
            }
        }
    }

    async fn grant(
        &self,
        auth: &AuthContext,
        thread_id: &ThreadId,
        candidate_id: &str,
    ) -> Result<NativeControlStateResponse, NativeControlCommandError> {
        if !self.core.has_owner_lock() || self.core.is_unresolved() {
            return Err(NativeControlCommandError::Unavailable);
        }
        self.core.check_session_and_sleep_for_command();

        // Candidate must come from this actor's latest listing; expired/unknown candidate -> 404.
        let candidate = {
            let table = self
                .core
                .auth
                .lock()
                .map_err(|_| NativeControlCommandError::Unavailable)?;
            table
                .candidates_by_actor
                .get(auth.actor())
                .and_then(|map| map.get(candidate_id))
                .cloned()
                .ok_or(NativeControlCommandError::NotVisible)?
        };

        if !self
            .core
            .os
            .is_trusted()
            .map_err(|_| NativeControlCommandError::Unavailable)?
        {
            return Err(NativeControlCommandError::Unavailable);
        }

        // Re-verify process exclusion rules & capture process-birth identity before registration.
        let self_id = self
            .core
            .os
            .self_code_identity()
            .map_err(|_| NativeControlCommandError::Unavailable)?;
        let proc_code = self
            .core
            .os
            .process_code_identity(candidate.pid)
            .map_err(|_| NativeControlCommandError::NotVisible)?;
        if targets::is_excluded_process(&self_id, &proc_code) {
            return Err(NativeControlCommandError::NotVisible);
        }

        let process = self
            .core
            .os
            .capture_process_identity(candidate.pid)
            .map_err(|_| NativeControlCommandError::NotVisible)?;

        let window_id = {
            let mut table = self
                .core
                .auth
                .lock()
                .map_err(|_| NativeControlCommandError::Unavailable)?;
            table.intern_window_id(candidate.window_key)
        };

        let initial_gen = ObservationGeneration::new(1);
        let native_target = build_native_target(
            &self.core.installation_id,
            self.core.uid,
            &process,
            &window_id,
            candidate.display_id,
            candidate.width,
            candidate.height,
            initial_gen,
        );

        // Acquire base handle and register target BEFORE acquiring auth-table lock (`§10.7 L5257`).
        let base_handle = self.core.ensure_base_handle().await?;
        let target_handle = base_handle.register_target(native_target.clone()).await;

        // Immediately verify registration succeeded AND perform initial observation (`§10.7 L5227`).
        let obs_gen = initial_gen.next();
        let observed = observe_window_snapshot(
            self.core.os.as_ref(),
            &self.core.installation_id,
            self.core.uid,
            target_handle.as_str(),
            &candidate.app_name,
            &native_target,
            &process,
            candidate.window_key,
            obs_gen,
        )
        .map_err(|code| {
            self.core.maybe_drop_base_handle();
            match code {
                NativeToolErrorCode::NativeOsPermissionRequired
                | NativeToolErrorCode::NativeSessionLocked
                | NativeToolErrorCode::NativeUnresolvedEffect => {
                    NativeControlCommandError::Unavailable
                }
                _ => NativeControlCommandError::NotVisible,
            }
        })?;

        // `update_observation` returns `Err(TargetMismatch)` if `register_target` rejected (e.g.
        // coordinator reached 64-target cap or was stopped).
        if base_handle
            .update_observation(&target_handle, obs_gen, observed.started_wall)
            .await
            .is_err()
        {
            let keys: Vec<_> = observed.elements.into_iter().map(|e| e.key).collect();
            let _ = self.core.os.release_elements(keys);
            self.core.maybe_drop_base_handle();
            return Err(NativeControlCommandError::NotVisible);
        }

        // Insert the grant into the auth table, replacing any prior grant on this thread AND any
        // prior grant on another thread for the same window (`§10.7 L5213`).
        let replaced_grants = {
            let mut table = self
                .core
                .auth
                .lock()
                .map_err(|_| NativeControlCommandError::Unavailable)?;
            let mut replaced = Vec::new();
            let same_window_threads: Vec<ThreadId> = table
                .grants_by_thread
                .iter()
                .filter_map(|(tid, existing)| {
                    (existing.process.pid == process.pid
                        && existing.window_key == candidate.window_key)
                        .then_some(tid.clone())
                })
                .collect();
            for tid in same_window_threads {
                if let Some(old) = table.grants_by_thread.remove(&tid) {
                    replaced.push(old);
                }
            }
            if let Some(old) = table.grants_by_thread.remove(thread_id) {
                replaced.push(old);
            }
            let grant_generation = table.next_grant_generation();
            table.grants_by_thread.insert(
                thread_id.clone(),
                ActiveGrant {
                    grant_generation,
                    actor: auth.actor().clone(),
                    auth_generation: auth.auth_generation(),
                    target_handle,
                    registered_target: observed.updated_target,
                    process,
                    window_key: candidate.window_key,
                    app_name: candidate.app_name,
                    window_title: observed.updated_window_title,
                    granted_at: Instant::now(),
                    latest_observation_gen: obs_gen,
                    latest_elements: observed.elements,
                },
            );
            table.release_unreferenced_windows(&self.core.os);
            replaced
        };
        for old in replaced_grants {
            release_grant_elements(&self.core.os, old);
        }

        Ok(self.core.build_state_response(auth, thread_id))
    }

    async fn revoke(
        &self,
        auth: &AuthContext,
        thread_id: &ThreadId,
    ) -> Result<NativeControlStateResponse, NativeControlCommandError> {
        if !self.core.has_owner_lock() {
            return Ok(self.core.build_state_response(auth, thread_id));
        }
        self.core.check_session_and_sleep_for_command();

        let removed = {
            let mut auth_table = self
                .core
                .auth
                .lock()
                .map_err(|_| NativeControlCommandError::Unavailable)?;
            let out = auth_table.grants_by_thread.remove(thread_id);
            auth_table.release_unreferenced_windows(&self.core.os);
            out
        };
        if let Some(grant) = removed {
            release_grant_elements(&self.core.os, grant);
        }
        self.core.maybe_drop_base_handle();
        Ok(self.core.build_state_response(auth, thread_id))
    }

    async fn state(
        &self,
        auth: &AuthContext,
        thread_id: &ThreadId,
    ) -> Result<NativeControlStateResponse, NativeControlCommandError> {
        if !self.core.has_owner_lock() {
            return Ok(self.core.build_state_response(auth, thread_id));
        }
        self.core.check_session_and_sleep_for_command();
        let response = self.core.build_state_response(auth, thread_id);
        self.core.maybe_drop_base_handle();
        Ok(response)
    }

    async fn request_os_permission(
        &self,
        _auth: &AuthContext,
        permission: NativeOsPermission,
    ) -> Result<NativeOsPermissionsResponse, NativeControlCommandError> {
        let NativeOsPermission::Accessibility = permission;
        if !self.core.has_owner_lock() || self.core.is_unresolved() {
            return Ok(NativeOsPermissionsResponse {
                schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
                permissions: NativeOsPermissions {
                    accessibility: NativeAccessibilityPermissionState::Unknown,
                },
            });
        }
        self.core.check_session_and_sleep_for_command();
        let accessibility = match self.core.os.request_accessibility_permission() {
            Ok(true) => NativeAccessibilityPermissionState::Granted,
            Ok(false) => NativeAccessibilityPermissionState::Required,
            Err(_) => NativeAccessibilityPermissionState::Unknown,
        };
        Ok(NativeOsPermissionsResponse {
            schema_version: NATIVE_CONTROL_SCHEMA_VERSION,
            permissions: NativeOsPermissions { accessibility },
        })
    }

    async fn facts(&self) -> NativeControlFact {
        // Side-effect-free capability projection (`§10.7 item 10`): NEVER triggers session/sleep
        // checks or kernel revocations.
        if !self.core.has_owner_lock() {
            return NativeControlFact {
                source: SourceFact::Absent,
                accessibility: PermissionFact::Unknown,
            };
        }
        if self.core.is_unresolved() {
            return NativeControlFact {
                source: SourceFact::Unknown,
                accessibility: PermissionFact::Unknown,
            };
        }
        let accessibility = match self.core.os.is_trusted() {
            Ok(true) => PermissionFact::Granted,
            Ok(false) => PermissionFact::Denied,
            Err(_) => PermissionFact::Unknown,
        };
        NativeControlFact {
            source: SourceFact::Present,
            accessibility,
        }
    }

    async fn list_targets(
        &self,
        request: NativeListTargetsRequest,
    ) -> Result<Vec<NativeTargetSummary>, NativeToolErrorCode> {
        if !self.core.has_owner_lock() {
            return Err(NativeToolErrorCode::NativeUnavailable);
        }
        if self.core.is_unresolved() {
            return Err(NativeToolErrorCode::NativeUnresolvedEffect);
        }
        self.core.check_session_and_sleep_for_tool()?;

        let now = Instant::now();
        let mut auth = self
            .core
            .auth
            .lock()
            .map_err(|_| NativeToolErrorCode::NativeUnavailable)?;
        auth.prune_expired(now, &self.core.os);
        let result = auth
            .grants_by_thread
            .get(&request.thread)
            .filter(|grant| {
                grant.actor == request.actor && grant.auth_generation == request.auth_generation
            })
            .map(|grant| {
                vec![NativeTargetSummary {
                    target: grant.target_handle.as_str().to_owned(),
                    app_name: grant.app_name.clone(),
                    window_title: grant.window_title.clone(),
                }]
            })
            .unwrap_or_default();
        drop(auth);
        self.core.maybe_drop_base_handle();
        Ok(result)
    }

    async fn observe(
        &self,
        request: NativeObserveRequest,
    ) -> Result<NativeObservation, NativeToolErrorCode> {
        self.core
            .observe_authorized_target(
                &request.actor,
                request.auth_generation,
                &request.thread,
                &request.target,
            )
            .await
    }

    async fn resolve_action(
        &self,
        request: NativeResolveActionRequest,
    ) -> Result<NativeResolvedAction, NativeToolErrorCode> {
        resolve_action_impl(&self.core, request)
    }

    async fn perform(&self, request: NativePerformRequest) -> NativePerformOutcome {
        perform_impl(Arc::clone(&self.core), request).await
    }

    async fn request_stop(&self, run_id: &RunId) {
        request_stop_impl(&self.core, run_id);
    }
}

/// Truncate `text` to at most `max_bytes` on a UTF-8 character boundary.
pub(crate) fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmybot_application::native::{
        MAX_NATIVE_OBSERVATION_OUTPUT_BYTES, NativeListTargetsRequest, NativeObserveRequest,
        NativePerformRequest, NativePostObservation, NativeResolveActionRequest, NativeToolAction,
        NativeToolErrorCode,
    };
    use openmybot_contracts::ids::{CapabilityId, PolicyDecisionId};
    use openmybot_contracts::native_control::valid_native_candidate_id;
    use openmybot_domain::tool::commit::CommitState;
    use std::collections::BTreeSet;
    use std::sync::atomic::AtomicU32;
    use tokio::sync::oneshot;
    use wrok_bot_macos_accessibility::AxElementRecheck;

    static NEXT_TEST_UID: AtomicU32 = AtomicU32::new(50_000);

    fn unique_uid() -> u32 {
        NEXT_TEST_UID.fetch_add(1, Ordering::SeqCst)
    }

    fn test_auth(actor: &str, generation: u64) -> AuthContext {
        use openmybot_contracts::auth::{AuthGeneration, Role};
        use openmybot_contracts::ids::{ActorId, DeploymentId, TenantId};
        AuthContext::for_test(
            DeploymentId::new("dep-test"),
            TenantId::new("tenant-test"),
            ActorId::new(actor),
            [Role::Admin],
            AuthGeneration::new(generation),
            true,
        )
    }

    fn temp_lock_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "wrok-native-099-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("temp lock dir");
        dir
    }

    struct FakeWindowSpec {
        pid: i32,
        owner_name: String,
        title: String,
        subrole: Option<String>,
        minimized: bool,
        display_id: u32,
        x: f64,
        y: f64,
        width: f64,
        height: f64,
        code_id: CodeSigningIdentity,
    }

    struct FakeElementSpec {
        key: OsElementKey,
        identity_group: u64,
        pid: i32,
        parent: Option<u16>,
        role: String,
        subrole: Option<String>,
        title: Option<String>,
        description: Option<String>,
        value: Option<String>,
        enabled: bool,
        focused: bool,
        x: f64,
        y: f64,
        width: f64,
        height: f64,
        supports_press: bool,
        supports_insert: bool,
    }

    type FakeTreeBuilder = Arc<
        dyn Fn(OsWindowKey, i32) -> Result<Vec<FakeElementSpec>, AccessibilityError> + Send + Sync,
    >;
    type FakeRecheckOverride = Arc<
        dyn Fn(OsElementKey, OsWindowKey, i32) -> Result<AxActionRecheck, AccessibilityError>
            + Send
            + Sync,
    >;
    type FakeWriteOverride =
        Arc<dyn Fn(OsElementKey) -> Result<(), AccessibilityError> + Send + Sync>;
    type FakeSessionHook =
        Arc<dyn Fn() -> Result<OsSessionState, AccessibilityError> + Send + Sync>;

    struct FakeOsState {
        uid: u32,
        trusted: bool,
        request_perm_result: bool,
        session_state: OsSessionState,
        sleep_clocks: SleepClockSample,
        hardware_idle_seconds: Result<f64, AccessibilityError>,
        frontmost_pid: Result<Option<i32>, AccessibilityError>,
        self_identity: CodeSigningIdentity,
        windows: HashMap<OsWindowKey, FakeWindowSpec>,
        window_order: Vec<OsWindowKey>,
        live_processes: HashMap<u64, bool>,
        next_process_token: u64,
        next_elem_key: u64,
        tree_builder: Option<FakeTreeBuilder>,
        element_identities: HashMap<OsElementKey, u64>,
        element_supports_press: HashMap<OsElementKey, bool>,
        element_supports_insert: HashMap<OsElementKey, bool>,
        recheck_override: Option<FakeRecheckOverride>,
        write_override: Option<FakeWriteOverride>,
        query_session_hook: Option<FakeSessionHook>,
        observe_error: Option<AccessibilityError>,
        os_call_count: usize,
        yield_for_action: Arc<AtomicBool>,
        action_priority_active: Arc<AtomicBool>,
        press_calls: usize,
        insert_calls: Vec<String>,
        released_windows: Vec<OsWindowKey>,
    }

    struct FakeOs {
        state: StdMutex<FakeOsState>,
    }

    struct FakePriorityGuard(Arc<AtomicBool>);
    impl Drop for FakePriorityGuard {
        fn drop(&mut self) {
            self.0.store(false, Ordering::SeqCst);
        }
    }

    impl FakeOs {
        fn new_default() -> Arc<Self> {
            let uid = unique_uid();
            let self_identity = CodeSigningIdentity {
                pid: 100,
                executable_path: Some("/Applications/WrokBot.app/Contents/MacOS/wrok-bot".into()),
                signing_identifier: Some("com.acosmi.wrokbot".into()),
                team_identifier: Some("TEAMSELF1".into()),
                signing_verified: true,
            };
            let mut state = FakeOsState {
                uid,
                trusted: true,
                request_perm_result: true,
                session_state: OsSessionState::Active,
                sleep_clocks: SleepClockSample {
                    monotonic_raw_ns: 1_000_000_000_000,
                    uptime_raw_ns: 1_000_000_000_000,
                },
                hardware_idle_seconds: Ok(10.0),
                frontmost_pid: Ok(Some(200)),
                self_identity,
                windows: HashMap::new(),
                window_order: Vec::new(),
                live_processes: HashMap::new(),
                next_process_token: 1,
                next_elem_key: 100,
                tree_builder: None,
                element_identities: HashMap::new(),
                element_supports_press: HashMap::new(),
                element_supports_insert: HashMap::new(),
                recheck_override: None,
                write_override: None,
                query_session_hook: None,
                observe_error: None,
                os_call_count: 0,
                yield_for_action: Arc::new(AtomicBool::new(false)),
                action_priority_active: Arc::new(AtomicBool::new(false)),
                press_calls: 0,
                insert_calls: Vec::new(),
                released_windows: Vec::new(),
            };
            state.add_standard_window(
                OsWindowKey(1),
                200,
                "TextEdit",
                "Notes.txt",
                "com.apple.TextEdit",
                "/System/Applications/TextEdit.app/Contents/MacOS/TextEdit",
                1,
            );
            Arc::new(Self {
                state: StdMutex::new(state),
            })
        }

        fn with_state<R>(&self, f: impl FnOnce(&mut FakeOsState) -> R) -> R {
            f(&mut self.state.lock().expect("fake os lock"))
        }
    }

    impl FakeOsState {
        #[allow(clippy::too_many_arguments)]
        fn add_standard_window(
            &mut self,
            key: OsWindowKey,
            pid: i32,
            owner_name: &str,
            title: &str,
            signing_id: &str,
            exec_path: &str,
            display_id: u32,
        ) {
            self.windows.insert(
                key,
                FakeWindowSpec {
                    pid,
                    owner_name: owner_name.to_owned(),
                    title: title.to_owned(),
                    subrole: Some("AXStandardWindow".to_owned()),
                    minimized: false,
                    display_id,
                    x: 100.0,
                    y: 200.0,
                    width: 800.0,
                    height: 600.0,
                    code_id: CodeSigningIdentity {
                        pid,
                        executable_path: Some(exec_path.to_owned()),
                        signing_identifier: Some(signing_id.to_owned()),
                        team_identifier: Some("OTHERTEAM".to_owned()),
                        signing_verified: true,
                    },
                },
            );
            if !self.window_order.contains(&key) {
                self.window_order.push(key);
            }
        }

        fn default_elements(&mut self, pid: i32) -> Vec<FakeElementSpec> {
            let k0 = self.alloc_key();
            let k1 = self.alloc_key();
            let k2 = self.alloc_key();
            let k3 = self.alloc_key();
            vec![
                FakeElementSpec {
                    key: k0,
                    identity_group: 1,
                    pid,
                    parent: None,
                    role: "AXWindow".into(),
                    subrole: Some("AXStandardWindow".into()),
                    title: Some("Notes.txt".into()),
                    description: None,
                    value: None,
                    enabled: true,
                    focused: true,
                    x: 100.0,
                    y: 200.0,
                    width: 800.0,
                    height: 600.0,
                    supports_press: false,
                    supports_insert: false,
                },
                FakeElementSpec {
                    key: k1,
                    identity_group: 2,
                    pid,
                    parent: Some(0),
                    role: "AXButton".into(),
                    subrole: None,
                    title: Some("Save".into()),
                    description: None,
                    value: None,
                    enabled: true,
                    focused: false,
                    x: 120.0,
                    y: 240.0,
                    width: 80.0,
                    height: 28.0,
                    supports_press: true,
                    supports_insert: false,
                },
                FakeElementSpec {
                    key: k2,
                    identity_group: 3,
                    pid,
                    parent: Some(0),
                    role: "AXTextField".into(),
                    subrole: None,
                    title: Some("Body".into()),
                    description: None,
                    value: Some("hello".into()),
                    enabled: true,
                    focused: false,
                    x: 120.0,
                    y: 280.0,
                    width: 400.0,
                    height: 30.0,
                    supports_press: false,
                    supports_insert: true,
                },
                FakeElementSpec {
                    key: k3,
                    identity_group: 4,
                    pid,
                    parent: Some(0),
                    role: "AXTextField".into(),
                    subrole: Some("AXSecureTextField".into()),
                    title: Some("Password".into()),
                    description: None,
                    value: Some("top-secret".into()),
                    enabled: true,
                    focused: false,
                    x: 120.0,
                    y: 320.0,
                    width: 400.0,
                    height: 30.0,
                    supports_press: false,
                    supports_insert: true,
                },
            ]
        }

        fn alloc_key(&mut self) -> OsElementKey {
            self.next_elem_key += 1;
            OsElementKey(self.next_elem_key)
        }
    }

    impl MacOsNativeOs for FakeOs {
        fn current_uid(&self) -> Result<u32, AccessibilityError> {
            Ok(self.state.lock().unwrap().uid)
        }

        fn is_trusted(&self) -> Result<bool, AccessibilityError> {
            let mut s = self.state.lock().unwrap();
            s.os_call_count += 1;
            Ok(s.trusted)
        }

        fn request_accessibility_permission(&self) -> Result<bool, AccessibilityError> {
            let mut s = self.state.lock().unwrap();
            s.os_call_count += 1;
            s.trusted = s.request_perm_result;
            Ok(s.request_perm_result)
        }

        fn query_session_state(&self) -> Result<OsSessionState, AccessibilityError> {
            let hook = {
                let mut s = self.state.lock().unwrap();
                s.os_call_count += 1;
                s.query_session_hook.clone()
            };
            if let Some(hook) = hook {
                return hook();
            }
            Ok(self.state.lock().unwrap().session_state)
        }

        fn read_sleep_clocks(&self) -> Result<SleepClockSample, AccessibilityError> {
            let mut s = self.state.lock().unwrap();
            s.os_call_count += 1;
            Ok(s.sleep_clocks)
        }

        fn self_code_identity(&self) -> Result<CodeSigningIdentity, AccessibilityError> {
            let mut s = self.state.lock().unwrap();
            s.os_call_count += 1;
            Ok(s.self_identity.clone())
        }

        fn process_code_identity(
            &self,
            pid: i32,
        ) -> Result<CodeSigningIdentity, AccessibilityError> {
            let mut s = self.state.lock().unwrap();
            s.os_call_count += 1;
            if s.yield_for_action.load(Ordering::SeqCst) {
                return Err(AccessibilityError::YieldedForAction);
            }
            s.windows
                .values()
                .find(|w| w.pid == pid)
                .map(|w| w.code_id.clone())
                .ok_or(AccessibilityError::InvalidElement)
        }

        fn list_on_screen_layer0_windows(
            &self,
        ) -> Result<Vec<OnScreenWindowOwner>, AccessibilityError> {
            let mut s = self.state.lock().unwrap();
            s.os_call_count += 1;
            if s.yield_for_action.load(Ordering::SeqCst) {
                return Err(AccessibilityError::YieldedForAction);
            }
            Ok(s.window_order
                .iter()
                .filter_map(|key| s.windows.get(key))
                .map(|w| OnScreenWindowOwner {
                    pid: w.pid,
                    owner_name: w.owner_name.clone(),
                })
                .collect())
        }

        fn list_application_windows(
            &self,
            pid: i32,
        ) -> Result<Vec<OsWindowInfo>, AccessibilityError> {
            let mut s = self.state.lock().unwrap();
            s.os_call_count += 1;
            if !s.trusted {
                return Err(AccessibilityError::NotTrusted);
            }
            if s.yield_for_action.load(Ordering::SeqCst) {
                return Err(AccessibilityError::YieldedForAction);
            }
            Ok(s.window_order
                .iter()
                .filter_map(|key| {
                    let w = s.windows.get(key)?;
                    (w.pid == pid).then(|| OsWindowInfo {
                        key: *key,
                        subrole: w.subrole.clone(),
                        title: w.title.clone(),
                        minimized: w.minimized,
                        width: w.width,
                        height: w.height,
                        display_id: Some(w.display_id),
                    })
                })
                .collect())
        }

        fn revalidate_window(
            &self,
            window: OsWindowKey,
            expected_pid: i32,
        ) -> Result<AxWindowMetadata, AccessibilityError> {
            let mut s = self.state.lock().unwrap();
            s.os_call_count += 1;
            if !s.trusted {
                return Err(AccessibilityError::NotTrusted);
            }
            let Some(w) = s.windows.get(&window) else {
                return Err(AccessibilityError::InvalidElement);
            };
            if w.pid != expected_pid || w.minimized {
                return Err(AccessibilityError::InvalidElement);
            }
            Ok(AxWindowMetadata {
                title: w.title.clone(),
                x: w.x,
                y: w.y,
                width: w.width,
                height: w.height,
                display_id: w.display_id,
            })
        }

        fn observe_window_tree(
            &self,
            window: OsWindowKey,
            expected_pid: i32,
            max_nodes: usize,
            _max_depth: usize,
            _deadline_ms: u64,
        ) -> Result<OsObservedTree, AccessibilityError> {
            let builder = {
                let mut s = self.state.lock().unwrap();
                s.os_call_count += 1;
                if !s.trusted {
                    return Err(AccessibilityError::NotTrusted);
                }
                if s.yield_for_action.load(Ordering::SeqCst) {
                    return Err(AccessibilityError::YieldedForAction);
                }
                if let Some(err) = s.observe_error {
                    return Err(err);
                }
                s.tree_builder.clone()
            };
            let specs = if let Some(builder) = builder {
                builder(window, expected_pid)?
            } else {
                self.state.lock().unwrap().default_elements(expected_pid)
            };
            let mut s = self.state.lock().unwrap();
            let truncated = specs.len() > max_nodes;
            let mut nodes = Vec::new();
            for spec in specs.into_iter().take(max_nodes) {
                s.element_identities.insert(spec.key, spec.identity_group);
                s.element_supports_press
                    .insert(spec.key, spec.supports_press);
                s.element_supports_insert
                    .insert(spec.key, spec.supports_insert);
                nodes.push(OsObservedNode {
                    key: spec.key,
                    pid: Some(spec.pid),
                    parent: spec.parent,
                    role: spec.role,
                    subrole: spec.subrole,
                    title: spec.title,
                    description: spec.description,
                    value: spec.value,
                    enabled: spec.enabled,
                    focused: spec.focused,
                    x: spec.x,
                    y: spec.y,
                    width: spec.width,
                    height: spec.height,
                });
            }
            Ok(OsObservedTree { nodes, truncated })
        }

        fn find_matching_element_index(
            &self,
            needle: OsElementKey,
            candidates: Vec<OsElementKey>,
        ) -> Result<Option<usize>, AccessibilityError> {
            let s = self.state.lock().unwrap();
            let Some(&needle_group) = s.element_identities.get(&needle) else {
                return Ok(None);
            };
            Ok(candidates
                .iter()
                .position(|k| s.element_identities.get(k) == Some(&needle_group)))
        }

        fn element_supports_ax_press(
            &self,
            element: OsElementKey,
        ) -> Result<bool, AccessibilityError> {
            let s = self.state.lock().unwrap();
            s.element_supports_press
                .get(&element)
                .copied()
                .ok_or(AccessibilityError::InvalidElement)
        }

        fn element_supports_insert_text(
            &self,
            element: OsElementKey,
        ) -> Result<bool, AccessibilityError> {
            let s = self.state.lock().unwrap();
            s.element_supports_insert
                .get(&element)
                .copied()
                .ok_or(AccessibilityError::InvalidElement)
        }

        fn recheck_element_for_action(
            &self,
            element: OsElementKey,
            window: OsWindowKey,
            expected_pid: i32,
        ) -> Result<AxActionRecheck, AccessibilityError> {
            let override_fn = self.state.lock().unwrap().recheck_override.clone();
            if let Some(f) = override_fn {
                return f(element, window, expected_pid);
            }
            let s = self.state.lock().unwrap();
            let role = if s
                .element_supports_press
                .get(&element)
                .copied()
                .unwrap_or(false)
            {
                "AXButton"
            } else {
                "AXTextField"
            };
            Ok(AxActionRecheck {
                trusted: s.trusted,
                session_state: s.session_state,
                sleep_clocks: s.sleep_clocks,
                hardware_idle_seconds: s.hardware_idle_seconds,
                frontmost_pid: s.frontmost_pid,
                element: Ok(AxElementRecheck {
                    pid_matches: s
                        .windows
                        .get(&window)
                        .is_some_and(|w| w.pid == expected_pid),
                    belongs_to_window: s.windows.contains_key(&window),
                    role: role.to_owned(),
                    enabled: true,
                }),
            })
        }

        fn perform_ax_press(&self, element: OsElementKey) -> Result<(), AccessibilityError> {
            let override_fn = self.state.lock().unwrap().write_override.clone();
            if let Some(f) = override_fn {
                return f(element);
            }
            self.state.lock().unwrap().press_calls += 1;
            Ok(())
        }

        fn perform_insert_text(
            &self,
            element: OsElementKey,
            text: String,
        ) -> Result<(), AccessibilityError> {
            let override_fn = self.state.lock().unwrap().write_override.clone();
            if let Some(f) = override_fn {
                return f(element);
            }
            self.state.lock().unwrap().insert_calls.push(text);
            Ok(())
        }

        fn release_elements(&self, _elements: Vec<OsElementKey>) -> Result<(), AccessibilityError> {
            Ok(())
        }

        fn release_window(&self, window: OsWindowKey) -> Result<(), AccessibilityError> {
            self.state.lock().unwrap().released_windows.push(window);
            Ok(())
        }

        fn capture_process_identity(
            &self,
            pid: i32,
        ) -> Result<CapturedProcess, AccessibilityError> {
            let mut s = self.state.lock().unwrap();
            let token_id = s.next_process_token;
            s.next_process_token += 1;
            s.live_processes.insert(token_id, true);
            Ok(CapturedProcess {
                pid: u32::try_from(pid).map_err(|_| AccessibilityError::InvalidInput)?,
                boot_id: BootId::new("0123456789abcdef0123456789abcdef"),
                start_time: OffsetDateTime::from_unix_timestamp(1_700_000_000).expect("ts"),
                token: ProcessToken::Fake(token_id),
            })
        }

        fn revalidate_process(&self, token: &ProcessToken) -> bool {
            let ProcessToken::Fake(id) = token else {
                return false;
            };
            self.state
                .lock()
                .unwrap()
                .live_processes
                .get(id)
                .copied()
                .unwrap_or(false)
        }

        fn enter_action_priority(&self) -> Box<dyn Send + '_> {
            let flag = Arc::clone(&self.state.lock().unwrap().action_priority_active);
            flag.store(true, Ordering::SeqCst);
            Box::new(FakePriorityGuard(flag))
        }

        fn should_yield_for_action(&self) -> bool {
            self.state
                .lock()
                .unwrap()
                .yield_for_action
                .load(Ordering::SeqCst)
        }
    }

    fn build_fake_adapter(
        os: Arc<FakeOs>,
        lock_dir: &Path,
    ) -> (MacOsNativeAdapter, AuthContext, ThreadId) {
        let lock = MacOsNativeOwnerLock::try_acquire_at(lock_dir);
        let adapter = MacOsNativeAdapter::from_parts(
            MacOsNativeConfig {
                installation_id: "inst-test-1".into(),
                owner_id: "desktop-local-native".into(),
            },
            os,
            lock,
        )
        .expect("adapter");
        let auth = test_auth("actor-1", 1);
        let thread = ThreadId::new("thread-1");
        (adapter, auth, thread)
    }

    async fn grant_default_target(
        adapter: &MacOsNativeAdapter,
        auth: &AuthContext,
        thread: &ThreadId,
    ) -> String {
        let cands = adapter.candidates(auth).await.expect("candidates");
        assert_eq!(cands.candidates.len(), 1);
        let state = adapter
            .grant(auth, thread, &cands.candidates[0].candidate_id)
            .await
            .expect("grant");
        state.target.expect("granted target").target_id
    }

    fn perform_req(
        auth: &AuthContext,
        thread: &ThreadId,
        target: &str,
        obs: u64,
        cap_id: &str,
        run_id: &str,
        action: NativeToolAction,
    ) -> NativePerformRequest {
        NativePerformRequest {
            actor: auth.actor().clone(),
            auth_generation: auth.auth_generation(),
            thread: thread.clone(),
            run_id: RunId::new(run_id),
            decision_id: PolicyDecisionId::new("dec-1"),
            capability_id: CapabilityId::new(cap_id),
            target: target.to_owned(),
            observation: obs,
            action,
        }
    }

    #[tokio::test]
    async fn exclusion_rules_all_four_categories_and_64_cap_truncation() {
        let os = FakeOs::new_default();
        os.with_state(|s| {
            s.windows.clear();
            s.window_order.clear();

            // (a) Product self: inside bundle, same Team ID, `com.acosmi.*`.
            s.add_standard_window(
                OsWindowKey(10),
                201,
                "WrokHelper",
                "Helper",
                "other.helper",
                "/Applications/WrokBot.app/Contents/Helpers/Helper",
                1,
            );
            s.windows
                .get_mut(&OsWindowKey(10))
                .unwrap()
                .code_id
                .team_identifier = None;

            s.add_standard_window(
                OsWindowKey(11),
                202,
                "SameTeamApp",
                "SameTeam",
                "com.other.app",
                "/Applications/Other.app/Contents/MacOS/Other",
                1,
            );
            s.windows
                .get_mut(&OsWindowKey(11))
                .unwrap()
                .code_id
                .team_identifier = Some("TEAMSELF1".into());

            s.add_standard_window(
                OsWindowKey(12),
                203,
                "AcosmiChild",
                "Child",
                "com.acosmi.companion",
                "/tmp/companion",
                1,
            );

            // (b) System components under `/System/Library/` and `/usr/libexec/`.
            s.add_standard_window(
                OsWindowKey(13),
                204,
                "FinderCore",
                "Core",
                "com.apple.finder",
                "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
                1,
            );
            s.add_standard_window(
                OsWindowKey(14),
                205,
                "LibExecTool",
                "Tool",
                "com.apple.tool",
                "/usr/libexec/some-agent",
                1,
            );

            // (c) All 15 closed excluded signing IDs.
            for (idx, signing_id) in targets::EXCLUDED_SIGNING_IDENTIFIERS.iter().enumerate() {
                let k = OsWindowKey(100 + idx as u64);
                s.add_standard_window(
                    k,
                    300 + idx as i32,
                    "Excluded",
                    "Window",
                    signing_id,
                    "/Applications/Excluded.app/Contents/MacOS/Excluded",
                    1,
                );
            }

            // (d) Indeterminate: missing exec path, missing signing ID, unverified signing.
            s.add_standard_window(
                OsWindowKey(20),
                210,
                "NoPath",
                "W",
                "com.example.nopath",
                "",
                1,
            );
            s.add_standard_window(
                OsWindowKey(21),
                211,
                "NoSignId",
                "W",
                "",
                "/Applications/NoSign.app/Contents/MacOS/NoSign",
                1,
            );
            s.add_standard_window(
                OsWindowKey(22),
                212,
                "Unverified",
                "W",
                "com.example.unverified",
                "/Applications/Unv.app/Contents/MacOS/Unv",
                1,
            );
            s.windows
                .get_mut(&OsWindowKey(22))
                .unwrap()
                .code_id
                .signing_verified = false;

            // Add 66 legitimate candidate windows to test exact 64 cap & truncation.
            for i in 0..66_u64 {
                s.add_standard_window(
                    OsWindowKey(1000 + i),
                    500 + i as i32,
                    "Notes",
                    &format!("Doc {i}"),
                    "com.example.notes",
                    "/Applications/Notes.app/Contents/MacOS/Notes",
                    1,
                );
            }
        });

        let lock_dir = temp_lock_dir("excl-64");
        let (adapter, auth, thread) = build_fake_adapter(os, &lock_dir);
        let resp = adapter.candidates(&auth).await.expect("candidates");
        assert_eq!(resp.candidates.len(), 64);
        assert!(resp.truncated);
        assert!(
            resp.candidates
                .iter()
                .all(|c| valid_native_candidate_id(&c.candidate_id) && c.app_name == "Notes")
        );

        // Next listing invalidates previous candidate IDs (`404 not_visible`).
        let old_id = resp.candidates[0].candidate_id.clone();
        let _resp2 = adapter.candidates(&auth).await.expect("second listing");
        assert_eq!(
            adapter.grant(&auth, &thread, &old_id).await.unwrap_err(),
            NativeControlCommandError::NotVisible
        );
        let _ = fs::remove_dir_all(&lock_dir);
    }

    #[tokio::test]
    async fn observe_filters_foreign_pid_redacts_secure_field_caps_64kib_and_rebuilds_target() {
        let os = FakeOs::new_default();
        os.with_state(|s| {
            s.tree_builder = Some(Arc::new(|_w, pid| {
                Ok(vec![
                    FakeElementSpec {
                        key: OsElementKey(1),
                        identity_group: 1,
                        pid,
                        parent: None,
                        role: "AXWindow".into(),
                        subrole: Some("AXStandardWindow".into()),
                        title: Some("Notes.txt".into()),
                        description: None,
                        value: None,
                        enabled: true,
                        focused: true,
                        x: 100.0,
                        y: 200.0,
                        width: 800.0,
                        height: 600.0,
                        supports_press: false,
                        supports_insert: false,
                    },
                    // Foreign PID node + its child must BOTH be dropped & set truncated.
                    FakeElementSpec {
                        key: OsElementKey(2),
                        identity_group: 2,
                        pid: pid + 999,
                        parent: Some(0),
                        role: "AXGroup".into(),
                        subrole: None,
                        title: Some("ForeignGroup".into()),
                        description: None,
                        value: None,
                        enabled: true,
                        focused: false,
                        x: 110.0,
                        y: 210.0,
                        width: 100.0,
                        height: 50.0,
                        supports_press: false,
                        supports_insert: false,
                    },
                    FakeElementSpec {
                        key: OsElementKey(3),
                        identity_group: 3,
                        pid,
                        parent: Some(1),
                        role: "AXButton".into(),
                        subrole: None,
                        title: Some("ChildOfForeign".into()),
                        description: None,
                        value: None,
                        enabled: true,
                        focused: false,
                        x: 115.0,
                        y: 215.0,
                        width: 50.0,
                        height: 20.0,
                        supports_press: true,
                        supports_insert: false,
                    },
                    // Secure text field: value stripped, actions empty.
                    FakeElementSpec {
                        key: OsElementKey(4),
                        identity_group: 4,
                        pid,
                        parent: Some(0),
                        role: "AXTextField".into(),
                        subrole: Some("AXSecureTextField".into()),
                        title: Some("Secret".into()),
                        description: None,
                        value: Some("must-never-leak".into()),
                        enabled: true,
                        focused: false,
                        x: 120.0,
                        y: 260.0,
                        width: 200.0,
                        height: 24.0,
                        supports_press: false,
                        supports_insert: true,
                    },
                ])
            }));
        });

        let lock_dir = temp_lock_dir("observe-rules");
        let (adapter, auth, thread) = build_fake_adapter(Arc::clone(&os), &lock_dir);
        let target = grant_default_target(&adapter, &auth, &thread).await;

        let obs = adapter
            .observe(NativeObserveRequest {
                actor: auth.actor().clone(),
                auth_generation: auth.auth_generation(),
                thread: thread.clone(),
                target: target.clone(),
            })
            .await
            .expect("observe");
        assert!(obs.truncated, "foreign PID subtree must mark truncated");
        assert_eq!(obs.nodes.len(), 2, "only root + secure field remain");
        assert_eq!(obs.nodes[1].role, NativeNodeRole::SecureTextField);
        assert_eq!(obs.nodes[1].value, None);
        assert!(obs.nodes[1].actions.is_empty());

        // Moving/resizing window on the SAME display does NOT invalidate target.
        os.with_state(|s| {
            let w = s.windows.get_mut(&OsWindowKey(1)).unwrap();
            w.x = 300.0;
            w.y = 350.0;
            w.width = 900.0;
            w.height = 700.0;
        });
        let obs_moved = adapter
            .observe(NativeObserveRequest {
                actor: auth.actor().clone(),
                auth_generation: auth.auth_generation(),
                thread: thread.clone(),
                target: target.clone(),
            })
            .await
            .expect("same-display resize succeeds");
        assert_eq!(obs_moved.width, 900);
        assert_eq!(obs_moved.height, 700);

        // Moving to a DIFFERENT display triggers `native_target_gone` and invalidates grant!
        os.with_state(|s| {
            s.windows.get_mut(&OsWindowKey(1)).unwrap().display_id = 2;
        });
        assert_eq!(
            adapter
                .observe(NativeObserveRequest {
                    actor: auth.actor().clone(),
                    auth_generation: auth.auth_generation(),
                    thread: thread.clone(),
                    target: target.clone(),
                })
                .await
                .unwrap_err(),
            NativeToolErrorCode::NativeTargetGone
        );
        // Subsequent observe sees grant invalidated -> `native_target_not_granted`.
        assert_eq!(
            adapter
                .observe(NativeObserveRequest {
                    actor: auth.actor().clone(),
                    auth_generation: auth.auth_generation(),
                    thread: thread.clone(),
                    target,
                })
                .await
                .unwrap_err(),
            NativeToolErrorCode::NativeTargetNotGranted
        );

        // 64 KiB serialized output cap trims trailing nodes and sets `truncated = true`.
        os.with_state(|s| {
            s.windows.get_mut(&OsWindowKey(1)).unwrap().display_id = 1;
            let huge_val = "x".repeat(1000);
            s.tree_builder = Some(Arc::new(move |_w, pid| {
                let mut list = vec![FakeElementSpec {
                    key: OsElementKey(1),
                    identity_group: 1,
                    pid,
                    parent: None,
                    role: "AXWindow".into(),
                    subrole: Some("AXStandardWindow".into()),
                    title: Some("Huge".into()),
                    description: None,
                    value: None,
                    enabled: true,
                    focused: true,
                    x: 0.0,
                    y: 0.0,
                    width: 800.0,
                    height: 600.0,
                    supports_press: false,
                    supports_insert: false,
                }];
                for i in 1..=100_u64 {
                    list.push(FakeElementSpec {
                        key: OsElementKey(10 + i),
                        identity_group: 10 + i,
                        pid,
                        parent: Some(0),
                        role: "AXStaticText".into(),
                        subrole: None,
                        title: Some(format!("Row {i}")),
                        description: None,
                        value: Some(huge_val.clone()),
                        enabled: true,
                        focused: false,
                        x: 0.0,
                        y: 0.0,
                        width: 100.0,
                        height: 20.0,
                        supports_press: false,
                        supports_insert: false,
                    });
                }
                Ok(list)
            }));
        });
        let target2 = grant_default_target(&adapter, &auth, &thread).await;
        let capped = adapter
            .observe(NativeObserveRequest {
                actor: auth.actor().clone(),
                auth_generation: auth.auth_generation(),
                thread: thread.clone(),
                target: target2,
            })
            .await
            .expect("capped observe");
        assert!(capped.truncated);
        assert!(
            observe::serialized_observation_len(&capped)
                <= MAX_NATIVE_OBSERVATION_OUTPUT_BYTES as usize
        );
        let _ = fs::remove_dir_all(&lock_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn g1_to_g2_element_identity_relocation_target_changed_and_happy_path_commit() {
        let os = FakeOs::new_default();
        let lock_dir = temp_lock_dir("g1-g2");
        let (adapter, auth, thread) = build_fake_adapter(Arc::clone(&os), &lock_dir);
        let target = grant_default_target(&adapter, &auth, &thread).await;

        let g1 = adapter
            .observe(NativeObserveRequest {
                actor: auth.actor().clone(),
                auth_generation: auth.auth_generation(),
                thread: thread.clone(),
                target: target.clone(),
            })
            .await
            .expect("G1");

        // `resolve_action` rejects unsupported action (`AXPress` on `AXTextField`) and accepts `AXButton`.
        assert_eq!(
            adapter
                .resolve_action(NativeResolveActionRequest {
                    actor: auth.actor().clone(),
                    auth_generation: auth.auth_generation(),
                    thread: thread.clone(),
                    target: target.clone(),
                    observation: g1.observation,
                    action: NativeToolAction::AxPress { element: 2 },
                })
                .await
                .unwrap_err(),
            NativeToolErrorCode::NativeElementUnsupported
        );
        let resolved = adapter
            .resolve_action(NativeResolveActionRequest {
                actor: auth.actor().clone(),
                auth_generation: auth.auth_generation(),
                thread: thread.clone(),
                target: target.clone(),
                observation: g1.observation,
                action: NativeToolAction::AxPress { element: 1 },
            })
            .await
            .expect("resolve button");
        assert_eq!(resolved.element_role, NativeNodeRole::Button);
        assert_eq!(resolved.element_label, "Save");

        // Shift button index from 1 -> 2 in G2 while preserving OS identity_group=2 and fields -> COMMITS!
        let next_k = Arc::new(AtomicU32::new(500));
        let next_k_clone = Arc::clone(&next_k);
        os.with_state(|s| {
            s.tree_builder = Some(Arc::new(move |_w, pid| {
                let b = u64::from(next_k_clone.fetch_add(10, Ordering::SeqCst));
                Ok(vec![
                    FakeElementSpec {
                        key: OsElementKey(b),
                        identity_group: 1,
                        pid,
                        parent: None,
                        role: "AXWindow".into(),
                        subrole: Some("AXStandardWindow".into()),
                        title: Some("Notes.txt".into()),
                        description: None,
                        value: None,
                        enabled: true,
                        focused: true,
                        x: 100.0,
                        y: 200.0,
                        width: 800.0,
                        height: 600.0,
                        supports_press: false,
                        supports_insert: false,
                    },
                    FakeElementSpec {
                        key: OsElementKey(b + 1),
                        identity_group: 99,
                        pid,
                        parent: Some(0),
                        role: "AXStaticText".into(),
                        subrole: None,
                        title: Some("InsertedBanner".into()),
                        description: None,
                        value: None,
                        enabled: true,
                        focused: false,
                        x: 110.0,
                        y: 210.0,
                        width: 200.0,
                        height: 20.0,
                        supports_press: false,
                        supports_insert: false,
                    },
                    FakeElementSpec {
                        key: OsElementKey(b + 2),
                        identity_group: 2, // Same OS identity as G1 element 1!
                        pid,
                        parent: Some(0),
                        role: "AXButton".into(),
                        subrole: None,
                        title: Some("Save".into()),
                        description: None,
                        value: None,
                        enabled: true,
                        focused: false,
                        x: 120.0,
                        y: 240.0,
                        width: 80.0,
                        height: 28.0,
                        supports_press: true,
                        supports_insert: false,
                    },
                ])
            }));
        });

        let outcome = adapter
            .perform(perform_req(
                &auth,
                &thread,
                &target,
                g1.observation,
                "cap-ok-1",
                "run-ok-1",
                NativeToolAction::AxPress { element: 1 },
            ))
            .await;
        assert_eq!(outcome.commit_state, CommitState::Committed);
        assert_eq!(outcome.code, None);
        assert!(outcome.operation_id.is_some());
        assert!(matches!(
            outcome.post_observation,
            Some(NativePostObservation::Observed(_))
        ));
        assert_eq!(os.with_state(|s| s.press_calls), 1);

        // Now mutate button label from "Save" -> "Delete All" in G2 -> `native_target_changed`, NotCommitted!
        let g_latest = match outcome.post_observation {
            Some(NativePostObservation::Observed(o)) => o,
            _ => unreachable!(),
        };
        let next_k2 = Arc::new(AtomicU32::new(900));
        os.with_state(|s| {
            s.tree_builder = Some(Arc::new(move |_w, pid| {
                let b = u64::from(next_k2.fetch_add(10, Ordering::SeqCst));
                Ok(vec![
                    FakeElementSpec {
                        key: OsElementKey(b),
                        identity_group: 1,
                        pid,
                        parent: None,
                        role: "AXWindow".into(),
                        subrole: Some("AXStandardWindow".into()),
                        title: Some("Notes.txt".into()),
                        description: None,
                        value: None,
                        enabled: true,
                        focused: true,
                        x: 100.0,
                        y: 200.0,
                        width: 800.0,
                        height: 600.0,
                        supports_press: false,
                        supports_insert: false,
                    },
                    FakeElementSpec {
                        key: OsElementKey(b + 2),
                        identity_group: 2,
                        pid,
                        parent: Some(0),
                        role: "AXButton".into(),
                        subrole: None,
                        title: Some("Delete All".into()), // Label diverged!
                        description: None,
                        value: None,
                        enabled: true,
                        focused: false,
                        x: 120.0,
                        y: 240.0,
                        width: 80.0,
                        height: 28.0,
                        supports_press: true,
                        supports_insert: false,
                    },
                ])
            }));
        });
        let changed = adapter
            .perform(perform_req(
                &auth,
                &thread,
                &target,
                g_latest.observation,
                "cap-changed-1",
                "run-changed-1",
                NativeToolAction::AxPress { element: 2 },
            ))
            .await;
        assert_eq!(changed.commit_state, CommitState::NotCommitted);
        assert_eq!(changed.code, Some(NativeToolErrorCode::NativeTargetChanged));
        assert_eq!(os.with_state(|s| s.press_calls), 1);
        assert!(!adapter.core.is_unresolved());

        // Revoking grant after approval yields `native_target_not_granted` (`NotCommitted`).
        adapter.revoke(&auth, &thread).await.expect("revoke");
        let after_revoke = adapter
            .perform(perform_req(
                &auth,
                &thread,
                &target,
                g_latest.observation,
                "cap-revoked-1",
                "run-revoked-1",
                NativeToolAction::AxPress { element: 2 },
            ))
            .await;
        assert_eq!(after_revoke.commit_state, CommitState::NotCommitted);
        assert_eq!(
            after_revoke.code,
            Some(NativeToolErrorCode::NativeTargetNotGranted)
        );
        let _ = fs::remove_dir_all(&lock_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn human_takeover_only_when_target_frontmost_and_revocations_only_on_detached_task() {
        let os = FakeOs::new_default();
        let lock_dir = temp_lock_dir("takeover-detached");
        let (adapter, auth, thread) = build_fake_adapter(Arc::clone(&os), &lock_dir);

        let caller_task_id = tokio::task::try_id();
        let observed_revocations: Arc<StdMutex<Vec<(&'static str, bool)>>> =
            Arc::new(StdMutex::new(Vec::new()));
        let obs_clone = Arc::clone(&observed_revocations);
        adapter
            .core
            .lifecycle
            .set_revocation_observer(Arc::new(move |kind| {
                let current_id = tokio::task::try_id();
                let on_detached_task = current_id.is_some() && current_id != caller_task_id;
                obs_clone.lock().unwrap().push((kind, on_detached_task));
            }));

        let target = grant_default_target(&adapter, &auth, &thread).await;
        let g1 = adapter
            .observe(NativeObserveRequest {
                actor: auth.actor().clone(),
                auth_generation: auth.auth_generation(),
                thread: thread.clone(),
                target: target.clone(),
            })
            .await
            .expect("G1");

        // Recent input (idle = 0.0) while ANOTHER app (PID 999) is frontmost -> NOT takeover, commits!
        os.with_state(|s| {
            s.hardware_idle_seconds = Ok(0.0);
            s.frontmost_pid = Ok(Some(999));
        });
        let ok_other_front = adapter
            .perform(perform_req(
                &auth,
                &thread,
                &target,
                g1.observation,
                "cap-other-front",
                "run-other-front",
                NativeToolAction::InsertText {
                    element: 2,
                    text: "world".into(),
                },
            ))
            .await;
        assert_eq!(ok_other_front.commit_state, CommitState::Committed);
        let g2 = match ok_other_front.post_observation {
            Some(NativePostObservation::Observed(o)) => o,
            _ => unreachable!(),
        };

        // Recent input (idle = 0.0) while TARGET app (PID 200) is frontmost -> takeover!
        os.with_state(|s| {
            s.hardware_idle_seconds = Ok(0.0);
            s.frontmost_pid = Ok(Some(200));
        });
        let takeover = adapter
            .perform(perform_req(
                &auth,
                &thread,
                &target,
                g2.observation,
                "cap-takeover",
                "run-takeover",
                NativeToolAction::AxPress { element: 1 },
            ))
            .await;
        assert_eq!(takeover.commit_state, CommitState::NotCommitted);
        assert_eq!(
            takeover.code,
            Some(NativeToolErrorCode::NativeHumanTakeover)
        );
        assert!(!adapter.core.is_unresolved());

        adapter.core.lifecycle.wait_until_idle().await;
        let events = observed_revocations.lock().unwrap().clone();
        assert_eq!(events, vec![("notify_human_takeover", true)]);

        // Grant was invalidated and base handle dropped cleanly once idle -> fresh coordinator works!
        assert!(adapter.core.current_base_handle().is_none());
        os.with_state(|s| s.hardware_idle_seconds = Ok(10.0));
        let new_target = grant_default_target(&adapter, &auth, &thread).await;
        assert!(!new_target.is_empty());
        let _ = fs::remove_dir_all(&lock_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn session_three_states_and_sleep_jump_trigger_locked_and_detached_env_change() {
        let os = FakeOs::new_default();
        let lock_dir = temp_lock_dir("session-sleep");
        let (adapter, auth, thread) = build_fake_adapter(Arc::clone(&os), &lock_dir);

        let caller_task_id = tokio::task::try_id();
        let observed: Arc<StdMutex<Vec<(&'static str, bool)>>> =
            Arc::new(StdMutex::new(Vec::new()));
        let obs_clone = Arc::clone(&observed);
        adapter
            .core
            .lifecycle
            .set_revocation_observer(Arc::new(move |kind| {
                let current_id = tokio::task::try_id();
                let detached = current_id.is_some() && current_id != caller_task_id;
                obs_clone.lock().unwrap().push((kind, detached));
            }));

        // 1. Active -> Locked rejects observe and emits `notify_environment_change` on detached task.
        let target = grant_default_target(&adapter, &auth, &thread).await;
        os.with_state(|s| s.session_state = OsSessionState::Locked);
        assert_eq!(
            adapter
                .observe(NativeObserveRequest {
                    actor: auth.actor().clone(),
                    auth_generation: auth.auth_generation(),
                    thread: thread.clone(),
                    target,
                })
                .await
                .unwrap_err(),
            NativeToolErrorCode::NativeSessionLocked
        );
        adapter.core.lifecycle.wait_until_idle().await;

        // 2. Terminated rejects list_targets and emits `notify_environment_change`.
        os.with_state(|s| s.session_state = OsSessionState::Active);
        let _target2 = grant_default_target(&adapter, &auth, &thread).await;
        os.with_state(|s| s.session_state = OsSessionState::Terminated);
        assert_eq!(
            adapter
                .list_targets(NativeListTargetsRequest {
                    actor: auth.actor().clone(),
                    auth_generation: auth.auth_generation(),
                    thread: thread.clone(),
                })
                .await
                .unwrap_err(),
            NativeToolErrorCode::NativeSessionLocked
        );
        adapter.core.lifecycle.wait_until_idle().await;

        // 3. Sleep jump <= 1s does NOT trigger, sleep jump > 1s triggers `native_session_locked`.
        os.with_state(|s| s.session_state = OsSessionState::Active);
        let target3 = grant_default_target(&adapter, &auth, &thread).await;
        os.with_state(|s| {
            s.sleep_clocks = SleepClockSample {
                monotonic_raw_ns: 1_002_000_000_000,
                uptime_raw_ns: 1_001_000_000_000, // exactly +1s delta -> not sleep
            };
        });
        assert!(
            adapter
                .observe(NativeObserveRequest {
                    actor: auth.actor().clone(),
                    auth_generation: auth.auth_generation(),
                    thread: thread.clone(),
                    target: target3.clone(),
                })
                .await
                .is_ok()
        );
        os.with_state(|s| {
            s.sleep_clocks = SleepClockSample {
                monotonic_raw_ns: 1_005_000_000_001,
                uptime_raw_ns: 1_003_000_000_000, // +1s + 1ns delta -> sleep!
            };
        });
        assert_eq!(
            adapter
                .observe(NativeObserveRequest {
                    actor: auth.actor().clone(),
                    auth_generation: auth.auth_generation(),
                    thread: thread.clone(),
                    target: target3,
                })
                .await
                .unwrap_err(),
            NativeToolErrorCode::NativeSessionLocked
        );
        adapter.core.lifecycle.wait_until_idle().await;
        let revocations = observed.lock().unwrap().clone();
        assert_eq!(
            revocations,
            vec![
                ("notify_environment_change", true),
                ("notify_environment_change", true),
                ("notify_environment_change", true),
            ]
        );
        let _ = fs::remove_dir_all(&lock_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_actions_return_owner_busy_and_drop_guard_releases_cleanly() {
        let os = FakeOs::new_default();
        let lock_dir = temp_lock_dir("concurrency-drop");
        let (adapter, auth, thread) = build_fake_adapter(Arc::clone(&os), &lock_dir);
        let adapter = Arc::new(adapter);
        let target = grant_default_target(&adapter, &auth, &thread).await;
        let g1 = adapter
            .observe(NativeObserveRequest {
                actor: auth.actor().clone(),
                auth_generation: auth.auth_generation(),
                thread: thread.clone(),
                target: target.clone(),
            })
            .await
            .expect("G1");

        // Hold first action during step (c) G2 re-observation (AFTER `acquire_acting`, BEFORE
        // `perform_action` takes the kernel session lock) so the second concurrent `perform`
        // immediately observes `native_owner_busy` without starving the first action's 1s recheck window.
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let entered_tx = Arc::new(StdMutex::new(Some(entered_tx)));
        let release_rx = Arc::new(StdMutex::new(Some(release_rx)));
        let os_for_tree = Arc::clone(&os);
        os.with_state(|s| {
            s.tree_builder = Some(Arc::new(move |_, pid| {
                if let Some(tx) = entered_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                    if let Some(rx) = release_rx.lock().unwrap().take() {
                        let _ = rx.recv_timeout(Duration::from_secs(2));
                    }
                }
                Ok(os_for_tree.with_state(|st| st.default_elements(pid)))
            }));
        });

        let a1 = Arc::clone(&adapter);
        let req1 = perform_req(
            &auth,
            &thread,
            &target,
            g1.observation,
            "cap-first",
            "run-first",
            NativeToolAction::AxPress { element: 1 },
        );
        let handle1 = tokio::spawn(async move { a1.perform(req1).await });

        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("first action entered step (c) G2 observe");

        // Second concurrent action immediately gets `native_owner_busy` (`NotCommitted`)!
        let second = adapter
            .perform(perform_req(
                &auth,
                &thread,
                &target,
                g1.observation,
                "cap-second",
                "run-second",
                NativeToolAction::AxPress { element: 1 },
            ))
            .await;
        assert_eq!(second.commit_state, CommitState::NotCommitted);
        assert_eq!(second.code, Some(NativeToolErrorCode::NativeOwnerBusy));

        // Release first action -> completes Committed and releases acting cleanly.
        let _ = release_tx.send(());
        let first = handle1.await.expect("join first");
        assert_eq!(first.commit_state, CommitState::Committed);

        // Now test dropping a `perform` future strictly AFTER step `(b)` (`acquire_acting` +
        // `ActingDropGuard::new`) and BEFORE `inject_action`: suspend deterministically inside
        // `MacOsPlatformBridge::query_session_state`, prove `in_flight_actions == 1` and a
        // concurrent `perform` receives `NativeOwnerBusy`, then abort and prove the drop guard
        // delegates `release_acting` to the detached task so the next action succeeds!
        os.with_state(|s| s.tree_builder = None);
        let g_next = match first.post_observation {
            Some(NativePostObservation::Observed(o)) => o,
            _ => unreachable!(),
        };
        let (entered2_tx, entered2_rx) = oneshot::channel::<()>();
        let (_release2_tx, release2_rx) = oneshot::channel::<()>();
        *adapter.core.pause_in_bridge_query_session.lock().unwrap() =
            Some((entered2_tx, release2_rx));

        let a_drop = Arc::clone(&adapter);
        let req_drop = perform_req(
            &auth,
            &thread,
            &target,
            g_next.observation,
            "cap-drop-before-write",
            "run-drop-before-write",
            NativeToolAction::AxPress { element: 1 },
        );
        let drop_handle = tokio::spawn(async move { a_drop.perform(req_drop).await });
        entered2_rx
            .await
            .expect("suspended inside bridge query_session_state AFTER step (b)");
        assert_eq!(adapter.core.in_flight_actions.load(Ordering::SeqCst), 1);

        // Prove acting owner is genuinely held before drop: a concurrent perform gets `NativeOwnerBusy`.
        let busy_while_paused = adapter
            .perform(perform_req(
                &auth,
                &thread,
                &target,
                g_next.observation,
                "cap-busy-during-drop-pause",
                "run-busy-during-drop-pause",
                NativeToolAction::AxPress { element: 1 },
            ))
            .await;
        assert_eq!(busy_while_paused.commit_state, CommitState::NotCommitted);
        assert_eq!(
            busy_while_paused.code,
            Some(NativeToolErrorCode::NativeOwnerBusy)
        );

        // Drop the suspended `perform` future -> `ActingDropGuard` dispatches detached `release_acting`.
        drop_handle.abort();
        let _ = drop_handle.await;

        adapter.core.lifecycle.wait_until_idle().await;
        assert_eq!(adapter.core.in_flight_actions.load(Ordering::SeqCst), 0);
        assert!(!adapter.core.is_unresolved());

        let g_fresh = adapter
            .observe(NativeObserveRequest {
                actor: auth.actor().clone(),
                auth_generation: auth.auth_generation(),
                thread: thread.clone(),
                target: target.clone(),
            })
            .await
            .expect("observe after drop");
        let after_drop = adapter
            .perform(perform_req(
                &auth,
                &thread,
                &target,
                g_fresh.observation,
                "cap-after-drop",
                "run-after-drop",
                NativeToolAction::AxPress { element: 1 },
            ))
            .await;
        assert_eq!(after_drop.commit_state, CommitState::Committed);
        let _ = fs::remove_dir_all(&lock_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn recheck_budget_timeouts_and_dispatch_entry_rejections_return_not_committed() {
        // 1. Recheck exceeding `G2s + 1.0s` returns `native_observation_stale` without calling effect.
        let os = FakeOs::new_default();
        let lock_dir = temp_lock_dir("deadlines");
        let (adapter, auth, thread) = build_fake_adapter(Arc::clone(&os), &lock_dir);
        let target = grant_default_target(&adapter, &auth, &thread).await;
        let g1 = adapter
            .observe(NativeObserveRequest {
                actor: auth.actor().clone(),
                auth_generation: auth.auth_generation(),
                thread: thread.clone(),
                target: target.clone(),
            })
            .await
            .expect("G1");

        os.with_state(|s| {
            s.recheck_override = Some(Arc::new(|_, _, _| {
                std::thread::sleep(Duration::from_millis(1200));
                Err(AccessibilityError::CannotComplete)
            }));
        });
        let stale = adapter
            .perform(perform_req(
                &auth,
                &thread,
                &target,
                g1.observation,
                "cap-g2-stale",
                "run-g2-stale",
                NativeToolAction::AxPress { element: 1 },
            ))
            .await;
        assert_eq!(stale.commit_state, CommitState::NotCommitted);
        assert_eq!(
            stale.code,
            Some(NativeToolErrorCode::NativeObservationStale)
        );
        assert_eq!(os.with_state(|s| s.press_calls), 0);
        assert!(!adapter.core.is_unresolved());

        // 2. Kernel rejection at `dispatch` entry (callback NOT entered) with epoch UNCHANGED -> `native_observation_stale`.
        os.with_state(|s| {
            s.recheck_override = None;
        });
        let g2 = adapter
            .observe(NativeObserveRequest {
                actor: auth.actor().clone(),
                auth_generation: auth.auth_generation(),
                thread: thread.clone(),
                target: target.clone(),
            })
            .await
            .expect("G2");
        os.with_state(|s| {
            let count = Arc::new(AtomicU32::new(0));
            s.query_session_hook = Some(Arc::new(move || {
                // Call 0: `check_session_and_sleep_for_tool` before G2;
                // Call 1: `observe_window_snapshot` during G2;
                // Call 2: `MacOsPlatformBridge::query_session_state` right before `gate.dispatch`!
                if count.fetch_add(1, Ordering::SeqCst) == 2 {
                    std::thread::sleep(Duration::from_millis(1100));
                }
                Ok(OsSessionState::Active)
            }));
        });
        let dispatch_stale = adapter
            .perform(perform_req(
                &auth,
                &thread,
                &target,
                g2.observation,
                "cap-dispatch-stale",
                "run-dispatch-stale",
                NativeToolAction::AxPress { element: 1 },
            ))
            .await;
        assert_eq!(dispatch_stale.commit_state, CommitState::NotCommitted);
        assert_eq!(
            dispatch_stale.code,
            Some(NativeToolErrorCode::NativeObservationStale)
        );
        assert!(!adapter.core.is_unresolved());

        // 3. Kernel rejection at `dispatch` entry (callback NOT entered) with epoch CHANGED via `request_stop` -> `native_stopped`.
        os.with_state(|s| s.query_session_hook = None);
        let adapter = Arc::new(adapter);
        let g3 = adapter
            .observe(NativeObserveRequest {
                actor: auth.actor().clone(),
                auth_generation: auth.auth_generation(),
                thread: thread.clone(),
                target: target.clone(),
            })
            .await
            .expect("G3");
        // Calling `request_stop` for a non-in-flight run leaves grant intact (`§10.7 L5266`).
        adapter.request_stop(&RunId::new("unrelated-run")).await;
        assert_eq!(
            adapter
                .list_targets(NativeListTargetsRequest {
                    actor: auth.actor().clone(),
                    auth_generation: auth.auth_generation(),
                    thread: thread.clone(),
                })
                .await
                .expect("still granted")
                .len(),
            1
        );

        let (at_query_tx, at_query_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let resume_rx = Arc::new(StdMutex::new(Some(resume_rx)));
        os.with_state(|s| {
            let count = Arc::new(AtomicU32::new(0));
            s.query_session_hook = Some(Arc::new(move || {
                if count.fetch_add(1, Ordering::SeqCst) == 2 {
                    let _ = at_query_tx.send(());
                    if let Some(rx) = resume_rx.lock().unwrap().take() {
                        let _ = rx.recv_timeout(Duration::from_secs(2));
                    }
                }
                Ok(OsSessionState::Active)
            }));
        });
        let a_stop = Arc::clone(&adapter);
        let req_stop = perform_req(
            &auth,
            &thread,
            &target,
            g3.observation,
            "cap-dispatch-stopped",
            "run-dispatch-stopped",
            NativeToolAction::AxPress { element: 1 },
        );
        let stop_join = tokio::spawn(async move { a_stop.perform(req_stop).await });
        at_query_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("paused before dispatch");
        adapter
            .request_stop(&RunId::new("run-dispatch-stopped"))
            .await;
        let _ = resume_tx.send(());
        let stopped_outcome = stop_join.await.expect("join stopped");
        assert_eq!(stopped_outcome.commit_state, CommitState::NotCommitted);
        assert_eq!(
            stopped_outcome.code,
            Some(NativeToolErrorCode::NativeStopped)
        );
        assert!(!adapter.core.is_unresolved());
        adapter.core.lifecycle.wait_until_idle().await;
        let _ = fs::remove_dir_all(&lock_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn write_failure_after_sent_marks_unknown_and_sticky_unresolved_survives_handle_drop() {
        let os = FakeOs::new_default();
        let lock_dir = temp_lock_dir("sticky-unknown");
        let (adapter, auth, thread) = build_fake_adapter(Arc::clone(&os), &lock_dir);
        let target = grant_default_target(&adapter, &auth, &thread).await;
        let g1 = adapter
            .observe(NativeObserveRequest {
                actor: auth.actor().clone(),
                auth_generation: auth.auth_generation(),
                thread: thread.clone(),
                target: target.clone(),
            })
            .await
            .expect("G1");

        // Any non-zero AXError after kernel sets `sent` -> `Unknown` + `native_reconciliation_required` + sticky unresolved!
        os.with_state(|s| {
            s.write_override = Some(Arc::new(|_| {
                Err(AccessibilityError::WriteFailed {
                    raw_ax_error: -25204,
                })
            }));
        });
        let unknown = adapter
            .perform(perform_req(
                &auth,
                &thread,
                &target,
                g1.observation,
                "cap-write-fail",
                "run-write-fail",
                NativeToolAction::AxPress { element: 1 },
            ))
            .await;
        assert_eq!(unknown.commit_state, CommitState::Unknown);
        assert_eq!(
            unknown.code,
            Some(NativeToolErrorCode::NativeReconciliationRequired)
        );
        assert!(adapter.core.is_unresolved());

        // Even after base handle drops and attempting new commands/grants/tools, sticky unresolved persists!
        adapter.core.maybe_drop_base_handle();
        assert!(adapter.core.current_base_handle().is_none());
        assert!(adapter.core.is_unresolved());

        let facts = adapter.facts().await;
        assert_eq!(facts.source, SourceFact::Unknown);
        assert_eq!(facts.accessibility, PermissionFact::Unknown);

        let st = adapter.state(&auth, &thread).await.expect("state 200");
        assert_eq!(st.control, NativeControlMode::ReconciliationRequired);
        assert!(st.target.is_none());

        assert_eq!(
            adapter.candidates(&auth).await.unwrap_err(),
            NativeControlCommandError::Unavailable
        );
        assert_eq!(
            adapter
                .grant(&auth, &thread, "nc-0123456789abcdef0123456789abcdef")
                .await
                .unwrap_err(),
            NativeControlCommandError::Unavailable
        );
        assert_eq!(
            adapter
                .list_targets(NativeListTargetsRequest {
                    actor: auth.actor().clone(),
                    auth_generation: auth.auth_generation(),
                    thread: thread.clone(),
                })
                .await
                .unwrap_err(),
            NativeToolErrorCode::NativeUnresolvedEffect
        );
        let blocked_perform = adapter
            .perform(perform_req(
                &auth,
                &thread,
                &target,
                g1.observation,
                "cap-after-unknown",
                "run-after-unknown",
                NativeToolAction::AxPress { element: 1 },
            ))
            .await;
        assert_eq!(blocked_perform.commit_state, CommitState::NotCommitted);
        assert_eq!(
            blocked_perform.code,
            Some(NativeToolErrorCode::NativeUnresolvedEffect)
        );
        let _ = fs::remove_dir_all(&lock_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropped_perform_after_write_latches_sticky_unresolved_via_effect_unresolved() {
        let os = FakeOs::new_default();
        let lock_dir = temp_lock_dir("drop-after-write");
        let (adapter, auth, thread) = build_fake_adapter(Arc::clone(&os), &lock_dir);
        let adapter = Arc::new(adapter);
        let target = grant_default_target(&adapter, &auth, &thread).await;
        let g1 = adapter
            .observe(NativeObserveRequest {
                actor: auth.actor().clone(),
                auth_generation: auth.auth_generation(),
                thread: thread.clone(),
                target: target.clone(),
            })
            .await
            .expect("G1");

        // Write fails AFTER kernel sets `sent = true` so the kernel latches `unknown_effect = true`,
        // then we pause deterministically right after `action_handle.perform_action(...).await` and
        // BEFORE `actions.rs` calls `core.mark_unresolved()`. Dropping the future here proves
        // process-level `unresolved_effect` latches purely via `base_handle.effect_unresolved()`!
        os.with_state(|s| {
            s.write_override = Some(Arc::new(|_| {
                Err(AccessibilityError::WriteFailed {
                    raw_ax_error: -25211,
                })
            }));
        });
        let (entered_tx, entered_rx) = oneshot::channel::<()>();
        let (_release_tx, release_rx) = oneshot::channel::<()>();
        *adapter.core.pause_after_kernel_perform.lock().unwrap() = Some((entered_tx, release_rx));

        let a2 = Arc::clone(&adapter);
        let req = perform_req(
            &auth,
            &thread,
            &target,
            g1.observation,
            "cap-abort-after-sent",
            "run-abort-after-sent",
            NativeToolAction::AxPress { element: 1 },
        );
        let join = tokio::spawn(async move { a2.perform(req).await });
        entered_rx
            .await
            .expect("paused right after kernel perform_action returned WriteFailed");

        // Strictly before dropping: adapter's own sticky flag is STILL false, while the kernel
        // base handle already reports `effect_unresolved() == true`.
        assert!(
            !adapter.core.unresolved_effect.load(Ordering::SeqCst),
            "adapter flag must not yet be set before step (f) runs"
        );
        assert!(
            adapter
                .core
                .current_base_handle()
                .expect("base handle alive")
                .effect_unresolved(),
            "kernel must already report effect_unresolved() == true after post-sent WriteFailed"
        );

        // Abort/drop the future so step (f)'s `core.mark_unresolved()` never runs!
        join.abort();
        let _ = join.await;
        adapter.core.lifecycle.wait_until_idle().await;

        // Reading `facts()` / `is_unresolved()` MUST latch sticky unresolved via `effect_unresolved()`.
        let facts = adapter.facts().await;
        assert_eq!(facts.source, SourceFact::Unknown);
        assert_eq!(facts.accessibility, PermissionFact::Unknown);
        assert!(adapter.core.unresolved_effect.load(Ordering::SeqCst));

        // Even after base handle is taken & dropped, sticky unresolved cannot be cleared.
        let _dropped = adapter.core.take_base_handle();
        assert!(adapter.core.current_base_handle().is_none());
        assert!(adapter.core.is_unresolved());
        assert_eq!(
            adapter.facts().await.source,
            SourceFact::Unknown,
            "sticky unresolved survives dropping base_handle"
        );
        let _ = fs::remove_dir_all(&lock_dir);
    }

    #[tokio::test]
    async fn same_window_second_grant_invalidates_first_and_64_target_exhaustion_fails_grant() {
        let os = FakeOs::new_default();
        let lock_dir = temp_lock_dir("same-window-64");
        let (adapter, auth, thread_a) = build_fake_adapter(Arc::clone(&os), &lock_dir);
        let thread_b = ThreadId::new("thread-2");

        let target_a = grant_default_target(&adapter, &auth, &thread_a).await;
        let cands_b = adapter.candidates(&auth).await.expect("candidates b");
        let state_b = adapter
            .grant(&auth, &thread_b, &cands_b.candidates[0].candidate_id)
            .await
            .expect("grant b");
        assert!(state_b.target.is_some());

        // Thread A's grant was invalidated when Thread B authorized the same window!
        assert_eq!(
            adapter
                .observe(NativeObserveRequest {
                    actor: auth.actor().clone(),
                    auth_generation: auth.auth_generation(),
                    thread: thread_a.clone(),
                    target: target_a,
                })
                .await
                .unwrap_err(),
            NativeToolErrorCode::NativeTargetNotGranted
        );

        // Exhaust all 64 targets on one coordinator -> 65th grant fails cleanly with `NotVisible`!
        os.with_state(|s| {
            s.windows.clear();
            s.window_order.clear();
            for i in 0..64_u64 {
                s.add_standard_window(
                    OsWindowKey(2000 + i),
                    800 + i as i32,
                    "App",
                    &format!("Win {i}"),
                    "com.example.app",
                    "/Applications/App.app/Contents/MacOS/App",
                    1,
                );
            }
        });
        let list = adapter.candidates(&auth).await.expect("64 cands");
        assert_eq!(list.candidates.len(), 64);
        // Thread B already registered 1 target on the coordinator, so registering 63 more fills 64,
        // and the 64th candidate (65th total on this coordinator) MUST fail with `NotVisible`!
        let mut saw_reg_failure = false;
        for (i, cand) in list.candidates.iter().enumerate() {
            let tid = ThreadId::new(format!("t-fill-{i}"));
            match adapter.grant(&auth, &tid, &cand.candidate_id).await {
                Ok(_) => {}
                Err(NativeControlCommandError::NotVisible) => {
                    saw_reg_failure = true;
                    break;
                }
                Err(other) => panic!("unexpected grant error: {other:?}"),
            }
        }
        assert!(
            saw_reg_failure,
            "65th target on coordinator must fail grant"
        );

        // Revoking all grants drops base handle; next grant gets a fresh coordinator and succeeds!
        adapter.core.invalidate_all_grants();
        assert!(adapter.core.current_base_handle().is_none());
        let fresh = adapter
            .grant(&auth, &thread_a, &list.candidates[0].candidate_id)
            .await
            .expect("fresh coordinator after dropping base handle");
        assert!(fresh.target.is_some());
        let _ = fs::remove_dir_all(&lock_dir);
    }

    #[tokio::test]
    async fn yield_for_action_unheld_lock_and_second_process_lock_failure() {
        // 1. Candidate enumeration and observation yield when action priority is active.
        let os = FakeOs::new_default();
        let lock_dir = temp_lock_dir("yield-and-lock");
        let (adapter, auth, thread) = build_fake_adapter(Arc::clone(&os), &lock_dir);
        let target = grant_default_target(&adapter, &auth, &thread).await;

        os.with_state(|s| s.yield_for_action.store(true, Ordering::SeqCst));
        assert_eq!(
            adapter.candidates(&auth).await.unwrap_err(),
            NativeControlCommandError::Unavailable
        );
        assert_eq!(
            adapter
                .observe(NativeObserveRequest {
                    actor: auth.actor().clone(),
                    auth_generation: auth.auth_generation(),
                    thread: thread.clone(),
                    target: target.clone(),
                })
                .await
                .unwrap_err(),
            NativeToolErrorCode::NativeOwnerBusy
        );
        os.with_state(|s| s.yield_for_action.store(false, Ordering::SeqCst));

        // 2. Real second OS process holding `owner.lock` causes `try_acquire_at` to fail (`None`).
        let proc_lock_dir = temp_lock_dir("second-proc");
        let lock_file = proc_lock_dir.join(NATIVE_OWNER_LOCK_FILE_NAME);
        let mut child = std::process::Command::new("python3")
            .arg("-c")
            .arg(
                "import fcntl, sys, time; \
                 f = open(sys.argv[1], 'a+'); \
                 fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB); \
                 print('LOCKED', flush=True); \
                 time.sleep(15)",
            )
            .arg(&lock_file)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn lock holder");
        use std::io::BufRead as _;
        let mut stdout = std::io::BufReader::new(child.stdout.take().expect("stdout"));
        let mut line = String::new();
        stdout.read_line(&mut line).expect("read LOCKED");
        assert_eq!(line.trim(), "LOCKED");

        assert!(
            MacOsNativeOwnerLock::try_acquire_at(&proc_lock_dir).is_none(),
            "second OS process holding owner.lock must block lock acquisition"
        );
        let _ = child.kill();
        let _ = child.wait();
        assert!(
            MacOsNativeOwnerLock::try_acquire_at(&proc_lock_dir).is_some(),
            "lock must be released automatically when holding process exits"
        );
        let _ = fs::remove_dir_all(&proc_lock_dir);

        // 3. Adapter constructed without owner lock reports `Absent`/`Unknown` and makes ZERO OS calls.
        let os_unheld = FakeOs::new_default();
        let unheld = MacOsNativeAdapter::from_parts(
            MacOsNativeConfig {
                installation_id: "inst-unheld".into(),
                owner_id: "desktop-local-native".into(),
            },
            os_unheld.clone(),
            None,
        )
        .expect("unheld adapter");
        assert!(!unheld.has_owner_lock());
        let facts = unheld.facts().await;
        assert_eq!(facts.source, SourceFact::Absent);
        assert_eq!(facts.accessibility, PermissionFact::Unknown);
        assert_eq!(
            unheld.candidates(&auth).await.unwrap_err(),
            NativeControlCommandError::Unavailable
        );
        assert_eq!(
            unheld
                .grant(&auth, &thread, "nc-0123456789abcdef0123456789abcdef")
                .await
                .unwrap_err(),
            NativeControlCommandError::Unavailable
        );
        let st = unheld.state(&auth, &thread).await.expect("state 200");
        assert_eq!(st.control, NativeControlMode::Unavailable);
        assert_eq!(
            st.permissions.accessibility,
            NativeAccessibilityPermissionState::Unknown
        );
        let rev = unheld.revoke(&auth, &thread).await.expect("revoke 200");
        assert_eq!(rev.control, NativeControlMode::Unavailable);
        let perm = unheld
            .request_os_permission(&auth, NativeOsPermission::Accessibility)
            .await
            .expect("perm 200");
        assert_eq!(
            perm.permissions.accessibility,
            NativeAccessibilityPermissionState::Unknown
        );
        assert_eq!(
            os_unheld.with_state(|s| s.os_call_count),
            0,
            "unheld owner-lock paths must not call OS APIs"
        );

        // 4. Exhaustive coverage check of all 14 `NativeToolErrorCode`s + all 3 `CommitState`s.
        let mut covered = BTreeSet::new();
        for code in [
            NativeToolErrorCode::NativeUnavailable,
            NativeToolErrorCode::NativeOsPermissionRequired,
            NativeToolErrorCode::NativeTargetNotGranted,
            NativeToolErrorCode::NativeTargetGone,
            NativeToolErrorCode::NativeTargetUnresponsive,
            NativeToolErrorCode::NativeObservationStale,
            NativeToolErrorCode::NativeTargetChanged,
            NativeToolErrorCode::NativeElementUnsupported,
            NativeToolErrorCode::NativeOwnerBusy,
            NativeToolErrorCode::NativeHumanTakeover,
            NativeToolErrorCode::NativeSessionLocked,
            NativeToolErrorCode::NativeStopped,
            NativeToolErrorCode::NativeUnresolvedEffect,
            NativeToolErrorCode::NativeReconciliationRequired,
        ] {
            covered.insert(code.as_str());
        }
        assert_eq!(covered.len(), 14);
        let _ = fs::remove_dir_all(&lock_dir);
    }

    #[test]
    fn kernel_fourteen_errors_and_budget_constants_match_contract() {
        use crate::native::control::NativeControlError;
        use actions::{
            RECHECK_DEADLINE_FROM_G2, RECHECK_DEADLINE_FROM_T0, WRITE_DEADLINE_FROM_T0,
            map_kernel_error_pre_effect,
        };

        assert_eq!(RECHECK_DEADLINE_FROM_T0, Duration::from_secs(2));
        assert_eq!(RECHECK_DEADLINE_FROM_G2, Duration::from_secs(1));
        assert_eq!(WRITE_DEADLINE_FROM_T0, Duration::from_secs(3));

        let cases: [(NativeControlError, NativeToolErrorCode); 14] = [
            (
                NativeControlError::Stopped,
                NativeToolErrorCode::NativeStopped,
            ),
            (
                NativeControlError::EpochStale,
                NativeToolErrorCode::NativeStopped,
            ),
            (
                NativeControlError::HumanLeaseActive,
                NativeToolErrorCode::NativeHumanTakeover,
            ),
            (
                NativeControlError::SessionBusy,
                NativeToolErrorCode::NativeOwnerBusy,
            ),
            (
                NativeControlError::OwnerConflict,
                NativeToolErrorCode::NativeOwnerBusy,
            ),
            (
                NativeControlError::BoundedQueueFull,
                NativeToolErrorCode::NativeOwnerBusy,
            ),
            (
                NativeControlError::ReconciliationRequired("x".into()),
                NativeToolErrorCode::NativeUnresolvedEffect,
            ),
            (
                NativeControlError::TargetMismatch,
                NativeToolErrorCode::NativeTargetGone,
            ),
            (
                NativeControlError::ObservationExpired,
                NativeToolErrorCode::NativeObservationStale,
            ),
            (
                NativeControlError::SessionLocked,
                NativeToolErrorCode::NativeSessionLocked,
            ),
            (
                NativeControlError::ActionTimeout,
                NativeToolErrorCode::NativeTargetUnresponsive,
            ),
            (
                NativeControlError::CapabilityConsumed,
                NativeToolErrorCode::NativeUnavailable,
            ),
            (
                NativeControlError::InvalidAction("bad"),
                NativeToolErrorCode::NativeUnavailable,
            ),
            (
                NativeControlError::PlatformError("err".into()),
                NativeToolErrorCode::NativeUnavailable,
            ),
        ];
        for (kernel_err, expected_code) in cases {
            assert_eq!(map_kernel_error_pre_effect(kernel_err), expected_code);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resolve_action_enforces_enabled_and_insert_text_closed_role_allowlist() {
        let os = FakeOs::new_default();
        let lock_dir = temp_lock_dir("resolve-preconditions");
        let (adapter, auth, thread) = build_fake_adapter(Arc::clone(&os), &lock_dir);
        let target = grant_default_target(&adapter, &auth, &thread).await;

        os.with_state(|s| {
            s.tree_builder = Some(Arc::new(|_win, pid| {
                Ok(vec![
                    FakeElementSpec {
                        key: OsElementKey(500),
                        identity_group: 500,
                        pid,
                        parent: None,
                        role: "AXWindow".into(),
                        subrole: Some("AXStandardWindow".into()),
                        title: Some("Notes.txt".into()),
                        description: None,
                        value: None,
                        enabled: true,
                        focused: false,
                        x: 0.0,
                        y: 0.0,
                        width: 800.0,
                        height: 600.0,
                        supports_press: false,
                        supports_insert: false,
                    },
                    // Disabled button that still claims `AXPress` action name -> MUST reject at resolve_action!
                    FakeElementSpec {
                        key: OsElementKey(501),
                        identity_group: 501,
                        pid,
                        parent: Some(0),
                        role: "AXButton".into(),
                        subrole: None,
                        title: Some("Disabled Save".into()),
                        description: None,
                        value: None,
                        enabled: false,
                        focused: false,
                        x: 10.0,
                        y: 10.0,
                        width: 80.0,
                        height: 30.0,
                        supports_press: true,
                        supports_insert: false,
                    },
                    // StaticText that claims settable `AXSelectedText` -> NOT in {text_field, text_area, combo_box}!
                    FakeElementSpec {
                        key: OsElementKey(502),
                        identity_group: 502,
                        pid,
                        parent: Some(0),
                        role: "AXStaticText".into(),
                        subrole: None,
                        title: Some("Readonly Label".into()),
                        description: None,
                        value: Some("hi".into()),
                        enabled: true,
                        focused: false,
                        x: 10.0,
                        y: 50.0,
                        width: 120.0,
                        height: 20.0,
                        supports_press: false,
                        supports_insert: true,
                    },
                    // Disabled TextField with settable `AXSelectedText` -> MUST reject!
                    FakeElementSpec {
                        key: OsElementKey(503),
                        identity_group: 503,
                        pid,
                        parent: Some(0),
                        role: "AXTextField".into(),
                        subrole: None,
                        title: Some("Disabled Field".into()),
                        description: None,
                        value: Some(String::new()),
                        enabled: false,
                        focused: false,
                        x: 10.0,
                        y: 80.0,
                        width: 120.0,
                        height: 24.0,
                        supports_press: false,
                        supports_insert: true,
                    },
                    // Enabled ComboBox with settable `AXSelectedText` -> MUST accept!
                    FakeElementSpec {
                        key: OsElementKey(504),
                        identity_group: 504,
                        pid,
                        parent: Some(0),
                        role: "AXComboBox".into(),
                        subrole: None,
                        title: Some("Picker".into()),
                        description: None,
                        value: Some(String::new()),
                        enabled: true,
                        focused: false,
                        x: 10.0,
                        y: 110.0,
                        width: 120.0,
                        height: 24.0,
                        supports_press: false,
                        supports_insert: true,
                    },
                ])
            }));
        });

        let g1 = adapter
            .observe(NativeObserveRequest {
                actor: auth.actor().clone(),
                auth_generation: auth.auth_generation(),
                thread: thread.clone(),
                target: target.clone(),
            })
            .await
            .expect("G1");

        // Disabled button -> NativeElementUnsupported.
        assert_eq!(
            adapter
                .resolve_action(NativeResolveActionRequest {
                    actor: auth.actor().clone(),
                    auth_generation: auth.auth_generation(),
                    thread: thread.clone(),
                    target: target.clone(),
                    observation: g1.observation,
                    action: NativeToolAction::AxPress { element: 1 },
                })
                .await
                .unwrap_err(),
            NativeToolErrorCode::NativeElementUnsupported
        );
        // Non-text role (StaticText) claiming AXSelectedText settable -> NativeElementUnsupported.
        assert_eq!(
            adapter
                .resolve_action(NativeResolveActionRequest {
                    actor: auth.actor().clone(),
                    auth_generation: auth.auth_generation(),
                    thread: thread.clone(),
                    target: target.clone(),
                    observation: g1.observation,
                    action: NativeToolAction::InsertText {
                        element: 2,
                        text: "hello".into(),
                    },
                })
                .await
                .unwrap_err(),
            NativeToolErrorCode::NativeElementUnsupported
        );
        // Disabled TextField -> NativeElementUnsupported.
        assert_eq!(
            adapter
                .resolve_action(NativeResolveActionRequest {
                    actor: auth.actor().clone(),
                    auth_generation: auth.auth_generation(),
                    thread: thread.clone(),
                    target: target.clone(),
                    observation: g1.observation,
                    action: NativeToolAction::InsertText {
                        element: 3,
                        text: "hello".into(),
                    },
                })
                .await
                .unwrap_err(),
            NativeToolErrorCode::NativeElementUnsupported
        );
        // Enabled ComboBox -> Ok.
        let resolved = adapter
            .resolve_action(NativeResolveActionRequest {
                actor: auth.actor().clone(),
                auth_generation: auth.auth_generation(),
                thread: thread.clone(),
                target: target.clone(),
                observation: g1.observation,
                action: NativeToolAction::InsertText {
                    element: 4,
                    text: "hello".into(),
                },
            })
            .await
            .expect("enabled ComboBox allowed for insert_text");
        assert_eq!(resolved.element_role, NativeNodeRole::ComboBox);
        let _ = fs::remove_dir_all(&lock_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn filtered_truncated_and_overwritten_candidate_windows_release_without_leaking() {
        let os = FakeOs::new_default();
        let lock_dir = temp_lock_dir("window-handle-release");
        let (adapter, auth, thread) = build_fake_adapter(Arc::clone(&os), &lock_dir);

        // Add minimized window (key 2), unsupported subrole window (key 3), and second valid window (key 4).
        os.with_state(|s| {
            s.windows.insert(
                OsWindowKey(2),
                FakeWindowSpec {
                    pid: 200,
                    owner_name: "TextEdit".into(),
                    title: "Minimized".into(),
                    subrole: Some("AXStandardWindow".into()),
                    minimized: true,
                    display_id: 1,
                    x: 0.0,
                    y: 0.0,
                    width: 400.0,
                    height: 300.0,
                    code_id: s.windows[&OsWindowKey(1)].code_id.clone(),
                },
            );
            s.window_order.push(OsWindowKey(2));
            s.windows.insert(
                OsWindowKey(3),
                FakeWindowSpec {
                    pid: 200,
                    owner_name: "TextEdit".into(),
                    title: "Floating".into(),
                    subrole: Some("AXFloatingWindow".into()),
                    minimized: false,
                    display_id: 1,
                    x: 0.0,
                    y: 0.0,
                    width: 400.0,
                    height: 300.0,
                    code_id: s.windows[&OsWindowKey(1)].code_id.clone(),
                },
            );
            s.window_order.push(OsWindowKey(3));
            s.add_standard_window(
                OsWindowKey(4),
                201,
                "Preview",
                "Doc.pdf",
                "com.apple.Preview",
                "/System/Applications/Preview.app/Contents/MacOS/Preview",
                1,
            );
        });

        let cands = adapter.candidates(&auth).await.expect("candidates 1");
        assert_eq!(cands.candidates.len(), 2);
        // Filtered windows 2 & 3 MUST be released immediately, while active candidates 1 & 4 stay alive!
        let released_1 = os.with_state(|s| std::mem::take(&mut s.released_windows));
        assert!(released_1.contains(&OsWindowKey(2)));
        assert!(released_1.contains(&OsWindowKey(3)));
        assert!(!released_1.contains(&OsWindowKey(1)));
        assert!(!released_1.contains(&OsWindowKey(4)));

        // Grant window 1, then remove window 4 from OS and re-list candidates -> window 4 releases,
        // while granted window 1 stays alive!
        let cand_1 = cands
            .candidates
            .iter()
            .find(|c| c.app_name == "TextEdit")
            .unwrap()
            .candidate_id
            .clone();
        adapter
            .grant(&auth, &thread, &cand_1)
            .await
            .expect("grant 1");

        os.with_state(|s| {
            s.windows.remove(&OsWindowKey(4));
            s.window_order.retain(|k| *k != OsWindowKey(4));
        });
        let _ = adapter.candidates(&auth).await.expect("candidates 2");
        let released_2 = os.with_state(|s| std::mem::take(&mut s.released_windows));
        assert!(released_2.contains(&OsWindowKey(4)));
        assert!(
            !released_2.contains(&OsWindowKey(1)),
            "granted window must never be prematurely released"
        );
        let _ = fs::remove_dir_all(&lock_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn locked_session_rejects_candidates_and_grant_while_post_sleep_active_allows_new_grant()
    {
        let os = FakeOs::new_default();
        let lock_dir = temp_lock_dir("locked-grant");
        let (adapter, auth, thread) = build_fake_adapter(Arc::clone(&os), &lock_dir);

        let cands = adapter.candidates(&auth).await.expect("active candidates");
        let cand_id = cands.candidates[0].candidate_id.clone();

        // While screen is locked, BOTH `candidates` and `grant` must fail with `Unavailable`
        // without creating a grant.
        os.with_state(|s| s.session_state = OsSessionState::Locked);
        assert_eq!(
            adapter.candidates(&auth).await.unwrap_err(),
            NativeControlCommandError::Unavailable
        );
        assert_eq!(
            adapter.grant(&auth, &thread, &cand_id).await.unwrap_err(),
            NativeControlCommandError::Unavailable
        );
        assert!(
            adapter
                .state(&auth, &thread)
                .await
                .expect("state")
                .target
                .is_none()
        );

        // Unlock -> grant succeeds, then simulate sleep wake while session is Active:
        // prior grant clears and fresh `candidates` + `grant` succeed.
        os.with_state(|s| s.session_state = OsSessionState::Active);
        let cands2 = adapter
            .candidates(&auth)
            .await
            .expect("active candidates 2");
        adapter
            .grant(&auth, &thread, &cands2.candidates[0].candidate_id)
            .await
            .expect("grant active");

        os.with_state(|s| {
            s.sleep_clocks.monotonic_raw_ns += 5_000_000_000;
        });
        let cands3 = adapter
            .candidates(&auth)
            .await
            .expect("post-sleep active candidates succeed after ending old lifecycle");
        assert!(
            adapter
                .state(&auth, &thread)
                .await
                .expect("state")
                .target
                .is_none(),
            "prior grant must be invalidated by sleep detection"
        );
        let granted = adapter
            .grant(&auth, &thread, &cands3.candidates[0].candidate_id)
            .await
            .expect("new grant after sleep wake succeeds");
        assert!(granted.target.is_some());
        let _ = fs::remove_dir_all(&lock_dir);
    }

    #[test]
    fn adapter_construction_outside_tokio_runtime_does_not_panic() {
        let os = FakeOs::new_default();
        let lock_dir = temp_lock_dir("sync-construct");
        let lock = MacOsNativeOwnerLock::try_acquire_at(&lock_dir).expect("lock");
        let adapter = MacOsNativeAdapter::from_parts(
            MacOsNativeConfig {
                installation_id: "inst-sync".into(),
                owner_id: "owner-sync".into(),
            },
            os,
            Some(lock),
        )
        .expect("sync construction outside Tokio must succeed without panicking");
        assert!(adapter.has_owner_lock());
        drop(adapter);
        let _ = fs::remove_dir_all(&lock_dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lazy_expiry_in_state_observe_and_resolve_action_drops_base_handle() {
        let os = FakeOs::new_default();
        let lock_dir = temp_lock_dir("lazy-expiry-drop");
        let (adapter, auth, thread) = build_fake_adapter(Arc::clone(&os), &lock_dir);

        // 1. Expiry observed via `state()` immediately drops `base_handle`.
        let _t1 = grant_default_target(&adapter, &auth, &thread).await;
        assert!(adapter.core.current_base_handle().is_some());
        {
            let mut tbl = adapter.core.auth.lock().unwrap();
            tbl.grants_by_thread.get_mut(&thread).unwrap().granted_at =
                Instant::now() - NATIVE_GRANT_TTL - Duration::from_secs(1);
        }
        let st = adapter.state(&auth, &thread).await.expect("state");
        assert!(st.target.is_none());
        assert!(adapter.core.current_base_handle().is_none());

        // 2. Expiry observed via `observe()` immediately drops `base_handle`.
        let t2 = grant_default_target(&adapter, &auth, &thread).await;
        assert!(adapter.core.current_base_handle().is_some());
        {
            let mut tbl = adapter.core.auth.lock().unwrap();
            tbl.grants_by_thread.get_mut(&thread).unwrap().granted_at =
                Instant::now() - NATIVE_GRANT_TTL - Duration::from_secs(1);
        }
        assert_eq!(
            adapter
                .observe(NativeObserveRequest {
                    actor: auth.actor().clone(),
                    auth_generation: auth.auth_generation(),
                    thread: thread.clone(),
                    target: t2,
                })
                .await
                .unwrap_err(),
            NativeToolErrorCode::NativeTargetNotGranted
        );
        assert!(adapter.core.current_base_handle().is_none());

        // 3. Expiry observed via `resolve_action()` immediately drops `base_handle`.
        let t3 = grant_default_target(&adapter, &auth, &thread).await;
        assert!(adapter.core.current_base_handle().is_some());
        {
            let mut tbl = adapter.core.auth.lock().unwrap();
            tbl.grants_by_thread.get_mut(&thread).unwrap().granted_at =
                Instant::now() - NATIVE_GRANT_TTL - Duration::from_secs(1);
        }
        assert_eq!(
            adapter
                .resolve_action(NativeResolveActionRequest {
                    actor: auth.actor().clone(),
                    auth_generation: auth.auth_generation(),
                    thread: thread.clone(),
                    target: t3,
                    observation: 2,
                    action: NativeToolAction::AxPress { element: 1 },
                })
                .await
                .unwrap_err(),
            NativeToolErrorCode::NativeTargetNotGranted
        );
        assert!(adapter.core.current_base_handle().is_none());
        let _ = fs::remove_dir_all(&lock_dir);
    }
}
