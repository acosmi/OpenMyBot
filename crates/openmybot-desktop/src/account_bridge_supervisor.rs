//! Host-side release verification and subprocess supervisor for the built-in account bridge plugin
//! (spec revision R486).
//!
//! Each Desktop Local installation runs at most one account bridge subprocess. File digests under
//! `account-bridge/` are verified from the release manifest before any process is spawned, child
//! environments are cleared to a fixed five-variable allowlist without proxy variables, each child
//! generation receives a dedicated per-instance loopback [`AccountBridgeEgress`] proxy with a fresh
//! 256-bit password in `hello.egressProxy`, `hello` / `hello_ok` verifies exact plugin version and
//! six-connector set equality within [`openmybot_account_bridge::HELLO_TIMEOUT`], `stderr` retains at
//! most the trailing 2 KiB in memory with redacted `Debug` output and never enters ordinary logs or
//! disk, crashes tear down in-flight requests and the retired generation's egress proxy without
//! replay while archiving per-connection destination/byte records across restarts, and application
//! shutdown sends `shutdown` with a 2-second grace before `SIGKILL`ing the child process group.

use std::collections::BTreeMap;
#[cfg(any(feature = "desktop-launcher", test))]
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

use openmybot_account_bridge::HELLO_TIMEOUT;
#[cfg(any(feature = "desktop-launcher", test))]
use openmybot_account_bridge::PROTOCOL;
use openmybot_account_bridge::frame::{FrameError, decode, encode, read_frame, write_frame};
use openmybot_account_bridge::protocol::{
    Connector, EgressProxy, HostFrame, PluginFrame, ProtocolName, ProxyCredential,
};
use openmybot_infra::account_bridge_egress::AccountBridgeEgress;
use openmybot_infra::net::scope_gateway::GATEWAY_RECORD_CAP;
pub use openmybot_infra::net::scope_gateway::GatewayConnectionRecord;
#[cfg(test)]
use openmybot_infra::net::scope_gateway::GatewayError;
use rustix::process::{Pid, Signal, kill_process_group};
#[cfg(any(feature = "desktop-launcher", test))]
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, BufReader};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use tokio::sync::{Mutex, mpsc, oneshot};

/// Fixed resource directory name beneath the Desktop release resource root (spec revision R486).
pub const ACCOUNT_BRIDGE_ROOT: &str = "account-bridge";

/// Only vendor HTTPS port admitted by the account bridge egress policy (spec revision R486).
pub const ACCOUNT_BRIDGE_VENDOR_PORT: u16 = 443;

/// Maximum shutdown wait after sending `shutdown` before `SIGKILL`ing the plugin process group
/// (spec revision R486).
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

/// Maximum wait for one read-only account bridge `usage` request (`Gap #6`).
pub const USAGE_SUMMARY_TIMEOUT: Duration = Duration::from_secs(15);

/// Maximum concurrent read-only `usage` calls across the host supervisor (`Gap #6`).
const MAX_CONCURRENT_USAGE_CALLS: usize = 4;

#[derive(Default)]
struct UsageLimiterState {
    in_flight: std::collections::BTreeSet<String>,
}

#[derive(Clone, Default)]
struct UsageLimiter(Arc<std::sync::Mutex<UsageLimiterState>>);

struct UsagePermit {
    state: Arc<std::sync::Mutex<UsageLimiterState>>,
    connection_id: String,
}

impl Drop for UsagePermit {
    fn drop(&mut self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.in_flight.remove(&self.connection_id);
    }
}

impl UsageLimiter {
    fn try_acquire(&self, connection_id: &str) -> Result<UsagePermit, AccountBridgeError> {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.in_flight.len() >= MAX_CONCURRENT_USAGE_CALLS
            || !guard.in_flight.insert(connection_id.to_owned())
        {
            return Err(AccountBridgeError::InvalidRequest("usage_busy"));
        }
        Ok(UsagePermit {
            state: Arc::clone(&self.0),
            connection_id: connection_id.to_owned(),
        })
    }
}

/// Maximum trailing non-NUL `stderr` bytes retained in memory per plugin process (spec revision R486).
pub const STDERR_TAIL_MAX_BYTES: usize = 2048;

/// Closed six-connector set enabled in the first macOS release (spec revision R486).
pub const ENABLED_CONNECTORS: [Connector; 6] = [
    Connector::Openai,
    Connector::Anthropic,
    Connector::Xai,
    Connector::Qwen,
    Connector::Kimi,
    Connector::Zai,
];

#[cfg(any(feature = "desktop-launcher", test))]
const ACCOUNT_BRIDGE_MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
const ACCOUNT_BRIDGE_MAX_ENTRIES: usize = 8192;
const STREAM_HASH_BUFFER_BYTES: usize = 64 * 1024;
// Darwin fcntl.h: refuse final-component symlinks and non-blocking FIFO opens.
const O_NOFOLLOW: i32 = 0x100;
const O_NONBLOCK: i32 = 0x4;

/// Verified vendor destination from the `account_bridge` release manifest segment (spec revision R486).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct VerifiedVendorHost {
    host: String,
    port: u16,
}

impl VerifiedVendorHost {
    /// Canonical lowercase vendor domain name without wildcards.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Verified destination TCP port (`443`).
    pub fn port(&self) -> u16 {
        self.port
    }
}

#[derive(Clone)]
struct VerifiedAccountBridgeFile {
    path: String,
    bytes: u64,
    sha256: [u8; 32],
}

/// Verified `account_bridge` release segment (spec revision R486).
///
/// All fields remain private so callers cannot construct an unverified executable path or mutate
/// pinned file digests.
#[derive(Clone)]
pub struct VerifiedAccountBridge {
    dir: PathBuf,
    executable: PathBuf,
    executable_rel: String,
    plugin_version: String,
    vendor_hosts: Vec<VerifiedVendorHost>,
    files: Vec<VerifiedAccountBridgeFile>,
}

impl fmt::Debug for VerifiedAccountBridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VerifiedAccountBridge(<verified-account-bridge>)")
    }
}

impl VerifiedAccountBridge {
    /// Exact plugin version string expected in `hello_ok`.
    pub fn plugin_version(&self) -> &str {
        &self.plugin_version
    }

    /// Closed vendor host and port allowlist declared by the verified release manifest.
    pub fn vendor_hosts(&self) -> &[VerifiedVendorHost] {
        &self.vendor_hosts
    }

    /// Lowercase hex SHA-256 digest of the verified plugin executable (`spec revision R494`).
    #[must_use]
    pub fn executable_sha256_hex(&self) -> Option<String> {
        self.files
            .iter()
            .find(|file| file.path == self.executable_rel)
            .map(|file| {
                let mut hex = String::with_capacity(64);
                for byte in file.sha256 {
                    use std::fmt::Write as _;
                    let _ = write!(&mut hex, "{byte:02x}");
                }
                hex
            })
    }

    /// Re-verify the exact `account-bridge/` directory inventory and streaming SHA-256 digests on
    /// disk without following symlinks or buffering whole binaries in memory.
    pub(crate) fn verify_on_disk(&self) -> Result<(), AccountBridgeVerifyError> {
        require_real_directory(&self.dir)?;
        let expected_by_path: BTreeMap<&str, &VerifiedAccountBridgeFile> =
            self.files.iter().map(|f| (f.path.as_str(), f)).collect();
        let mut pending = vec![self.dir.clone()];
        let mut visited = 0_usize;
        let mut matched_files = 0_usize;
        while let Some(directory) = pending.pop() {
            for entry in fs::read_dir(directory).map_err(|_| AccountBridgeVerifyError::Resource)? {
                visited += 1;
                if visited > ACCOUNT_BRIDGE_MAX_ENTRIES {
                    return Err(AccountBridgeVerifyError::Resource);
                }
                let path = entry
                    .map_err(|_| AccountBridgeVerifyError::Resource)?
                    .path();
                let metadata =
                    fs::symlink_metadata(&path).map_err(|_| AccountBridgeVerifyError::Resource)?;
                let relative = path
                    .strip_prefix(&self.dir)
                    .ok()
                    .and_then(Path::to_str)
                    .ok_or(AccountBridgeVerifyError::Resource)?;
                if !valid_relative_path(relative) || metadata.file_type().is_symlink() {
                    return Err(AccountBridgeVerifyError::Resource);
                }
                if metadata.is_dir() {
                    let prefix = format!("{relative}/");
                    if !expected_by_path
                        .keys()
                        .any(|item| item.starts_with(&prefix))
                    {
                        return Err(AccountBridgeVerifyError::Resource);
                    }
                    pending.push(path);
                } else {
                    let expected = expected_by_path
                        .get(relative)
                        .ok_or(AccountBridgeVerifyError::Resource)?;
                    let require_exec = relative == self.executable_rel;
                    verify_streaming_file(&path, expected.bytes, &expected.sha256, require_exec)?;
                    matched_files += 1;
                }
            }
        }
        if matched_files != self.files.len() {
            return Err(AccountBridgeVerifyError::Resource);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AccountBridgeVerifyError {
    #[cfg(any(feature = "desktop-launcher", test))]
    Manifest,
    Resource,
}

#[cfg(any(feature = "desktop-launcher", test))]
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountBridgeManifestSegment {
    pub(crate) root: String,
    pub(crate) plugin_version: String,
    pub(crate) protocol: String,
    pub(crate) executable: String,
    pub(crate) vendor_hosts: Vec<AccountBridgeManifestHost>,
    pub(crate) files: Vec<AccountBridgeManifestFile>,
}

#[cfg(any(feature = "desktop-launcher", test))]
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountBridgeManifestHost {
    pub(crate) host: String,
    pub(crate) port: u16,
}

#[cfg(any(feature = "desktop-launcher", test))]
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountBridgeManifestFile {
    pub(crate) path: String,
    pub(crate) bytes: u64,
    pub(crate) sha256: String,
}

#[cfg(any(feature = "desktop-launcher", test))]
impl AccountBridgeManifestSegment {
    pub(crate) fn validate_manifest(&self) -> Result<(), AccountBridgeVerifyError> {
        let _ = self.parse_inventory()?;
        Ok(())
    }

    pub(crate) fn verify_tree(
        &self,
        release_root: &Path,
    ) -> Result<VerifiedAccountBridge, AccountBridgeVerifyError> {
        let (vendor_hosts, files) = self.parse_inventory()?;
        let dir = release_root.join(&self.root);
        let executable = dir.join(&self.executable);
        let verified = VerifiedAccountBridge {
            dir,
            executable,
            executable_rel: self.executable.clone(),
            plugin_version: self.plugin_version.clone(),
            vendor_hosts,
            files,
        };
        verified.verify_on_disk()?;
        Ok(verified)
    }

    fn parse_inventory(
        &self,
    ) -> Result<(Vec<VerifiedVendorHost>, Vec<VerifiedAccountBridgeFile>), AccountBridgeVerifyError>
    {
        if self.root != ACCOUNT_BRIDGE_ROOT
            || self.protocol != PROTOCOL
            || !valid_plugin_version(&self.plugin_version)
            || !valid_relative_path(&self.executable)
            || self.vendor_hosts.is_empty()
            || self.vendor_hosts.len() > 256
            || self.files.is_empty()
            || self.files.len() > ACCOUNT_BRIDGE_MAX_ENTRIES
        {
            return Err(AccountBridgeVerifyError::Manifest);
        }
        let mut seen_hosts = BTreeSet::new();
        let mut vendor_hosts = Vec::with_capacity(self.vendor_hosts.len());
        for entry in &self.vendor_hosts {
            if entry.port != ACCOUNT_BRIDGE_VENDOR_PORT
                || !valid_exact_vendor_host(&entry.host)
                || !seen_hosts.insert(entry.host.as_str())
            {
                return Err(AccountBridgeVerifyError::Manifest);
            }
            vendor_hosts.push(VerifiedVendorHost {
                host: entry.host.clone(),
                port: entry.port,
            });
        }
        let mut lower_names = BTreeSet::new();
        let mut files = Vec::with_capacity(self.files.len());
        let mut total_bytes = 0_u64;
        let mut found_executable = false;
        for file in &self.files {
            let Some(sha256) = decode_lower_hex_32(&file.sha256) else {
                return Err(AccountBridgeVerifyError::Manifest);
            };
            if !valid_relative_path(&file.path)
                || !lower_names.insert(file.path.to_ascii_lowercase())
            {
                return Err(AccountBridgeVerifyError::Manifest);
            }
            total_bytes = total_bytes
                .checked_add(file.bytes)
                .ok_or(AccountBridgeVerifyError::Manifest)?;
            if total_bytes > ACCOUNT_BRIDGE_MAX_TOTAL_BYTES {
                return Err(AccountBridgeVerifyError::Manifest);
            }
            if file.path == self.executable {
                found_executable = true;
            }
            files.push(VerifiedAccountBridgeFile {
                path: file.path.clone(),
                bytes: file.bytes,
                sha256,
            });
        }
        if !found_executable {
            return Err(AccountBridgeVerifyError::Manifest);
        }
        Ok((vendor_hosts, files))
    }
}

/// Redacted in-memory buffer holding at most the trailing [`STDERR_TAIL_MAX_BYTES`] of a plugin
/// child's `stderr` (spec revision R486).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct StderrTail(Vec<u8>);

impl StderrTail {
    /// Number of retained non-NUL trailing bytes (`<= 2048`).
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether zero trailing bytes were captured.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Raw retained trailing bytes. Callers must never persist this slice to disk or emit it to
    /// ordinary logs, audit payloads, or GUI state.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for StderrTail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StderrTail(<redacted {}B>)", self.0.len())
    }
}

/// Stable reason why the account bridge plugin could not pass launch or `hello` verification
/// (spec revision R486).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountBridgeBlockedReason {
    /// On-disk files or digests under `account-bridge/` failed verification before spawn.
    DigestMismatch,
    /// Starting the dedicated per-instance loopback egress proxy failed before spawn.
    EgressFailed,
    /// Creating the child OS process failed.
    SpawnFailed,
    /// `hello_ok` did not arrive within [`openmybot_account_bridge::HELLO_TIMEOUT`].
    HelloTimeout,
    /// Framing, EOF, or unexpected reply occurred during `hello`.
    HelloProtocolFailed,
    /// `hello_ok.plugin_version` was not byte-equal to the verified release manifest version.
    PluginVersionMismatch,
    /// `hello_ok.connectors` did not equal the six-connector enabled set.
    ConnectorSetMismatch,
}

/// Host supervisor errors for the built-in account bridge plugin (spec revision R486).
#[derive(Debug, thiserror::Error)]
pub enum AccountBridgeError {
    /// Pre-spawn verification or `hello` failed; maps to `account_bridge_source_blocked`.
    #[error("account_bridge_source_blocked: {reason:?}")]
    SourceBlocked {
        /// Structured blocked cause without raw paths or stderr contents.
        reason: AccountBridgeBlockedReason,
        /// Redacted in-memory stderr tail captured before termination.
        stderr_tail: StderrTail,
    },
    /// Caller supplied a control frame where an attributed request or cancel frame was required.
    #[error("account_bridge_invalid_request: {0}")]
    InvalidRequest(&'static str),
    /// Outgoing frame failed protocol encoding or size validation.
    #[error("account_bridge_frame_error: {0}")]
    Frame(#[from] FrameError),
    /// The plugin process exited or violated framing while handling an active request.
    #[error("account_bridge_process_exited: generation={generation}")]
    ProcessExited {
        /// Monotonic supervisor instance generation that terminated.
        generation: u64,
        /// Redacted in-memory stderr tail of the exited process.
        stderr_tail: StderrTail,
    },
}

/// Snapshot of a running verified account bridge child instance (spec revision R486).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountBridgeInstanceInfo {
    /// Monotonic supervisor generation (`1` on first spawn, incremented on each restart).
    pub generation: u64,
    /// OS process identifier of the live plugin child.
    pub pid: u32,
}

#[derive(Clone)]
struct InstanceExit {
    generation: u64,
    stderr_tail: StderrTail,
}

enum Waiter {
    Unary(oneshot::Sender<Result<PluginFrame, InstanceExit>>),
    Infer(mpsc::UnboundedSender<Result<PluginFrame, InstanceExit>>),
}

#[derive(Default)]
struct PendingState {
    closed: Option<InstanceExit>,
    waiters: BTreeMap<String, WaiterEntry>,
    load_aliases: BTreeMap<String, String>,
}

struct WaiterEntry {
    load_id: Option<String>,
    waiter: Waiter,
}

impl PendingState {
    fn remove_entry(&mut self, primary_id: &str) -> Option<WaiterEntry> {
        let entry = self.waiters.remove(primary_id)?;
        if let Some(load_id) = &entry.load_id {
            self.load_aliases.remove(load_id);
        }
        Some(entry)
    }

    fn resolve_primary(&self, incoming_id: &str) -> Option<String> {
        if self.waiters.contains_key(incoming_id) {
            Some(incoming_id.to_owned())
        } else {
            self.load_aliases.get(incoming_id).cloned()
        }
    }

    fn close_and_fail_all(&mut self, exit: InstanceExit) {
        if self.closed.is_none() {
            self.closed = Some(exit.clone());
        }
        let final_exit = self.closed.clone().unwrap_or(exit);
        self.load_aliases.clear();
        for (_, entry) in std::mem::take(&mut self.waiters) {
            match entry.waiter {
                Waiter::Unary(tx) => {
                    let _ = tx.send(Err(final_exit.clone()));
                }
                Waiter::Infer(tx) => {
                    let _ = tx.send(Err(final_exit.clone()));
                }
            }
        }
    }
}

struct PendingGuard {
    pending: Arc<std::sync::Mutex<PendingState>>,
    primary_id: Option<String>,
}

impl PendingGuard {
    fn new(pending: Arc<std::sync::Mutex<PendingState>>, primary_id: String) -> Self {
        Self {
            pending,
            primary_id: Some(primary_id),
        }
    }

    fn disarm(&mut self) {
        self.primary_id = None;
    }
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        if let Some(primary_id) = self.primary_id.take()
            && let Ok(mut guard) = self.pending.lock()
        {
            let _ = guard.remove_entry(&primary_id);
        }
    }
}

/// Streaming receiver for `infer_event` and terminal `infer_end` / `error` /
/// `credential_rejected` frames of one `infer` request (spec revision R486).
pub struct AccountBridgeInferStream {
    generation: u64,
    stderr_buf: Arc<std::sync::Mutex<Vec<u8>>>,
    rx: mpsc::UnboundedReceiver<Result<PluginFrame, InstanceExit>>,
    guard: PendingGuard,
    finished: bool,
}

impl fmt::Debug for AccountBridgeInferStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountBridgeInferStream(..)")
    }
}

impl AccountBridgeInferStream {
    /// Receive the next event or terminal frame of this `infer` request. Returns `Ok(None)` once a
    /// terminal frame has already been yielded.
    pub async fn next_frame(&mut self) -> Result<Option<PluginFrame>, AccountBridgeError> {
        if self.finished {
            return Ok(None);
        }
        match self.rx.recv().await {
            Some(Ok(frame)) => {
                if !matches!(frame, PluginFrame::InferEvent { .. }) {
                    self.finished = true;
                    self.guard.disarm();
                }
                Ok(Some(frame))
            }
            Some(Err(exit)) => {
                self.finished = true;
                self.guard.disarm();
                Err(AccountBridgeError::ProcessExited {
                    generation: exit.generation,
                    stderr_tail: exit.stderr_tail,
                })
            }
            None => {
                self.finished = true;
                self.guard.disarm();
                let stderr_tail = self
                    .stderr_buf
                    .lock()
                    .map(|buf| StderrTail(buf.clone()))
                    .unwrap_or_default();
                Err(AccountBridgeError::ProcessExited {
                    generation: self.generation,
                    stderr_tail,
                })
            }
        }
    }
}

#[derive(Default)]
struct ArchivedRecords {
    records: Vec<GatewayConnectionRecord>,
    dropped: u64,
}

impl ArchivedRecords {
    fn append(&mut self, incoming: Vec<GatewayConnectionRecord>, incoming_dropped: u64) {
        self.dropped = self.dropped.saturating_add(incoming_dropped);
        for record in incoming {
            if self.records.len() < GATEWAY_RECORD_CAP {
                self.records.push(record);
            } else {
                self.dropped = self.dropped.saturating_add(1);
            }
        }
    }
}

async fn retire_standalone_egress(
    egress: AccountBridgeEgress,
    archived_records: &std::sync::Mutex<ArchivedRecords>,
) {
    if let Ok((records, dropped)) = egress.shutdown().await
        && let Ok(mut archive) = archived_records.lock()
    {
        archive.append(records, dropped);
    }
}

async fn retire_instance_egress(
    egress_slot: &Mutex<Option<AccountBridgeEgress>>,
    archived_records: &std::sync::Mutex<ArchivedRecords>,
) {
    let mut guard = egress_slot.lock().await;
    if let Some(egress) = guard.take()
        && let Ok((records, dropped)) = egress.shutdown().await
        && let Ok(mut archive) = archived_records.lock()
    {
        archive.append(records, dropped);
    }
}

struct RunningInstance {
    generation: u64,
    pid: u32,
    pgid: Pid,
    stdin: Mutex<Option<ChildStdin>>,
    child: Mutex<Option<Child>>,
    egress: Arc<Mutex<Option<AccountBridgeEgress>>>,
    archived_records: Arc<std::sync::Mutex<ArchivedRecords>>,
    pending: Arc<std::sync::Mutex<PendingState>>,
    stderr_buf: Arc<std::sync::Mutex<Vec<u8>>>,
    stderr_task: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
    stdout_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl RunningInstance {
    fn stderr_snapshot(&self) -> StderrTail {
        let bytes = self
            .stderr_buf
            .lock()
            .map(|buf| buf.clone())
            .unwrap_or_default();
        StderrTail(bytes)
    }

    async fn probe_live(&self) -> bool {
        let already_closed = self
            .pending
            .lock()
            .map(|state| state.closed.is_some())
            .unwrap_or(true);
        let mut child_guard = self.child.lock().await;
        if already_closed {
            if let Some(mut child) = child_guard.take() {
                if matches!(child.try_wait(), Ok(None)) {
                    let _ = kill_process_group(self.pgid, Signal::KILL);
                }
                let _ = child.wait().await;
            }
            drop(child_guard);
            if let Some(handle) = self.stderr_task.lock().await.take() {
                let _ = tokio::time::timeout(Duration::from_millis(200), handle).await;
            }
            retire_instance_egress(&self.egress, &self.archived_records).await;
            return false;
        }
        let Some(child) = child_guard.as_mut() else {
            drop(child_guard);
            retire_instance_egress(&self.egress, &self.archived_records).await;
            return false;
        };
        match child.try_wait() {
            Ok(None) => true,
            Ok(Some(_)) | Err(_) => {
                if let Some(mut child) = child_guard.take() {
                    let _ = child.wait().await;
                }
                drop(child_guard);
                if let Some(handle) = self.stderr_task.lock().await.take() {
                    let _ = tokio::time::timeout(Duration::from_millis(200), handle).await;
                }
                retire_instance_egress(&self.egress, &self.archived_records).await;
                let exit = InstanceExit {
                    generation: self.generation,
                    stderr_tail: self.stderr_snapshot(),
                };
                if let Ok(mut pending) = self.pending.lock() {
                    pending.close_and_fail_all(exit);
                }
                false
            }
        }
    }

    async fn write_frames(&self, frames: &[Vec<u8>]) -> Result<(), AccountBridgeError> {
        let mut stdin_guard = self.stdin.lock().await;
        let Some(stdin) = stdin_guard.as_mut() else {
            return Err(AccountBridgeError::ProcessExited {
                generation: self.generation,
                stderr_tail: self.stderr_snapshot(),
            });
        };
        for payload in frames {
            if write_frame(stdin, payload).await.is_err() {
                let _ = stdin_guard.take();
                return Err(AccountBridgeError::ProcessExited {
                    generation: self.generation,
                    stderr_tail: self.stderr_snapshot(),
                });
            }
        }
        Ok(())
    }

    async fn stop_with_grace(&self, grace: Duration) {
        let deadline = Instant::now() + grace;
        if let Ok(shutdown_payload) = encode(&HostFrame::Shutdown {}) {
            let mut stdin_guard = self.stdin.lock().await;
            if let Some(mut stdin) = stdin_guard.take() {
                let _ = tokio::time::timeout_at(
                    deadline.into(),
                    write_frame(&mut stdin, &shutdown_payload),
                )
                .await;
                drop(stdin);
            }
        }
        let mut child_guard = self.child.lock().await;
        if let Some(mut child) = child_guard.take() {
            if tokio::time::timeout_at(deadline.into(), child.wait())
                .await
                .is_err()
            {
                let _ = kill_process_group(self.pgid, Signal::KILL);
                let _ = child.wait().await;
            }
        } else {
            let _ = kill_process_group(self.pgid, Signal::KILL);
        }
        drop(child_guard);
        if let Some(handle) = self.stderr_task.lock().await.take() {
            let _ = tokio::time::timeout(Duration::from_millis(200), handle).await;
        }
        if let Some(handle) = self.stdout_task.lock().await.take() {
            let _ = tokio::time::timeout(Duration::from_millis(200), handle).await;
        }
        retire_instance_egress(&self.egress, &self.archived_records).await;
        let exit = InstanceExit {
            generation: self.generation,
            stderr_tail: self.stderr_snapshot(),
        };
        if let Ok(mut pending) = self.pending.lock() {
            pending.close_and_fail_all(exit);
        }
    }
}

struct SupervisorSlot {
    next_generation: u64,
    running: Option<Arc<RunningInstance>>,
}

#[cfg(test)]
type TestEgressFactory = Arc<
    dyn Fn() -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<AccountBridgeEgress, GatewayError>> + Send>,
        > + Send
        + Sync,
>;

const HELLO_UNTESTED: u8 = 0;
const HELLO_VERIFIED: u8 = 1;
const HELLO_BLOCKED: u8 = 2;

/// Non-effectful in-memory observation of the account bridge release digest and `hello` handshake
/// state (`spec revision R486`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountBridgeHelloState {
    /// No plugin launch has completed yet and no digest/handshake failure has been recorded.
    Untested,
    /// At least one plugin instance completed `hello_ok` with matching version and connector set.
    Verified,
    /// Disk digest verification, egress setup, or `hello` handshake failed.
    Blocked,
}

/// Single-instance host supervisor for the built-in account bridge subprocess plugin
/// (spec revision R486).
pub struct AccountBridgeSupervisor {
    release: VerifiedAccountBridge,
    slot: Mutex<SupervisorSlot>,
    archived_records: Arc<std::sync::Mutex<ArchivedRecords>>,
    hello_state: AtomicU8,
    usage_limiter: UsageLimiter,
    #[cfg(test)]
    custom_egress: Option<TestEgressFactory>,
}

impl fmt::Debug for AccountBridgeSupervisor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountBridgeSupervisor(..)")
    }
}

impl AccountBridgeSupervisor {
    /// Create an idle supervisor bound to a verified `account_bridge` release segment. No child
    /// process or egress proxy is started until the first request or [`Self::ensure_started`] call.
    pub fn new(release: VerifiedAccountBridge) -> Self {
        Self {
            release,
            slot: Mutex::new(SupervisorSlot {
                next_generation: 1,
                running: None,
            }),
            archived_records: Arc::new(std::sync::Mutex::new(ArchivedRecords::default())),
            hello_state: AtomicU8::new(HELLO_UNTESTED),
            usage_limiter: UsageLimiter::default(),
            #[cfg(test)]
            custom_egress: None,
        }
    }

    #[cfg(test)]
    fn new_with_egress_for_test<F, Fut>(release: VerifiedAccountBridge, factory: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<AccountBridgeEgress, GatewayError>>
            + Send
            + 'static,
    {
        Self {
            release,
            slot: Mutex::new(SupervisorSlot {
                next_generation: 1,
                running: None,
            }),
            archived_records: Arc::new(std::sync::Mutex::new(ArchivedRecords::default())),
            hello_state: AtomicU8::new(HELLO_UNTESTED),
            usage_limiter: UsageLimiter::default(),
            custom_egress: Some(Arc::new(move || Box::pin(factory()))),
        }
    }

    /// Borrow the verified release metadata backing this supervisor.
    pub fn release(&self) -> &VerifiedAccountBridge {
        &self.release
    }

    /// Read the non-effectful in-memory `hello` / release verification state without spawning.
    #[must_use]
    pub fn hello_state(&self) -> AccountBridgeHelloState {
        match self.hello_state.load(Ordering::SeqCst) {
            HELLO_VERIFIED => AccountBridgeHelloState::Verified,
            HELLO_BLOCKED => AccountBridgeHelloState::Blocked,
            _ => AccountBridgeHelloState::Untested,
        }
    }

    /// Record a read-only disk digest verification failure only if `hello_state` is still
    /// [`AccountBridgeHelloState::Untested`], never overwriting a concurrent `Verified` handshake.
    pub(crate) fn mark_disk_digest_blocked_if_untested(&self) {
        let _ = self.hello_state.compare_exchange(
            HELLO_UNTESTED,
            HELLO_BLOCKED,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
    }

    /// Generation of the currently live plugin child, or `None` when idle or exited.
    pub async fn current_generation(&self) -> Option<u64> {
        let mut slot = self.slot.lock().await;
        if let Some(instance) = &slot.running {
            if instance.probe_live().await {
                return Some(instance.generation);
            }
            slot.running = None;
        }
        None
    }

    /// Return all completed per-connection egress proxy records across retired and currently live
    /// plugin generations, together with the total number of records dropped due to
    /// [`GATEWAY_RECORD_CAP`] (spec revision R486).
    pub async fn connection_records(&self) -> (Vec<GatewayConnectionRecord>, u64) {
        let slot = self.slot.lock().await;
        if let Some(instance) = &slot.running {
            let egress_guard = instance.egress.lock().await;
            let (mut records, mut dropped) = self
                .archived_records
                .lock()
                .map(|archive| (archive.records.clone(), archive.dropped))
                .unwrap_or_default();
            if let Some(live_egress) = egress_guard.as_ref() {
                let (live_records, live_dropped) = live_egress.connection_records();
                dropped = dropped.saturating_add(live_dropped);
                for record in live_records {
                    if records.len() < GATEWAY_RECORD_CAP {
                        records.push(record);
                    } else {
                        dropped = dropped.saturating_add(1);
                    }
                }
            }
            (records, dropped)
        } else {
            self.archived_records
                .lock()
                .map(|archive| (archive.records.clone(), archive.dropped))
                .unwrap_or_default()
        }
    }

    /// Ensure the single plugin child is running, starting a dedicated per-instance loopback
    /// [`AccountBridgeEgress`] proxy and completing `hello` / `hello_ok` on first demand or after
    /// a prior child exit.
    pub async fn ensure_started(&self) -> Result<AccountBridgeInstanceInfo, AccountBridgeError> {
        let instance = self.ensure_instance().await?;
        Ok(AccountBridgeInstanceInfo {
            generation: instance.generation,
            pid: instance.pid,
        })
    }

    /// Send one unary request (optionally preceded atomically by `credential_load`) and await its
    /// attributed reply frame on the same plugin generation.
    pub async fn request(
        &self,
        credential_load: Option<HostFrame>,
        request: HostFrame,
    ) -> Result<(u64, PluginFrame), AccountBridgeError> {
        let req_id = unary_request_id(&request)?.to_owned();
        let (load_id, frames) = encode_request_batch(credential_load, &request, &req_id)?;
        let instance = self.ensure_instance().await?;
        let (tx, rx) = oneshot::channel();
        {
            let mut pending =
                instance
                    .pending
                    .lock()
                    .map_err(|_| AccountBridgeError::ProcessExited {
                        generation: instance.generation,
                        stderr_tail: instance.stderr_snapshot(),
                    })?;
            if let Some(exit) = &pending.closed {
                return Err(AccountBridgeError::ProcessExited {
                    generation: exit.generation,
                    stderr_tail: exit.stderr_tail.clone(),
                });
            }
            if pending.waiters.contains_key(&req_id)
                || pending.load_aliases.contains_key(&req_id)
                || load_id.as_ref().is_some_and(|id| {
                    pending.waiters.contains_key(id) || pending.load_aliases.contains_key(id)
                })
            {
                return Err(AccountBridgeError::InvalidRequest(
                    "duplicate in-flight requestId",
                ));
            }
            if let Some(id) = &load_id {
                pending.load_aliases.insert(id.clone(), req_id.clone());
            }
            pending.waiters.insert(
                req_id.clone(),
                WaiterEntry {
                    load_id,
                    waiter: Waiter::Unary(tx),
                },
            );
        }
        let mut guard = PendingGuard::new(Arc::clone(&instance.pending), req_id);
        instance.write_frames(&frames).await?;
        match rx.await {
            Ok(Ok(reply)) => {
                guard.disarm();
                Ok((instance.generation, reply))
            }
            Ok(Err(exit)) => {
                guard.disarm();
                Err(AccountBridgeError::ProcessExited {
                    generation: exit.generation,
                    stderr_tail: exit.stderr_tail,
                })
            }
            Err(_) => {
                guard.disarm();
                Err(AccountBridgeError::ProcessExited {
                    generation: instance.generation,
                    stderr_tail: instance.stderr_snapshot(),
                })
            }
        }
    }

    /// Execute one bounded, concurrency-limited read-only `usage` request (15s cap, global 4, per-connection 1).
    pub async fn request_usage(
        &self,
        connection_id: &str,
        credential_load: HostFrame,
        request: HostFrame,
    ) -> Result<(u64, PluginFrame), AccountBridgeError> {
        self.request_usage_inner(
            connection_id,
            credential_load,
            request,
            USAGE_SUMMARY_TIMEOUT,
        )
        .await
    }

    async fn request_usage_inner(
        &self,
        connection_id: &str,
        credential_load: HostFrame,
        request: HostFrame,
        timeout: Duration,
    ) -> Result<(u64, PluginFrame), AccountBridgeError> {
        let _permit = self.usage_limiter.try_acquire(connection_id)?;
        tokio::time::timeout(timeout, self.request(Some(credential_load), request))
            .await
            .map_err(|_| AccountBridgeError::InvalidRequest("usage_timeout"))?
    }

    #[cfg(test)]
    async fn request_usage_with_timeout(
        &self,
        connection_id: &str,
        credential_load: HostFrame,
        request: HostFrame,
        timeout: Duration,
    ) -> Result<(u64, PluginFrame), AccountBridgeError> {
        self.request_usage_inner(connection_id, credential_load, request, timeout)
            .await
    }

    /// Start one streaming `infer` request (optionally preceded atomically by `credential_load`)
    /// and return its generation and frame stream.
    pub async fn infer_stream(
        &self,
        credential_load: Option<HostFrame>,
        infer: HostFrame,
    ) -> Result<(u64, AccountBridgeInferStream), AccountBridgeError> {
        let HostFrame::Infer { request_id, .. } = &infer else {
            return Err(AccountBridgeError::InvalidRequest("expected infer frame"));
        };
        if request_id.is_empty() {
            return Err(AccountBridgeError::InvalidRequest("empty requestId"));
        }
        let req_id = request_id.clone();
        let (load_id, frames) = encode_request_batch(credential_load, &infer, &req_id)?;
        let instance = self.ensure_instance().await?;
        let (tx, rx) = mpsc::unbounded_channel();
        {
            let mut pending =
                instance
                    .pending
                    .lock()
                    .map_err(|_| AccountBridgeError::ProcessExited {
                        generation: instance.generation,
                        stderr_tail: instance.stderr_snapshot(),
                    })?;
            if let Some(exit) = &pending.closed {
                return Err(AccountBridgeError::ProcessExited {
                    generation: exit.generation,
                    stderr_tail: exit.stderr_tail.clone(),
                });
            }
            if pending.waiters.contains_key(&req_id)
                || pending.load_aliases.contains_key(&req_id)
                || load_id.as_ref().is_some_and(|id| {
                    pending.waiters.contains_key(id) || pending.load_aliases.contains_key(id)
                })
            {
                return Err(AccountBridgeError::InvalidRequest(
                    "duplicate in-flight requestId",
                ));
            }
            if let Some(id) = &load_id {
                pending.load_aliases.insert(id.clone(), req_id.clone());
            }
            pending.waiters.insert(
                req_id.clone(),
                WaiterEntry {
                    load_id,
                    waiter: Waiter::Infer(tx),
                },
            );
        }
        let guard = PendingGuard::new(Arc::clone(&instance.pending), req_id);
        instance.write_frames(&frames).await?;
        Ok((
            instance.generation,
            AccountBridgeInferStream {
                generation: instance.generation,
                stderr_buf: Arc::clone(&instance.stderr_buf),
                rx,
                guard,
                finished: false,
            },
        ))
    }

    /// Deliver a one-way `login_cancel` or `infer_cancel` frame if an instance is currently live.
    /// Returns `Ok(false)` without spawning when no plugin process is running.
    pub async fn send_cancel(&self, cancel: HostFrame) -> Result<bool, AccountBridgeError> {
        match &cancel {
            HostFrame::LoginCancel { request_id, .. }
            | HostFrame::InferCancel { request_id, .. } => {
                if request_id.is_empty() {
                    return Err(AccountBridgeError::InvalidRequest("empty requestId"));
                }
            }
            HostFrame::Hello { .. }
            | HostFrame::LoginStart { .. }
            | HostFrame::LoginPoll { .. }
            | HostFrame::CredentialLoad { .. }
            | HostFrame::Refresh { .. }
            | HostFrame::Models { .. }
            | HostFrame::Usage { .. }
            | HostFrame::Infer { .. }
            | HostFrame::Revoke { .. }
            | HostFrame::Shutdown {} => {
                return Err(AccountBridgeError::InvalidRequest(
                    "expected login_cancel or infer_cancel",
                ));
            }
        }
        let payload = encode(&cancel)?;
        let instance = {
            let mut slot = self.slot.lock().await;
            match &slot.running {
                Some(running) if running.probe_live().await => Arc::clone(running),
                _ => {
                    slot.running = None;
                    return Ok(false);
                }
            }
        };
        instance.write_frames(&[payload]).await?;
        Ok(true)
    }

    /// Gracefully stop the running plugin child with `shutdown`, enforcing [`SHUTDOWN_GRACE`] (2 s)
    /// before `SIGKILL`ing the child process group and reaping exit status.
    pub async fn shutdown(&self) {
        self.shutdown_with_grace(SHUTDOWN_GRACE).await;
    }

    pub(crate) async fn shutdown_with_grace(&self, grace: Duration) {
        let mut slot = self.slot.lock().await;
        if let Some(instance) = slot.running.take() {
            instance.stop_with_grace(grace).await;
        }
    }

    async fn start_egress(&self) -> Result<AccountBridgeEgress, AccountBridgeError> {
        #[cfg(test)]
        if let Some(factory) = &self.custom_egress {
            return factory()
                .await
                .map_err(|_| AccountBridgeError::SourceBlocked {
                    reason: AccountBridgeBlockedReason::EgressFailed,
                    stderr_tail: StderrTail::default(),
                });
        }
        let vendor_hosts: Vec<(String, u16)> = self
            .release
            .vendor_hosts
            .iter()
            .map(|entry| (entry.host.clone(), entry.port))
            .collect();
        if vendor_hosts.is_empty()
            || vendor_hosts.iter().any(|(_, port)| {
                *port != openmybot_infra::account_bridge_egress::ACCOUNT_BRIDGE_EGRESS_PORT
            })
        {
            return Err(AccountBridgeError::SourceBlocked {
                reason: AccountBridgeBlockedReason::EgressFailed,
                stderr_tail: StderrTail::default(),
            });
        }
        AccountBridgeEgress::start_with_dialer(
            openmybot_infra::net::safe_http::SafeDialer::new(
                openmybot_infra::net::safe_http::EgressPolicy::default()
                    .with_desktop_dns_benchmarking_tls_only(true),
            ),
            &vendor_hosts,
        )
        .await
        .map_err(|_| AccountBridgeError::SourceBlocked {
            reason: AccountBridgeBlockedReason::EgressFailed,
            stderr_tail: StderrTail::default(),
        })
    }

    async fn ensure_instance(&self) -> Result<Arc<RunningInstance>, AccountBridgeError> {
        let mut slot = self.slot.lock().await;
        if let Some(existing) = &slot.running {
            if existing.probe_live().await {
                return Ok(Arc::clone(existing));
            }
            slot.running = None;
        }
        if self.release.verify_on_disk().is_err() {
            self.hello_state.store(HELLO_BLOCKED, Ordering::SeqCst);
            return Err(AccountBridgeError::SourceBlocked {
                reason: AccountBridgeBlockedReason::DigestMismatch,
                stderr_tail: StderrTail::default(),
            });
        }
        let egress = match self.start_egress().await {
            Ok(egress) => egress,
            Err(err) => {
                self.hello_state.store(HELLO_BLOCKED, Ordering::SeqCst);
                return Err(err);
            }
        };
        let generation = slot.next_generation;
        let instance = match spawn_and_handshake(
            &self.release,
            egress,
            Arc::clone(&self.archived_records),
            generation,
        )
        .await
        {
            Ok(instance) => instance,
            Err(err) => {
                self.hello_state.store(HELLO_BLOCKED, Ordering::SeqCst);
                return Err(err);
            }
        };
        self.hello_state.store(HELLO_VERIFIED, Ordering::SeqCst);
        slot.next_generation = slot.next_generation.saturating_add(1);
        slot.running = Some(Arc::clone(&instance));
        Ok(instance)
    }
}

fn configure_plugin_command(
    cmd: &mut Command,
    host_home: Option<OsString>,
    host_tmpdir: Option<OsString>,
) {
    cmd.env_clear();
    cmd.env("PATH", "/usr/bin:/bin");
    if let Some(home) = host_home.filter(|val| !val.is_empty()) {
        cmd.env("HOME", home);
    }
    if let Some(tmpdir) = host_tmpdir.filter(|val| !val.is_empty()) {
        cmd.env("TMPDIR", tmpdir);
    }
    cmd.env("LANG", "C");
    cmd.env("LC_ALL", "C");
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);
}

async fn spawn_and_handshake(
    release: &VerifiedAccountBridge,
    egress: AccountBridgeEgress,
    archived_records: Arc<std::sync::Mutex<ArchivedRecords>>,
    generation: u64,
) -> Result<Arc<RunningInstance>, AccountBridgeError> {
    let binding = egress.binding();
    let egress_proxy = EgressProxy {
        url: egress.listener_url(),
        username: binding.username().to_owned(),
        credential: ProxyCredential(binding.expose_password().to_owned()),
    };
    let hello_payload = match encode(&HostFrame::Hello {
        protocol: ProtocolName,
        plugin_version: release.plugin_version.clone(),
        connectors: ENABLED_CONNECTORS.to_vec(),
        egress_proxy,
    }) {
        Ok(payload) => payload,
        Err(err) => {
            retire_standalone_egress(egress, &archived_records).await;
            return Err(err.into());
        }
    };

    let mut cmd = Command::new(&release.executable);
    configure_plugin_command(
        &mut cmd,
        std::env::var_os("HOME"),
        std::env::var_os("TMPDIR"),
    );
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(_) => {
            retire_standalone_egress(egress, &archived_records).await;
            return Err(AccountBridgeError::SourceBlocked {
                reason: AccountBridgeBlockedReason::SpawnFailed,
                stderr_tail: StderrTail::default(),
            });
        }
    };
    let Some(pid) = child.id() else {
        let _ = child.wait().await;
        retire_standalone_egress(egress, &archived_records).await;
        return Err(AccountBridgeError::SourceBlocked {
            reason: AccountBridgeBlockedReason::SpawnFailed,
            stderr_tail: StderrTail::default(),
        });
    };
    let Some(pgid) = i32::try_from(pid).ok().and_then(Pid::from_raw) else {
        let _ = child.start_kill();
        let _ = child.wait().await;
        retire_standalone_egress(egress, &archived_records).await;
        return Err(AccountBridgeError::SourceBlocked {
            reason: AccountBridgeBlockedReason::SpawnFailed,
            stderr_tail: StderrTail::default(),
        });
    };
    let Some(mut stdin) = child.stdin.take() else {
        let _ = kill_process_group(pgid, Signal::KILL);
        let _ = child.wait().await;
        retire_standalone_egress(egress, &archived_records).await;
        return Err(AccountBridgeError::SourceBlocked {
            reason: AccountBridgeBlockedReason::SpawnFailed,
            stderr_tail: StderrTail::default(),
        });
    };
    let Some(stdout) = child.stdout.take() else {
        let _ = kill_process_group(pgid, Signal::KILL);
        let _ = child.wait().await;
        retire_standalone_egress(egress, &archived_records).await;
        return Err(AccountBridgeError::SourceBlocked {
            reason: AccountBridgeBlockedReason::SpawnFailed,
            stderr_tail: StderrTail::default(),
        });
    };
    let Some(stderr) = child.stderr.take() else {
        let _ = kill_process_group(pgid, Signal::KILL);
        let _ = child.wait().await;
        retire_standalone_egress(egress, &archived_records).await;
        return Err(AccountBridgeError::SourceBlocked {
            reason: AccountBridgeBlockedReason::SpawnFailed,
            stderr_tail: StderrTail::default(),
        });
    };

    let stderr_buf = Arc::new(std::sync::Mutex::new(Vec::with_capacity(
        STDERR_TAIL_MAX_BYTES,
    )));
    let stderr_task = tokio::spawn(drain_stderr_tail(stderr, Arc::clone(&stderr_buf)));
    let mut stdout = BufReader::new(stdout);

    let handshake = tokio::time::timeout(HELLO_TIMEOUT, async {
        write_frame(&mut stdin, &hello_payload)
            .await
            .map_err(|_| AccountBridgeBlockedReason::HelloProtocolFailed)?;
        let Some(raw_reply) = read_frame(&mut stdout)
            .await
            .map_err(|_| AccountBridgeBlockedReason::HelloProtocolFailed)?
        else {
            return Err(AccountBridgeBlockedReason::HelloProtocolFailed);
        };
        let frame = decode::<PluginFrame>(&raw_reply)
            .map_err(|_| AccountBridgeBlockedReason::HelloProtocolFailed)?;
        let PluginFrame::HelloOk {
            protocol: ProtocolName,
            plugin_version,
            connectors,
        } = frame
        else {
            return Err(AccountBridgeBlockedReason::HelloProtocolFailed);
        };
        if plugin_version != release.plugin_version {
            return Err(AccountBridgeBlockedReason::PluginVersionMismatch);
        }
        if connectors.len() != ENABLED_CONNECTORS.len()
            || !ENABLED_CONNECTORS.iter().all(|c| connectors.contains(c))
        {
            return Err(AccountBridgeBlockedReason::ConnectorSetMismatch);
        }
        Ok(())
    })
    .await;

    let fail_reason = match handshake {
        Ok(Ok(())) => None,
        Ok(Err(reason)) => Some(reason),
        Err(_) => Some(AccountBridgeBlockedReason::HelloTimeout),
    };
    if let Some(reason) = fail_reason {
        drop(stdin);
        let _ = kill_process_group(pgid, Signal::KILL);
        let _ = child.wait().await;
        let _ = tokio::time::timeout(Duration::from_millis(200), stderr_task).await;
        retire_standalone_egress(egress, &archived_records).await;
        let tail = stderr_buf
            .lock()
            .map(|buf| StderrTail(buf.clone()))
            .unwrap_or_default();
        return Err(AccountBridgeError::SourceBlocked {
            reason,
            stderr_tail: tail,
        });
    }

    let egress = Arc::new(Mutex::new(Some(egress)));
    let pending = Arc::new(std::sync::Mutex::new(PendingState::default()));
    let stderr_task = Arc::new(Mutex::new(Some(stderr_task)));
    let stdout_task = tokio::spawn(run_stdout_router(
        stdout,
        StdoutRouterContext {
            generation,
            pgid,
            egress: Arc::clone(&egress),
            archived_records: Arc::clone(&archived_records),
            pending: Arc::clone(&pending),
            stderr_buf: Arc::clone(&stderr_buf),
            stderr_task: Arc::clone(&stderr_task),
        },
    ));

    Ok(Arc::new(RunningInstance {
        generation,
        pid,
        pgid,
        stdin: Mutex::new(Some(stdin)),
        child: Mutex::new(Some(child)),
        egress,
        archived_records,
        pending,
        stderr_buf,
        stderr_task,
        stdout_task: Mutex::new(Some(stdout_task)),
    }))
}

async fn drain_stderr_tail(mut stderr: ChildStderr, buf: Arc<std::sync::Mutex<Vec<u8>>>) {
    let mut chunk = [0_u8; 4096];
    while let Ok(read) = stderr.read(&mut chunk).await {
        if read == 0 {
            break;
        }
        if let Ok(mut tail) = buf.lock() {
            push_stderr_tail(&mut tail, &chunk[..read]);
        }
    }
}

fn push_stderr_tail(tail: &mut Vec<u8>, chunk: &[u8]) {
    for &byte in chunk {
        if byte == 0 {
            continue;
        }
        tail.push(byte);
    }
    if tail.len() > STDERR_TAIL_MAX_BYTES {
        let excess = tail.len() - STDERR_TAIL_MAX_BYTES;
        tail.drain(..excess);
    }
}

struct StdoutRouterContext {
    generation: u64,
    pgid: Pid,
    egress: Arc<Mutex<Option<AccountBridgeEgress>>>,
    archived_records: Arc<std::sync::Mutex<ArchivedRecords>>,
    pending: Arc<std::sync::Mutex<PendingState>>,
    stderr_buf: Arc<std::sync::Mutex<Vec<u8>>>,
    stderr_task: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
}

async fn run_stdout_router(mut stdout: BufReader<ChildStdout>, ctx: StdoutRouterContext) {
    let mut protocol_violation = false;
    loop {
        match read_frame(&mut stdout).await {
            Ok(Some(payload)) => match decode::<PluginFrame>(&payload) {
                Ok(frame) => {
                    if !dispatch_plugin_frame(&ctx.pending, frame) {
                        protocol_violation = true;
                        break;
                    }
                }
                Err(_) => {
                    protocol_violation = true;
                    break;
                }
            },
            Ok(None) => break,
            Err(_) => {
                protocol_violation = true;
                break;
            }
        }
    }
    if protocol_violation {
        let _ = kill_process_group(ctx.pgid, Signal::KILL);
    }
    if let Some(handle) = ctx.stderr_task.lock().await.take() {
        let _ = tokio::time::timeout(Duration::from_millis(200), handle).await;
    }
    retire_instance_egress(&ctx.egress, &ctx.archived_records).await;
    let tail = ctx
        .stderr_buf
        .lock()
        .map(|buf| StderrTail(buf.clone()))
        .unwrap_or_default();
    if let Ok(mut guard) = ctx.pending.lock() {
        guard.close_and_fail_all(InstanceExit {
            generation: ctx.generation,
            stderr_tail: tail,
        });
    }
}

/// Returns `true` when framing remains healthy (including silently discarding well-formed frames
/// for already completed/cancelled `requestId`s), or `false` on fatal protocol violations.
fn dispatch_plugin_frame(
    pending: &Arc<std::sync::Mutex<PendingState>>,
    frame: PluginFrame,
) -> bool {
    let (incoming_id, is_stream_event) = match &frame {
        PluginFrame::HelloOk { .. } => return false,
        PluginFrame::Error {
            request_id: None, ..
        } => return false,
        PluginFrame::Error {
            request_id: Some(request_id),
            ..
        }
        | PluginFrame::LoginProgress { request_id, .. }
        | PluginFrame::LoginResult { request_id, .. }
        | PluginFrame::RefreshResult { request_id, .. }
        | PluginFrame::RevokeResult { request_id, .. }
        | PluginFrame::CredentialRejected { request_id, .. }
        | PluginFrame::ModelsResult { request_id, .. }
        | PluginFrame::UsageResult { request_id, .. }
        | PluginFrame::InferEnd { request_id, .. } => (request_id.as_str(), false),
        PluginFrame::InferEvent { request_id, .. } => (request_id.as_str(), true),
    };

    let Ok(mut guard) = pending.lock() else {
        return false;
    };
    let Some(primary_id) = guard.resolve_primary(incoming_id) else {
        // Late reply after cancellation, timeout, or preceding CredentialRejected cleanup.
        return true;
    };
    if is_stream_event {
        let Some(entry) = guard.waiters.get(&primary_id) else {
            return true;
        };
        match &entry.waiter {
            Waiter::Infer(tx) => {
                // Only `Infer` owns streaming `infer_event` frames. `UnboundedSender::send` fails
                // solely when the receiver has genuinely been dropped.
                let sender = tx.clone();
                drop(guard);
                if sender.send(Ok(frame)).is_err()
                    && let Ok(mut state) = pending.lock()
                {
                    let _ = state.remove_entry(&primary_id);
                }
                true
            }
            Waiter::Unary(_) => false,
        }
    } else {
        let Some(entry) = guard.remove_entry(&primary_id) else {
            return true;
        };
        drop(guard);
        match entry.waiter {
            Waiter::Unary(tx) => {
                let _ = tx.send(Ok(frame));
            }
            Waiter::Infer(tx) => {
                let _ = tx.send(Ok(frame));
            }
        }
        true
    }
}

fn unary_request_id(frame: &HostFrame) -> Result<&str, AccountBridgeError> {
    let id = match frame {
        HostFrame::LoginStart { request_id, .. }
        | HostFrame::LoginPoll { request_id, .. }
        | HostFrame::Refresh { request_id, .. }
        | HostFrame::Models { request_id, .. }
        | HostFrame::Usage { request_id, .. }
        | HostFrame::Revoke { request_id, .. } => request_id.as_str(),
        HostFrame::Hello { .. }
        | HostFrame::LoginCancel { .. }
        | HostFrame::CredentialLoad { .. }
        | HostFrame::Infer { .. }
        | HostFrame::InferCancel { .. }
        | HostFrame::Shutdown {} => {
            return Err(AccountBridgeError::InvalidRequest(
                "expected unary request frame",
            ));
        }
    };
    if id.is_empty() {
        return Err(AccountBridgeError::InvalidRequest("empty requestId"));
    }
    Ok(id)
}

fn encode_request_batch(
    credential_load: Option<HostFrame>,
    request: &HostFrame,
    req_id: &str,
) -> Result<(Option<String>, Vec<Vec<u8>>), AccountBridgeError> {
    match credential_load {
        Some(load_frame) => {
            let HostFrame::CredentialLoad { request_id, .. } = &load_frame else {
                return Err(AccountBridgeError::InvalidRequest(
                    "expected credential_load frame",
                ));
            };
            if request_id.is_empty() || request_id == req_id {
                return Err(AccountBridgeError::InvalidRequest(
                    "credential_load requires distinct non-empty requestId",
                ));
            }
            let load_id = request_id.clone();
            Ok((Some(load_id), vec![encode(&load_frame)?, encode(request)?]))
        }
        None => Ok((None, vec![encode(request)?])),
    }
}

#[cfg(any(feature = "desktop-launcher", test))]
pub(crate) fn valid_plugin_version(value: &str) -> bool {
    if value.is_empty() || value.len() > 128 || !value.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return false;
    }
    let Some((prefix, rev)) = value.rsplit_once("-wrok.") else {
        return false;
    };
    !prefix.is_empty()
        && !rev.is_empty()
        && !rev.starts_with('0')
        && rev.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(any(feature = "desktop-launcher", test))]
pub(crate) fn valid_exact_vendor_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    let mut label_count = 0_usize;
    let mut last_has_alpha = false;
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
        label_count += 1;
        last_has_alpha = label.bytes().any(|b| b.is_ascii_lowercase());
    }
    label_count >= 2 && last_has_alpha
}

#[cfg(any(feature = "desktop-launcher", test))]
fn decode_lower_hex_32(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0_u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&value[idx * 2..idx * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn valid_relative_path(value: &str) -> bool {
    value.len() <= 512
        && !value.is_empty()
        && value.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
}

fn require_real_directory(path: &Path) -> Result<(), AccountBridgeVerifyError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| AccountBridgeVerifyError::Resource)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(AccountBridgeVerifyError::Resource);
    }
    Ok(())
}

fn verify_streaming_file(
    path: &Path,
    expected_bytes: u64,
    expected_sha256: &[u8; 32],
    require_executable: bool,
) -> Result<(), AccountBridgeVerifyError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| AccountBridgeVerifyError::Resource)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(AccountBridgeVerifyError::Resource);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
        .map_err(|_| AccountBridgeVerifyError::Resource)?;
    let before = file
        .metadata()
        .map_err(|_| AccountBridgeVerifyError::Resource)?;
    if !before.is_file()
        || before.nlink() != 1
        || before.len() != expected_bytes
        || (require_executable && (before.mode() & 0o111) == 0)
    {
        return Err(AccountBridgeVerifyError::Resource);
    }
    let mut reader = file.take(expected_bytes.saturating_add(1));
    let mut buf = [0_u8; STREAM_HASH_BUFFER_BYTES];
    let mut hasher = Sha256::new();
    let mut total = 0_u64;
    loop {
        let count = reader
            .read(&mut buf)
            .map_err(|_| AccountBridgeVerifyError::Resource)?;
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .ok_or(AccountBridgeVerifyError::Resource)?;
        if total > expected_bytes {
            return Err(AccountBridgeVerifyError::Resource);
        }
        hasher.update(&buf[..count]);
    }
    if total != expected_bytes || <[u8; 32]>::from(hasher.finalize()) != *expected_sha256 {
        return Err(AccountBridgeVerifyError::Resource);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::atomic::{AtomicU64, Ordering};

    use openmybot_account_bridge::error::ErrorCode;
    use openmybot_account_bridge::protocol::{InferOutcome, TokenSet};
    use openmybot_infra::net::safe_http::{
        CidrAllowlist, DnsResolver, DnsUnavailable, EgressPolicy, SafeDialer,
    };
    use serde_json::{Map, Value, json};
    use tokio::io::AsyncWriteExt as _;
    use tokio::net::TcpListener;

    const FAKE_MODE_ENV: &str = "WROK_FAKE_BRIDGE_MODE";
    const ENV_SNAPSHOT_ENV: &str = "WROK_FAKE_BRIDGE_ENV_SNAPSHOT";
    const CHILD_PID_FILE_ENV: &str = "WROK_FAKE_BRIDGE_SUBCHILD_PID_FILE";
    const EGRESS_PROBE_ENV: &str = "WROK_FAKE_BRIDGE_EGRESS_PROBE";

    struct StaticLoopbackDns(std::net::SocketAddr);

    #[async_trait::async_trait]
    impl DnsResolver for StaticLoopbackDns {
        async fn resolve(
            &self,
            _host: &str,
            _port: u16,
        ) -> Result<Vec<std::net::SocketAddr>, DnsUnavailable> {
            Ok(vec![self.0])
        }
    }

    fn loopback_test_dialer(addr: std::net::SocketAddr) -> SafeDialer {
        SafeDialer::with_resolver(
            EgressPolicy::new(CidrAllowlist::parse_exact(vec!["127.0.0.1/32"]).unwrap()),
            Arc::new(StaticLoopbackDns(addr)),
        )
    }

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let dir = std::env::temp_dir().canonicalize().unwrap().join(format!(
                "wrok-account-bridge-sup-{}-{}",
                std::process::id(),
                NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_fake_bundle(
        root: &Path,
        mode: &str,
        extra_env: Option<(&str, &str)>,
    ) -> (AccountBridgeManifestSegment, PathBuf) {
        let bridge_dir = root.join(ACCOUNT_BRIDGE_ROOT);
        fs::create_dir(&bridge_dir).unwrap();
        let exe = std::env::current_exe().unwrap();
        let extra = match extra_env {
            Some((k, v)) => format!(" {k}=\"{v}\""),
            None => String::new(),
        };
        let script = format!(
            "#!/bin/sh\nENV_SNAP=\"$(/usr/bin/env)\"\nexec 3>&1\nexec /usr/bin/env {FAKE_MODE_ENV}=\"{mode}\" {ENV_SNAPSHOT_ENV}=\"$ENV_SNAP\"{extra} \"{}\" --exact account_bridge_supervisor::tests::fake_plugin_subprocess_entry --nocapture >/dev/null\n",
            exe.display()
        );
        let bin_path = bridge_dir.join("wrok-account-bridge");
        fs::write(&bin_path, script.as_bytes()).unwrap();
        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).unwrap();
        let digest = format!("{:x}", Sha256::digest(script.as_bytes()));
        let segment = AccountBridgeManifestSegment {
            root: ACCOUNT_BRIDGE_ROOT.to_owned(),
            plugin_version: "7.2.71-wrok.1".to_owned(),
            protocol: PROTOCOL.to_owned(),
            executable: "wrok-account-bridge".to_owned(),
            vendor_hosts: vec![
                AccountBridgeManifestHost {
                    host: "api.openai.com".to_owned(),
                    port: 443,
                },
                AccountBridgeManifestHost {
                    host: "api.anthropic.com".to_owned(),
                    port: 443,
                },
            ],
            files: vec![AccountBridgeManifestFile {
                path: "wrok-account-bridge".to_owned(),
                bytes: script.len() as u64,
                sha256: digest,
            }],
        };
        (segment, bin_path)
    }

    #[test]
    fn fake_plugin_subprocess_entry() {
        let Ok(mode) = std::env::var(FAKE_MODE_ENV) else {
            return;
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("child runtime");
        let code = rt.block_on(async move {
            let std_out = OpenOptions::new()
                .write(true)
                .open("/dev/fd/3")
                .expect("open fd 3");
            let mut input = tokio::io::stdin();
            let mut output = tokio::fs::File::from_std(std_out);
            match mode.as_str() {
                "normal" => {
                    let probe = std::env::var(EGRESS_PROBE_ENV).ok();
                    let _ = openmybot_account_bridge::fake_plugin::run(
                        &mut input,
                        &mut output,
                        probe.as_deref(),
                    )
                    .await;
                    0
                }
                "custom-routing" => {
                    while let Ok(Some(raw)) = read_frame(&mut input).await {
                        let Ok(frame) = decode::<HostFrame>(&raw) else {
                            break;
                        };
                        match frame {
                            HostFrame::Hello {
                                protocol,
                                plugin_version,
                                connectors,
                                ..
                            } => {
                                let payload = encode(&PluginFrame::HelloOk {
                                    protocol,
                                    plugin_version,
                                    connectors,
                                })
                                .unwrap();
                                write_frame(&mut output, &payload).await.unwrap();
                            }
                            HostFrame::CredentialLoad {
                                request_id,
                                connection_id,
                                credential_generation,
                                ..
                            } => {
                                if connection_id == "reject-me" {
                                    let payload = encode(&PluginFrame::CredentialRejected {
                                        request_id,
                                        connection_id,
                                        credential_generation,
                                        code: ErrorCode::CredentialInvalid,
                                    })
                                    .unwrap();
                                    write_frame(&mut output, &payload).await.unwrap();
                                }
                            }
                            HostFrame::Usage {
                                request_id,
                                connection_id,
                                ..
                            } => {
                                if request_id == "usage-slow" {
                                    tokio::time::sleep(Duration::from_millis(250)).await;
                                }
                                let mut usage = Map::new();
                                usage.insert("connection".to_owned(), Value::from(connection_id));
                                if let Ok(snap) = std::env::var(ENV_SNAPSHOT_ENV) {
                                    usage.insert("env".to_owned(), Value::from(snap));
                                }
                                let payload =
                                    encode(&PluginFrame::UsageResult { request_id, usage })
                                        .unwrap();
                                write_frame(&mut output, &payload).await.unwrap();
                            }
                            HostFrame::Infer { request_id, .. } => {
                                for seq in 0..250_u64 {
                                    let mut event = Map::new();
                                    event.insert("seq".to_owned(), Value::from(seq));
                                    let payload = encode(&PluginFrame::InferEvent {
                                        request_id: request_id.clone(),
                                        event,
                                    })
                                    .unwrap();
                                    write_frame(&mut output, &payload).await.unwrap();
                                }
                                let end = encode(&PluginFrame::InferEnd {
                                    request_id,
                                    outcome: InferOutcome::Completed {
                                        usage: openmybot_account_bridge::protocol::Usage {
                                            input_tokens: 12,
                                            output_tokens: 250,
                                            cache_read_input_tokens: 0,
                                            cache_creation_input_tokens: 0,
                                        },
                                    },
                                })
                                .unwrap();
                                write_frame(&mut output, &end).await.unwrap();
                            }
                            HostFrame::Shutdown {} => break,
                            _ => {}
                        }
                    }
                    0
                }
                "wrong-version" => {
                    if let Ok(Some(raw)) = read_frame(&mut input).await
                        && let Ok(HostFrame::Hello {
                            protocol,
                            connectors,
                            ..
                        }) = decode::<HostFrame>(&raw)
                    {
                        let payload = encode(&PluginFrame::HelloOk {
                            protocol,
                            plugin_version: "7.2.71-wrok.999".to_owned(),
                            connectors,
                        })
                        .unwrap();
                        let _ = write_frame(&mut output, &payload).await;
                    }
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    0
                }
                "wrong-connectors" => {
                    if let Ok(Some(raw)) = read_frame(&mut input).await
                        && let Ok(HostFrame::Hello {
                            protocol,
                            plugin_version,
                            ..
                        }) = decode::<HostFrame>(&raw)
                    {
                        let payload = encode(&PluginFrame::HelloOk {
                            protocol,
                            plugin_version,
                            connectors: vec![
                                Connector::Openai,
                                Connector::Anthropic,
                                Connector::Xai,
                                Connector::Qwen,
                                Connector::Kimi,
                            ],
                        })
                        .unwrap();
                        let _ = write_frame(&mut output, &payload).await;
                    }
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    0
                }
                "hello-hang" => {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    0
                }
                "crash-with-stderr" => {
                    let mut count = 0_usize;
                    while let Ok(Some(raw)) = read_frame(&mut input).await {
                        let Ok(frame) = decode::<HostFrame>(&raw) else {
                            break;
                        };
                        match frame {
                            HostFrame::Hello {
                                protocol,
                                plugin_version,
                                connectors,
                                ..
                            } => {
                                let payload = encode(&PluginFrame::HelloOk {
                                    protocol,
                                    plugin_version,
                                    connectors,
                                })
                                .unwrap();
                                write_frame(&mut output, &payload).await.unwrap();
                            }
                            _ => {
                                count += 1;
                                if count >= 1 {
                                    let mut stderr = std::io::stderr();
                                    let prefix = vec![b'P'; 3500];
                                    let suffix = b"TAIL-END-MARKER-2048";
                                    let _ = stderr.write_all(&prefix);
                                    let _ = stderr.write_all(&[0, 0, 0]);
                                    let _ = stderr.write_all(suffix);
                                    let _ = stderr.flush();
                                    return 42;
                                }
                            }
                        }
                    }
                    0
                }
                "ignore-shutdown" => {
                    if let Ok(Some(raw)) = read_frame(&mut input).await
                        && let Ok(HostFrame::Hello {
                            protocol,
                            plugin_version,
                            connectors,
                            ..
                        }) = decode::<HostFrame>(&raw)
                    {
                        if let Ok(pid_file) = std::env::var(CHILD_PID_FILE_ENV)
                            && let Ok(subchild) = std::process::Command::new("/bin/sleep")
                                .arg("60")
                                .stdin(Stdio::null())
                                .stdout(Stdio::null())
                                .stderr(Stdio::null())
                                .spawn()
                        {
                            let _ = fs::write(pid_file, subchild.id().to_string());
                        }
                        let payload = encode(&PluginFrame::HelloOk {
                            protocol,
                            plugin_version,
                            connectors,
                        })
                        .unwrap();
                        let _ = write_frame(&mut output, &payload).await;
                    }
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    0
                }
                _ => 2,
            }
        });
        std::process::exit(code);
    }

    fn pid_is_alive(pid: u32) -> bool {
        let Some(raw) = i32::try_from(pid).ok().and_then(Pid::from_raw) else {
            return false;
        };
        rustix::process::test_kill_process(raw).is_ok()
    }

    #[test]
    fn command_environment_is_strictly_the_five_key_allowlist() {
        let mut cmd = Command::new("/bin/echo");
        configure_plugin_command(
            &mut cmd,
            Some(OsString::from("/tmp/wrok-home")),
            Some(OsString::from("/tmp/wrok-tmp")),
        );
        let envs: BTreeMap<String, Option<String>> = cmd
            .as_std()
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|val| val.to_string_lossy().into_owned()),
                )
            })
            .collect();
        let expected: BTreeMap<String, Option<String>> = [
            ("HOME", "/tmp/wrok-home"),
            ("LANG", "C"),
            ("LC_ALL", "C"),
            ("PATH", "/usr/bin:/bin"),
            ("TMPDIR", "/tmp/wrok-tmp"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), Some(v.to_owned())))
        .collect();
        assert_eq!(envs, expected);
    }

    #[tokio::test]
    async fn digest_one_byte_flip_and_links_refuse_spawn() {
        let temp = TempDir::new();
        let (segment, bin_path) = write_fake_bundle(&temp.0, "normal", None);
        let verified = segment.verify_tree(&temp.0).unwrap();

        // Flip exactly one byte on disk after initial verification: pre-spawn check must refuse.
        let mut mutated = fs::read(&bin_path).unwrap();
        let last = mutated.len() - 1;
        mutated[last] ^= 0x01;
        fs::write(&bin_path, &mutated).unwrap();

        let supervisor = AccountBridgeSupervisor::new(verified);
        let err = supervisor.ensure_started().await.unwrap_err();
        assert!(matches!(
            err,
            AccountBridgeError::SourceBlocked {
                reason: AccountBridgeBlockedReason::DigestMismatch,
                ..
            }
        ));
        assert_eq!(supervisor.current_generation().await, None);

        // Undeclared files, symlinks, and hardlinks under `account-bridge/` are also rejected.
        let temp_link = TempDir::new();
        let (seg2, bin2) = write_fake_bundle(&temp_link.0, "normal", None);
        let extra = temp_link.0.join("account-bridge/extra.txt");
        fs::write(&extra, b"extra").unwrap();
        assert_eq!(
            seg2.verify_tree(&temp_link.0).unwrap_err(),
            AccountBridgeVerifyError::Resource
        );
        fs::remove_file(&extra).unwrap();

        let outside = temp_link.0.join("outside-bin");
        fs::rename(&bin2, &outside).unwrap();
        symlink(&outside, &bin2).unwrap();
        assert_eq!(
            seg2.verify_tree(&temp_link.0).unwrap_err(),
            AccountBridgeVerifyError::Resource
        );
        fs::remove_file(&bin2).unwrap();
        fs::hard_link(&outside, &bin2).unwrap();
        assert_eq!(
            seg2.verify_tree(&temp_link.0).unwrap_err(),
            AccountBridgeVerifyError::Resource
        );
    }

    #[tokio::test]
    async fn hello_version_and_connector_mismatch_kill_child_and_report_blocked() {
        for (mode, expected_reason) in [
            (
                "wrong-version",
                AccountBridgeBlockedReason::PluginVersionMismatch,
            ),
            (
                "wrong-connectors",
                AccountBridgeBlockedReason::ConnectorSetMismatch,
            ),
        ] {
            let temp = TempDir::new();
            let (segment, _) = write_fake_bundle(&temp.0, mode, None);
            let verified = segment.verify_tree(&temp.0).unwrap();
            let supervisor = AccountBridgeSupervisor::new(verified);
            let err = supervisor.ensure_started().await.unwrap_err();
            match err {
                AccountBridgeError::SourceBlocked { reason, .. } => {
                    assert_eq!(reason, expected_reason);
                }
                other => panic!("unexpected error for {mode}: {other:?}"),
            }
            assert_eq!(supervisor.current_generation().await, None);
        }
    }

    #[tokio::test]
    async fn hello_timeout_after_five_seconds_kills_child_and_reports_blocked() {
        let temp = TempDir::new();
        let (segment, _) = write_fake_bundle(&temp.0, "hello-hang", None);
        let verified = segment.verify_tree(&temp.0).unwrap();
        let supervisor = AccountBridgeSupervisor::new(verified);
        let started = Instant::now();
        let err = supervisor.ensure_started().await.unwrap_err();
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_secs(4), "elapsed={elapsed:?}");
        assert!(matches!(
            err,
            AccountBridgeError::SourceBlocked {
                reason: AccountBridgeBlockedReason::HelloTimeout,
                ..
            }
        ));
        assert_eq!(supervisor.current_generation().await, None);
    }

    #[tokio::test]
    async fn single_instance_infer_crash_stderr_cap_and_restart_on_next_need() {
        // First exercise real `fake_plugin::run` end-to-end (`hello` -> `infer` stream -> `shutdown`).
        let temp_ok = TempDir::new();
        let (seg_ok, _) = write_fake_bundle(&temp_ok.0, "normal", None);
        let sup_ok = AccountBridgeSupervisor::new(seg_ok.verify_tree(&temp_ok.0).unwrap());
        let first = sup_ok.ensure_started().await.unwrap();
        let second = sup_ok.ensure_started().await.unwrap();
        assert_eq!(first, second);
        assert_eq!(first.generation, 1);

        let load = HostFrame::CredentialLoad {
            request_id: "load-1".to_owned(),
            connection_id: "conn-1".to_owned(),
            connector: Connector::Anthropic,
            credential_generation: 1,
            token_set: TokenSet(Map::new()),
        };
        let infer = HostFrame::Infer {
            request_id: "infer-1".to_owned(),
            connection_id: "conn-1".to_owned(),
            credential_generation: 1,
            body: json!({"model": "claude-sonnet-4", "messages": []})
                .as_object()
                .unwrap()
                .clone(),
        };
        let (generation, mut stream) = sup_ok.infer_stream(Some(load), infer).await.unwrap();
        assert_eq!(generation, 1);
        let mut event_count = 0_usize;
        let mut saw_completed = false;
        while let Some(frame) = stream.next_frame().await.unwrap() {
            match frame {
                PluginFrame::InferEvent { .. } => event_count += 1,
                PluginFrame::InferEnd {
                    outcome: InferOutcome::Completed { .. },
                    ..
                } => saw_completed = true,
                other => panic!("unexpected stream frame: {other:?}"),
            }
        }
        assert_eq!(event_count, 6);
        assert!(saw_completed);
        sup_ok.shutdown().await;
        assert!(!pid_is_alive(first.pid));

        // Now verify crash during request, redacted 2048-byte stderr tail, and restart on next need.
        let temp_crash = TempDir::new();
        let (seg_crash, bin_crash) = write_fake_bundle(&temp_crash.0, "crash-with-stderr", None);
        let sup_crash = AccountBridgeSupervisor::new(seg_crash.verify_tree(&temp_crash.0).unwrap());
        let info1 = sup_crash.ensure_started().await.unwrap();
        assert_eq!(info1.generation, 1);

        let err = sup_crash
            .request(
                None,
                HostFrame::Usage {
                    request_id: "req-crash".to_owned(),
                    connection_id: "conn-1".to_owned(),
                    credential_generation: 1,
                },
            )
            .await
            .unwrap_err();
        match err {
            AccountBridgeError::ProcessExited {
                generation,
                stderr_tail,
            } => {
                assert_eq!(generation, 1);
                assert_eq!(stderr_tail.len(), STDERR_TAIL_MAX_BYTES);
                assert!(!stderr_tail.as_bytes().contains(&0));
                assert!(stderr_tail.as_bytes().ends_with(b"TAIL-END-MARKER-2048"));
                assert!(!format!("{stderr_tail:?}").contains("TAIL-END-MARKER-2048"));
            }
            other => panic!("expected ProcessExited, got {other:?}"),
        }

        // Still idle until next demand; swap to a working bundle with updated manifest and verify
        // restart bumps generation on the same supervisor when the binary stays intact.
        let _ = bin_crash;
        let info2 = sup_crash.ensure_started().await.unwrap();
        assert_eq!(info2.generation, 2);
        assert_ne!(info2.pid, info1.pid);
        sup_crash.shutdown().await;
    }

    #[tokio::test]
    async fn credential_rejection_cleans_up_paired_request_and_child_env_strips_proxies() {
        let temp = TempDir::new();
        let (segment, _) = write_fake_bundle(&temp.0, "custom-routing", None);
        let supervisor = AccountBridgeSupervisor::new(segment.verify_tree(&temp.0).unwrap());

        // Rejected CredentialLoad returns CredentialRejected immediately without poisoning the
        // shared plugin instance when the paired Usage reply arrives afterward.
        let (generation, rejected) = supervisor
            .request(
                Some(HostFrame::CredentialLoad {
                    request_id: "load-bad".to_owned(),
                    connection_id: "reject-me".to_owned(),
                    connector: Connector::Openai,
                    credential_generation: 3,
                    token_set: TokenSet(Map::new()),
                }),
                HostFrame::Usage {
                    request_id: "usage-ignored".to_owned(),
                    connection_id: "reject-me".to_owned(),
                    credential_generation: 3,
                },
            )
            .await
            .unwrap();
        assert_eq!(generation, 1);
        assert!(matches!(
            rejected,
            PluginFrame::CredentialRejected {
                ref request_id,
                code: ErrorCode::CredentialInvalid,
                ..
            } if request_id == "load-bad"
        ));

        // Subsequent request on the SAME generation 1 instance succeeds and reports the real OS
        // child environment captured before our test wrapper added its mode variable.
        let (gen2, ok_reply) = supervisor
            .request(
                Some(HostFrame::CredentialLoad {
                    request_id: "load-good".to_owned(),
                    connection_id: "conn-ok".to_owned(),
                    connector: Connector::Openai,
                    credential_generation: 4,
                    token_set: TokenSet(Map::new()),
                }),
                HostFrame::Usage {
                    request_id: "usage-ok".to_owned(),
                    connection_id: "conn-ok".to_owned(),
                    credential_generation: 4,
                },
            )
            .await
            .unwrap();
        assert_eq!(gen2, 1);
        let PluginFrame::UsageResult { usage, .. } = ok_reply else {
            panic!("expected UsageResult, got {ok_reply:?}");
        };
        assert_eq!(
            usage.get("connection").and_then(Value::as_str),
            Some("conn-ok")
        );
        let env_snap = usage.get("env").and_then(Value::as_str).unwrap();
        let keys: BTreeSet<&str> = env_snap
            .lines()
            .filter_map(|line| line.split_once('=').map(|(k, _)| k))
            // POSIX `/bin/sh` may populate `PWD` / `SHLVL` / `_` on startup; verify every remaining
            // inherited key is inside the 5-key allowlist and zero proxy/Cargo/Rust vars leaked.
            .filter(|k| !matches!(*k, "PWD" | "SHLVL" | "_"))
            .collect();
        for key in &keys {
            assert!(
                matches!(*key, "PATH" | "HOME" | "TMPDIR" | "LANG" | "LC_ALL"),
                "unexpected inherited env key: {key} in {env_snap}"
            );
        }
        assert!(env_snap.lines().any(|l| l == "PATH=/usr/bin:/bin"));
        assert!(env_snap.lines().any(|l| l == "LANG=C"));
        assert!(env_snap.lines().any(|l| l == "LC_ALL=C"));
        supervisor.shutdown().await;
    }

    #[test]
    fn usage_limiter_enforces_per_connection_and_global_limits_with_raii_release() {
        let limiter = UsageLimiter::default();
        let c1 = "conn-1";
        let c2 = "conn-2";
        let c3 = "conn-3";
        let c4 = "conn-4";
        let c5 = "conn-5";

        let p1 = limiter.try_acquire(c1).expect("first c1");
        assert!(matches!(
            limiter.try_acquire(c1),
            Err(AccountBridgeError::InvalidRequest("usage_busy"))
        ));
        let _p2 = limiter.try_acquire(c2).expect("c2");
        let _p3 = limiter.try_acquire(c3).expect("c3");
        let _p4 = limiter.try_acquire(c4).expect("c4");
        assert!(matches!(
            limiter.try_acquire(c5),
            Err(AccountBridgeError::InvalidRequest("usage_busy"))
        ));

        drop(p1);
        let p5 = limiter.try_acquire(c5).expect("c5 after release");
        drop(p5);
        let _p1_again = limiter.try_acquire(c1).expect("c1 after release");
    }

    #[tokio::test]
    async fn request_usage_timeout_releases_permit_discards_late_frame_and_allows_next_call() {
        let temp = TempDir::new();
        let (segment, _) = write_fake_bundle(&temp.0, "custom-routing", None);
        let supervisor = AccountBridgeSupervisor::new(segment.verify_tree(&temp.0).unwrap());
        let conn_str = uuid::Uuid::from_u128(42).to_string();

        let err = supervisor
            .request_usage_with_timeout(
                &conn_str,
                HostFrame::CredentialLoad {
                    request_id: "load-slow".to_owned(),
                    connection_id: conn_str.clone(),
                    connector: Connector::Openai,
                    credential_generation: 1,
                    token_set: TokenSet(Map::new()),
                },
                HostFrame::Usage {
                    request_id: "usage-slow".to_owned(),
                    connection_id: conn_str.clone(),
                    credential_generation: 1,
                },
                Duration::from_millis(60),
            )
            .await
            .expect_err("slow usage should time out");
        assert!(matches!(
            err,
            AccountBridgeError::InvalidRequest("usage_timeout")
        ));

        // Wait for the late frame to arrive and be discarded cleanly.
        tokio::time::sleep(Duration::from_millis(300)).await;

        let (generation, reply) = supervisor
            .request_usage(
                &conn_str,
                HostFrame::CredentialLoad {
                    request_id: "load-after-timeout".to_owned(),
                    connection_id: conn_str.clone(),
                    connector: Connector::Openai,
                    credential_generation: 1,
                    token_set: TokenSet(Map::new()),
                },
                HostFrame::Usage {
                    request_id: "usage-after-timeout".to_owned(),
                    connection_id: conn_str.clone(),
                    credential_generation: 1,
                },
            )
            .await
            .expect("follow-up usage after timeout should succeed");
        assert_eq!(generation, 1);
        assert!(matches!(
            reply,
            PluginFrame::UsageResult { ref request_id, .. }
                if request_id == "usage-after-timeout"
        ));
        supervisor.shutdown().await;
    }

    #[tokio::test]
    async fn shutdown_enforces_two_second_grace_and_kills_entire_process_group() {
        let temp = TempDir::new();
        let pid_file = temp.0.join("subchild.pid");
        let (segment, _) = write_fake_bundle(
            &temp.0,
            "ignore-shutdown",
            Some((CHILD_PID_FILE_ENV, pid_file.to_str().unwrap())),
        );
        let supervisor = AccountBridgeSupervisor::new(segment.verify_tree(&temp.0).unwrap());
        let info = supervisor.ensure_started().await.unwrap();
        let subchild_pid: u32 = fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(pid_is_alive(info.pid));
        assert!(pid_is_alive(subchild_pid));

        let started = Instant::now();
        supervisor.shutdown().await;
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(1800) && elapsed < Duration::from_secs(5),
            "shutdown grace elapsed={elapsed:?}"
        );
        assert!(!pid_is_alive(info.pid));
        assert!(!pid_is_alive(subchild_pid));
    }

    #[tokio::test]
    async fn infer_stream_delivers_large_burst_above_64_frames_without_truncation() {
        let temp = TempDir::new();
        let (segment, _) = write_fake_bundle(&temp.0, "custom-routing", None);
        let supervisor = AccountBridgeSupervisor::new(segment.verify_tree(&temp.0).unwrap());

        let (generation, mut stream) = supervisor
            .infer_stream(
                None,
                HostFrame::Infer {
                    request_id: "infer-burst-250".to_owned(),
                    connection_id: "conn-burst".to_owned(),
                    credential_generation: 1,
                    body: json!({"model": "claude-sonnet-4", "messages": []})
                        .as_object()
                        .unwrap()
                        .clone(),
                },
            )
            .await
            .unwrap();
        assert_eq!(generation, 1);

        // Allow the subprocess and stdout router to burst all 250 events + InferEnd before we read.
        tokio::time::sleep(Duration::from_millis(80)).await;

        let mut received_seqs = Vec::new();
        let mut output_tokens = None;
        while let Some(frame) = stream.next_frame().await.unwrap() {
            match frame {
                PluginFrame::InferEvent { event, .. } => {
                    received_seqs.push(event.get("seq").and_then(Value::as_u64).unwrap());
                }
                PluginFrame::InferEnd {
                    outcome: InferOutcome::Completed { usage },
                    ..
                } => {
                    output_tokens = Some(usage.output_tokens);
                }
                other => panic!("unexpected burst frame: {other:?}"),
            }
        }
        assert_eq!(received_seqs, (0..250_u64).collect::<Vec<_>>());
        assert_eq!(output_tokens, Some(250));
        supervisor.shutdown().await;
    }

    #[tokio::test]
    async fn fake_plugin_egresses_through_hello_proxy_and_records_admitted_and_denied_targets() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_port = upstream_addr.port();
        let accepted = Arc::new(AtomicU64::new(0));
        let accepted_task = Arc::clone(&accepted);
        let upstream_task = tokio::spawn(async move {
            while let Ok((mut socket, _)) = upstream.accept().await {
                accepted_task.fetch_add(1, Ordering::SeqCst);
                let _ = socket.shutdown().await;
            }
        });

        // 1. Positive path: real child `fake_plugin::run` reads `hello.egressProxy`, CONNECTs to an
        // allowlisted vendor host, survives crash-and-restart with a fresh per-instance proxy, and
        // retains per-connection destination records across generations without gap or duplication.
        let temp_allow = TempDir::new();
        let allow_target = format!("api.openai.com:{upstream_port}");
        let (seg_allow, _) = write_fake_bundle(
            &temp_allow.0,
            "normal",
            Some((EGRESS_PROBE_ENV, &allow_target)),
        );
        let verified_allow = seg_allow.verify_tree(&temp_allow.0).unwrap();
        let sup_allow =
            AccountBridgeSupervisor::new_with_egress_for_test(verified_allow, move || {
                let hosts = vec![
                    ("api.openai.com".to_owned(), upstream_port),
                    ("api.anthropic.com".to_owned(), upstream_port),
                ];
                async move {
                    AccountBridgeEgress::start_with_dialer(
                        loopback_test_dialer(upstream_addr),
                        &hosts,
                    )
                    .await
                }
            });

        let info1 = sup_allow.ensure_started().await.unwrap();
        assert_eq!(info1.generation, 1);
        let (gen1, reply1) = sup_allow
            .request(
                None,
                HostFrame::Models {
                    request_id: "models-allow-1".to_owned(),
                    connection_id: "conn-1".to_owned(),
                    credential_generation: 1,
                },
            )
            .await
            .unwrap();
        assert_eq!(gen1, 1);
        assert!(matches!(reply1, PluginFrame::ModelsResult { .. }));
        assert_eq!(accepted.load(Ordering::SeqCst), 1);

        // Force-kill generation 1 to verify automatic egress retirement + cross-generation archive.
        let pgid1 = Pid::from_raw(i32::try_from(info1.pid).unwrap()).unwrap();
        let _ = kill_process_group(pgid1, Signal::KILL);
        for _ in 0..50 {
            if sup_allow.current_generation().await.is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(sup_allow.current_generation().await, None);

        let (gen2, reply2) = sup_allow
            .request(
                None,
                HostFrame::Models {
                    request_id: "models-allow-2".to_owned(),
                    connection_id: "conn-1".to_owned(),
                    credential_generation: 1,
                },
            )
            .await
            .unwrap();
        assert_eq!(gen2, 2);
        assert!(matches!(reply2, PluginFrame::ModelsResult { .. }));
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        sup_allow.shutdown().await;

        let (records, dropped) = sup_allow.connection_records().await;
        assert_eq!(dropped, 0);
        assert_eq!(
            records,
            vec![
                GatewayConnectionRecord {
                    host: "api.openai.com".to_owned(),
                    port: upstream_port,
                    admitted: true,
                    bytes_up: 0,
                    bytes_down: 0,
                },
                GatewayConnectionRecord {
                    host: "api.openai.com".to_owned(),
                    port: upstream_port,
                    admitted: true,
                    bytes_up: 0,
                    bytes_down: 0,
                },
            ]
        );

        // 2. Negative path: non-allowlisted target is refused at the proxy with 403 before dialing
        // upstream, fake_plugin surfaces `upstream_unavailable`, and the refused record is logged.
        let temp_deny = TempDir::new();
        let deny_target = format!("evil.example.com:{upstream_port}");
        let (seg_deny, _) = write_fake_bundle(
            &temp_deny.0,
            "normal",
            Some((EGRESS_PROBE_ENV, &deny_target)),
        );
        let verified_deny = seg_deny.verify_tree(&temp_deny.0).unwrap();
        let sup_deny =
            AccountBridgeSupervisor::new_with_egress_for_test(verified_deny, move || {
                let hosts = vec![
                    ("api.openai.com".to_owned(), upstream_port),
                    ("api.anthropic.com".to_owned(), upstream_port),
                ];
                async move {
                    AccountBridgeEgress::start_with_dialer(
                        loopback_test_dialer(upstream_addr),
                        &hosts,
                    )
                    .await
                }
            });

        let (gen_deny, reply_deny) = sup_deny
            .request(
                None,
                HostFrame::Models {
                    request_id: "models-deny".to_owned(),
                    connection_id: "conn-1".to_owned(),
                    credential_generation: 1,
                },
            )
            .await
            .unwrap();
        assert_eq!(gen_deny, 1);
        match reply_deny {
            PluginFrame::Error {
                code: ErrorCode::UpstreamUnavailable,
                message,
                ..
            } => {
                assert!(
                    message.contains("403"),
                    "unexpected error message: {message}"
                );
            }
            other => panic!("expected UpstreamUnavailable for denied host, got {other:?}"),
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        sup_deny.shutdown().await;

        let (deny_records, deny_dropped) = sup_deny.connection_records().await;
        assert_eq!(deny_dropped, 0);
        assert_eq!(
            deny_records,
            vec![GatewayConnectionRecord {
                host: "evil.example.com".to_owned(),
                port: upstream_port,
                admitted: false,
                bytes_up: 0,
                bytes_down: 0,
            }]
        );

        // 3. Egress startup failure refuses spawn cleanly as `EgressFailed`.
        let temp_fail = TempDir::new();
        let (seg_fail, _) = write_fake_bundle(&temp_fail.0, "normal", None);
        let verified_fail = seg_fail.verify_tree(&temp_fail.0).unwrap();
        let sup_fail = AccountBridgeSupervisor::new_with_egress_for_test(verified_fail, || async {
            Err(GatewayError::Unavailable)
        });
        let err = sup_fail.ensure_started().await.unwrap_err();
        assert!(matches!(
            err,
            AccountBridgeError::SourceBlocked {
                reason: AccountBridgeBlockedReason::EgressFailed,
                ..
            }
        ));
        assert_eq!(sup_fail.current_generation().await, None);

        upstream_task.abort();
    }
}
