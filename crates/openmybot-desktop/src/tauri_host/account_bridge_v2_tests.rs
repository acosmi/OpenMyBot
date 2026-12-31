//! Genuine Prepared Local Account Bridge v2 end-to-end assembly, real subprocess
//! `login -> catalog -> v2 send -> streaming readback -> disconnect -> shutdown` lifecycle,
//! mid-stream crash (`CommitUnknown`) -> generation-2 recovery, permanent shutdown latch, and
//! v1-v3 compatibility tests (`spec revision R486`).
#![cfg(all(feature = "desktop-local-runtime", target_os = "macos"))]

use super::*;
use crate::account_bridge_supervisor::{
    ACCOUNT_BRIDGE_ROOT, AccountBridgeManifestFile, AccountBridgeManifestHost,
    AccountBridgeManifestSegment, VerifiedAccountBridge,
};
use crate::desktop_vault::ReviewedDesktopVaultKeyStoreService;
use crate::os_secret_store::{OsSecretStore, OsSecretStoreError};
use crate::postgres_sidecar::{
    POSTGRES_SOURCE_SHA256, POSTGRES_VERSION, PostgresBundleDigest,
    ReviewedPostgresKeyStoreService, ReviewedPostgresSigningIdentity, VerifiedPostgresBundle,
};
use crate::structured_events::DesktopStructuredEventFrame;
use crate::tauri_background::{
    DesktopLocalApplicationInput, DesktopLocalReleaseInput, DesktopLocalRuntimeConfig,
    PreparedDesktopLocalRuntime, prepare_desktop_local_runtime,
};
use crate::{DesktopAgentBudgets, DesktopOpenAiProviderInput};
use async_trait::async_trait;
use openmybot_account_bridge::PROTOCOL;
use openmybot_account_bridge::frame::{decode, encode, read_frame, write_frame};
use openmybot_account_bridge::protocol::{HostFrame, PluginFrame};
use openmybot_application::account_bridge::{
    AccountBridgeBrowserOpenError, AccountBridgeBrowserOpener, AccountBridgePlugin as _,
    AccountBridgePluginError,
};
use openmybot_application::tenant::package::{
    LoadedTenantPackage, TenantPackageFiles, validate_tenant_package,
};
use openmybot_contracts::account_bridge::{
    AccountBridgeConnectionDisconnected, AccountBridgeConnectionState, AccountBridgeConnector,
    AccountBridgeLoginAttempt, AccountBridgeLoginAttemptState, AccountBridgeModelCatalogPage,
    AccountBridgeModelCatalogRefresh, AccountBridgeRemoteRevocation,
};
use openmybot_contracts::command::{
    AppEvent, SubscriptionRequest, ThreadRunEventKind, ThreadRunStarted,
};
use openmybot_contracts::engine::ENGINE_RELEASE_EPOCH;
use openmybot_contracts::ids::thread::ThreadIdentity;
use openmybot_contracts::runtime_capabilities::{
    RuntimeCapabilitiesResponse, RuntimeCapabilityEntry, RuntimeCapabilityId,
    RuntimeCapabilityReasonCode, RuntimeCapabilityState,
};
use openmybot_domain::vault::SecretBytes;
use openmybot_infra::auth::single_user::desktop_local::CurrentOsUserAppDataRoot;
use openmybot_infra::provider::account_bridge::AccountBridgeRuntimeTransport as _;
use rustix::process::Pid;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const FAKE_AB_MODE_ENV: &str = "OPENBOT_TEST_AB_V2_MODE";
const FAKE_AB_PID_FILE_ENV: &str = "OPENBOT_TEST_AB_V2_PID_FILE";
const FAKE_AB_CRASH_MARKER_ENV: &str = "OPENBOT_TEST_AB_V2_CRASH_MARKER";

fn require(value: bool, message: &'static str) -> Result<(), String> {
    if value {
        Ok(())
    } else {
        Err(message.to_owned())
    }
}

macro_rules! checked {
    ($condition:expr) => {
        require(
            $condition,
            concat!("account-bridge-v2 assertion: ", stringify!($condition)),
        )?
    };
}

macro_rules! checked_eq {
    ($actual:expr, $expected:expr) => {
        match (&$actual, &$expected) {
            (actual_val, expected_val) => {
                if actual_val != expected_val {
                    return Err(format!(
                        "account-bridge-v2 equality failed: {} ({:?}) != {} ({:?})",
                        stringify!($actual),
                        actual_val,
                        stringify!($expected),
                        expected_val
                    ));
                }
            }
        }
    };
}

fn pid_is_alive(pid: u32) -> bool {
    let Some(raw) = i32::try_from(pid).ok().and_then(Pid::from_raw) else {
        return false;
    };
    rustix::process::test_kill_process(raw).is_ok()
}

fn read_recorded_pids(path: &Path) -> Result<Vec<u32>, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read pid file: {e}"))?;
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let pid = trimmed
            .parse::<u32>()
            .map_err(|e| format!("invalid pid line {trimmed:?}: {e}"))?;
        out.push(pid);
    }
    Ok(out)
}

#[test]
fn fake_bridge_entry() {
    let Ok(mode) = std::env::var(FAKE_AB_MODE_ENV) else {
        return;
    };
    if let Ok(pid_file) = std::env::var(FAKE_AB_PID_FILE_ENV)
        && let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&pid_file)
    {
        let _ = writeln!(file, "{}", std::process::id());
        let _ = file.flush();
    }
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
                let _ = openmybot_account_bridge::fake_plugin::run(&mut input, &mut output, None).await;
                0
            }
            "hello-mismatch" => {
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
                0
            }
            "crash-first-infer-then-ok" => {
                let marker_path = std::env::var(FAKE_AB_CRASH_MARKER_ENV).unwrap_or_default();
                let already_crashed = !marker_path.is_empty() && Path::new(&marker_path).exists();
                if already_crashed {
                    let _ = openmybot_account_bridge::fake_plugin::run(&mut input, &mut output, None)
                        .await;
                    return 0;
                }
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
                        HostFrame::LoginStart {
                            request_id,
                            attempt_id,
                            ..
                        } => {
                            let mut v: Value = serde_json::from_str(include_str!(
                                "../../../../fixtures/account-bridge/protocol-1/plugin-to-host/login_progress-browser.json"
                            ))
                            .unwrap();
                            v["requestId"] = Value::from(request_id);
                            v["attemptId"] = Value::from(attempt_id);
                            write_frame(&mut output, &serde_json::to_vec(&v).unwrap())
                                .await
                                .unwrap();
                        }
                        HostFrame::LoginPoll {
                            request_id,
                            attempt_id,
                        } => {
                            let mut v: Value = serde_json::from_str(include_str!(
                                "../../../../fixtures/account-bridge/protocol-1/plugin-to-host/login_result.json"
                            ))
                            .unwrap();
                            v["requestId"] = Value::from(request_id);
                            v["attemptId"] = Value::from(attempt_id);
                            write_frame(&mut output, &serde_json::to_vec(&v).unwrap())
                                .await
                                .unwrap();
                        }
                        HostFrame::Models { request_id, .. } => {
                            let mut v: Value = serde_json::from_str(include_str!(
                                "../../../../fixtures/account-bridge/protocol-1/plugin-to-host/models_result.json"
                            ))
                            .unwrap();
                            v["requestId"] = Value::from(request_id);
                            write_frame(&mut output, &serde_json::to_vec(&v).unwrap())
                                .await
                                .unwrap();
                        }
                        HostFrame::Infer { request_id, .. } => {
                            let mut v: Value = serde_json::from_str(include_str!(
                                "../../../../fixtures/account-bridge/protocol-1/plugin-to-host/infer_event-1-message_start.json"
                            ))
                            .unwrap();
                            v["requestId"] = Value::from(request_id);
                            write_frame(&mut output, &serde_json::to_vec(&v).unwrap())
                                .await
                                .unwrap();
                            if !marker_path.is_empty() {
                                let _ = fs::write(&marker_path, b"crashed-once");
                            }
                            return 99;
                        }
                        HostFrame::CredentialLoad { .. }
                        | HostFrame::LoginCancel { .. }
                        | HostFrame::InferCancel { .. } => {}
                        HostFrame::Shutdown {} => return 0,
                        HostFrame::Refresh { .. }
                        | HostFrame::Revoke { .. }
                        | HostFrame::Usage { .. } => return 2,
                    }
                }
                0
            }
            _ => 2,
        }
    });
    std::process::exit(code);
}

fn write_verified_fake_bridge(
    root: &Path,
    mode: &str,
    pid_file: &Path,
    crash_marker: Option<&Path>,
) -> Result<VerifiedAccountBridge, String> {
    let bridge_dir = root.join(ACCOUNT_BRIDGE_ROOT);
    fs::create_dir(&bridge_dir).map_err(|e| e.to_string())?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let marker_env = match crash_marker {
        Some(path) => format!(" {FAKE_AB_CRASH_MARKER_ENV}=\"{}\"", path.display()),
        None => String::new(),
    };
    let script = format!(
        "#!/bin/sh\nexec 3>&1\nexec /usr/bin/env {FAKE_AB_MODE_ENV}=\"{mode}\" {FAKE_AB_PID_FILE_ENV}=\"{}\"{marker_env} \"{}\" --exact tauri_host::account_bridge_v2_tests::fake_bridge_entry --nocapture >/dev/null\n",
        pid_file.display(),
        exe.display()
    );
    let bin_path = bridge_dir.join("wrok-account-bridge");
    fs::write(&bin_path, script.as_bytes()).map_err(|e| e.to_string())?;
    fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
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
    segment
        .verify_tree(root)
        .map_err(|e| format!("verify_tree failed: {e:?}"))
}

#[derive(Default)]
struct RecordingBrowserOpener(Mutex<Vec<String>>);

#[async_trait]
impl AccountBridgeBrowserOpener for RecordingBrowserOpener {
    async fn open_https_url(&self, https_url: &str) -> Result<(), AccountBridgeBrowserOpenError> {
        self.0.lock().unwrap().push(https_url.to_owned());
        Ok(())
    }
}

struct OwnedRoot(PathBuf, bool);
impl OwnedRoot {
    fn new(label: &str) -> Result<Self, String> {
        let path =
            std::env::temp_dir().join(format!("openmybot-ab-v2-{label}-{}", uuid::Uuid::now_v7()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|e| e.to_string())?;
        let mut owned = Self(path, true);
        let before = fs::symlink_metadata(&owned.0).map_err(|e| e.to_string())?;
        let canonical = fs::canonicalize(&owned.0).map_err(|e| e.to_string())?;
        let after = fs::symlink_metadata(&canonical).map_err(|e| e.to_string())?;
        require(
            before.file_type().is_dir()
                && !before.file_type().is_symlink()
                && after.file_type().is_dir()
                && !after.file_type().is_symlink()
                && before.dev() == after.dev()
                && before.ino() == after.ino()
                && before.uid() == after.uid()
                && before.mode() & 0o7777 == 0o700
                && after.mode() & 0o7777 == 0o700,
            "owned Local root canonicalization changed inode",
        )?;
        owned.0 = canonical;
        Ok(owned)
    }
}
impl Drop for OwnedRoot {
    fn drop(&mut self) {
        if !self.1 {
            return;
        }
        let removed = fs::remove_dir_all(&self.0);
        if !std::thread::panicking() {
            assert!(
                removed.is_ok() && !self.0.exists(),
                "owned lifecycle root cleanup failed"
            );
        }
    }
}

#[derive(Default)]
struct MemorySecretStore(Mutex<BTreeMap<(String, String), Vec<u8>>>);
impl OsSecretStore for MemorySecretStore {
    fn read(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<SecretBytes>, OsSecretStoreError> {
        self.0
            .lock()
            .map(|values| {
                values
                    .get(&(service.to_owned(), account.to_owned()))
                    .cloned()
                    .map(SecretBytes::new)
            })
            .map_err(|_| OsSecretStoreError::Unknown)
    }
    fn write(&self, service: &str, account: &str, secret: &[u8]) -> Result<(), OsSecretStoreError> {
        self.0
            .lock()
            .map_err(|_| OsSecretStoreError::Unknown)?
            .insert((service.to_owned(), account.to_owned()), secret.to_vec());
        Ok(())
    }
}

struct OwnedBundle {
    root: OwnedRoot,
    digest: PostgresBundleDigest,
    signing: ReviewedPostgresSigningIdentity,
}
impl OwnedBundle {
    fn materialize() -> Result<Self, String> {
        let bin = PathBuf::from(
            std::env::var_os("OPENBOT_TEST_PG_BIN")
                .ok_or("Root-owned PostgreSQL binary directory is required")?,
        );
        require(bin.is_absolute(), "PG bin directory must be absolute")?;
        let configuration = |option: &str| -> Result<String, String> {
            let output = Command::new(bin.join("pg_config"))
                .arg(option)
                .output()
                .map_err(|e| e.to_string())?;
            require(output.status.success(), "pg_config failed")?;
            Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
        };
        let library = PathBuf::from(configuration("--pkglibdir")?);
        let share = PathBuf::from(configuration("--sharedir")?);
        let root = OwnedRoot::new("pg-bundle")?;
        fs::create_dir(root.0.join("bin")).map_err(|e| e.to_string())?;
        fs::create_dir(root.0.join("share")).map_err(|e| e.to_string())?;
        fs::create_dir(root.0.join("lib")).map_err(|e| e.to_string())?;
        for name in ["postgres", "initdb", "pg_ctl"] {
            fs::copy(bin.join(name), root.0.join("bin").join(name)).map_err(|e| e.to_string())?;
        }
        copy_dir_all(&share, &root.0.join("share/postgresql"))?;
        copy_dir_all(&library, &root.0.join("lib/postgresql"))?;
        let mut files = BTreeMap::new();
        hash_tree(&root.0, &root.0, &mut files)?;
        let signing_text = "Developer ID Application: Test Review (TEST123456)";
        let signing = ReviewedPostgresSigningIdentity::from_reviewed_release(signing_text)
            .map_err(|e| e.to_string())?;
        let manifest = json!({
            "schema": "openbot-postgres-sidecar-bundle",
            "schema_version": 1,
            "platform": "macos",
            "arch": std::env::consts::ARCH,
            "postgresql_version": POSTGRES_VERSION,
            "source_archive_sha256": POSTGRES_SOURCE_SHA256,
            "release_epoch": ENGINE_RELEASE_EPOCH,
            "minimum_compatible_core": env!("CARGO_PKG_VERSION"),
            "signing_identity": signing_text,
            "programs": { "postgres": "bin/postgres", "initdb": "bin/initdb", "pg_ctl": "bin/pg_ctl" },
            "files": files
        });
        let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
        fs::write(root.0.join("manifest.json"), &manifest_bytes).map_err(|e| e.to_string())?;
        let digest =
            PostgresBundleDigest::from_hex(&format!("{:x}", Sha256::digest(&manifest_bytes)))
                .map_err(|e| e.to_string())?;
        VerifiedPostgresBundle::open(&root.0, digest, &signing).map_err(|e| e.to_string())?;
        Ok(Self {
            root,
            digest,
            signing,
        })
    }

    fn open(&self) -> Result<VerifiedPostgresBundle, String> {
        VerifiedPostgresBundle::open(&self.root.0, self.digest, &self.signing)
            .map_err(|e| e.to_string())
    }
}

fn copy_dir_all(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    for entry in fs::read_dir(src).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&src_path).map_err(|e| e.to_string())?;
            let resolved = if target.is_absolute() {
                target
            } else {
                src_path.parent().unwrap_or(src).join(target)
            };
            let resolved = fs::canonicalize(&resolved).map_err(|e| e.to_string())?;
            if resolved.is_file() {
                fs::copy(&resolved, &dst_path).map_err(|e| e.to_string())?;
            }
        } else if meta.is_dir() {
            copy_dir_all(&src_path, &dst_path)?;
        } else if meta.is_file() {
            fs::copy(&src_path, &dst_path).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn hash_tree(
    root: &Path,
    current: &Path,
    files: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    for entry in fs::read_dir(current).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if meta.is_dir() {
            hash_tree(root, &path, files)?;
        } else {
            let relative = path
                .strip_prefix(root)
                .map_err(|e| e.to_string())?
                .to_str()
                .ok_or("non-UTF8 path")?
                .to_owned();
            let mut file = fs::File::open(&path).map_err(|e| e.to_string())?;
            let mut digest = Sha256::new();
            let mut buf = vec![0u8; 65_536];
            loop {
                let n = file.read(&mut buf).map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                digest.update(&buf[..n]);
            }
            files.insert(relative, format!("{:x}", digest.finalize()));
        }
    }
    Ok(())
}

fn package(
    tenant: &str,
) -> Result<LoadedTenantPackage, openmybot_application::tenant::package::TenantPackageError> {
    let files = TenantPackageFiles {
        brand: format!("tenant: {{ id: {tenant}, product_name: Desktop Local }}"),
        agents: "agents: [{ id: desktop-assistant, name: Assistant, title: Local Assistant, role_description: Help locally., type: built-in, system_prompt: Answer carefully. }]".to_owned(),
        channels: "channels: [{ id: desktop-home, name: Home, description: Local home., permitted_agents: [desktop-assistant], allowed_groups: [all] }]".to_owned(),
        model: "model: { provider: openai, credential_secret_ref: openai-key, default_model: gpt-4.1 }".to_owned(),
        knowledge: "sources: []".to_owned(),
    };
    LoadedTenantPackage::new(
        validate_tenant_package(files)?,
        "/controlled/ab-v2-local-package".to_owned(),
        "b".repeat(64),
    )
}

#[cfg(all(feature = "desktop-launcher", target_os = "macos"))]
fn test_recovery_bootstrap() -> crate::tauri_background::DesktopRecoveryBootstrap {
    crate::tauri_background::DesktopRecoveryBootstrap {
        host_limits: openmybot_infra::recovery_control::TrustedHostRecoveryLimits {
            max_request_bytes: 65_536,
            max_activation_bytes: 65_536,
            max_journal_frame_bytes: 65_536,
            max_journal_bytes: 1 << 20,
            max_journal_records: 64,
            max_runtime_record_bytes: 65_536,
            max_registered_runtimes: 8,
            max_retained_operations: 8,
            max_root_entries: 64,
            max_temp_entries: 8,
            max_evidence_refs: 16,
            max_runtime_resource_facts: 16,
            max_id_bytes: 128,
            max_component_bytes: 128,
            max_relative_path_bytes: 1024,
            max_path_depth: 16,
            max_open_files: 64,
            max_metadata_bytes: 1 << 24,
            admission_ns: 5_000_000_000,
        },
        bounds: serde_json::from_value(json!({
            "effectNs": 120_000_000_000u64,
            "convergenceNs": 30_000_000_000u64,
        }))
        .expect("valid startup bounds"),
        release_digest: [0x69; 32],
    }
}

fn empty_get(uri: &str) -> Request<Vec<u8>> {
    Request::builder()
        .method(Method::GET)
        .uri(uri)
        .body(Vec::new())
        .unwrap()
}

fn json_request(method: Method, uri: &str, body: Vec<u8>) -> Request<Vec<u8>> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(CONTENT_TYPE, "application/json")
        .body(body)
        .unwrap()
}

async fn read_capabilities(
    protocol: &DesktopTauriProtocol,
) -> Result<RuntimeCapabilitiesResponse, String> {
    let response = protocol
        .handle("main", empty_get("/api/me/capabilities"))
        .await;
    checked_eq!(response.status(), StatusCode::OK);
    checked_eq!(
        response
            .headers()
            .get(CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    serde_json::from_slice(response.body()).map_err(|e| format!("parse capabilities DTO: {e}"))
}

fn cap_entry(
    caps: &RuntimeCapabilitiesResponse,
    id: RuntimeCapabilityId,
) -> Result<&RuntimeCapabilityEntry, String> {
    caps.capabilities()
        .iter()
        .find(|entry| entry.id() == id)
        .ok_or_else(|| format!("missing capability {id:?}"))
}

struct AbLocalFixture {
    root: OwnedRoot,
    _assets_root: OwnedRoot,
    prepared: Option<PreparedDesktopLocalRuntime>,
    postmaster_pid: u32,
}

impl AbLocalFixture {
    async fn new(
        bundle: &OwnedBundle,
        label: &str,
        account_bridge: Option<VerifiedAccountBridge>,
        browser_opener: Option<Arc<dyn AccountBridgeBrowserOpener>>,
    ) -> Result<Self, String> {
        Self::new_with_proven(bundle, label, account_bridge, browser_opener, false).await
    }

    async fn new_with_proven(
        bundle: &OwnedBundle,
        label: &str,
        account_bridge: Option<VerifiedAccountBridge>,
        browser_opener: Option<Arc<dyn AccountBridgeBrowserOpener>>,
        proven: bool,
    ) -> Result<Self, String> {
        let mut root = OwnedRoot::new(label)?;
        let assets_root = OwnedRoot::new(&format!("{label}-assets"))?;
        let assets = assets_root.0.join("assets");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&assets)
            .map_err(|e| e.to_string())?;
        fs::write(
            assets.join("index.html"),
            "<!doctype html><html lang=\"en\"><head><script type=\"module\" src=\"/openmybot-bootstrap.mjs\"></script></head><body></body></html>",
        )
        .map_err(|e| e.to_string())?;
        fs::write(assets.join("openmybot-bootstrap.mjs"), "export {};")
            .map_err(|e| e.to_string())?;
        let release = DesktopLocalReleaseInput::new(
            &assets,
            "openmybot",
            "main",
            bundle.open()?,
            ReviewedPostgresKeyStoreService::from_reviewed_release(
                "com.example.review.ab-v2-scram",
            )
            .map_err(|e| e.to_string())?,
            ReviewedDesktopVaultKeyStoreService::from_reviewed_release(
                "com.example.review.ab-v2-vault",
            )
            .map_err(|e| e.to_string())?,
            Arc::new(MemorySecretStore::default()),
        )
        .map_err(|e| e.to_string())?;
        let budgets = DesktopAgentBudgets::new(
            Some(Duration::from_secs(10)),
            Some(Duration::from_secs(60)),
            16_384,
        )
        .map_err(|e| e.to_string())?;
        let application = DesktopLocalApplicationInput::new(
            DesktopOpenAiProviderInput::new(
                "https://127.0.0.1:1/v1",
                vec!["127.0.0.1/32".to_owned()],
            )
            .map_err(|e| e.to_string())?,
            budgets,
        )
        .map_err(|e| e.to_string())?;
        let mut config = DesktopLocalRuntimeConfig::new(release, application, |authority| {
            package(authority.auth_context().tenant().as_str())
        });
        if let Some(verified) = account_bridge {
            config = config.with_account_bridge(Some(verified));
        }
        if let Some(opener) = browser_opener {
            config = config.with_test_account_bridge_browser_opener(opener);
        }
        if proven {
            config = config.with_test_account_bridge_proven(true);
        }
        #[cfg(all(feature = "desktop-launcher", target_os = "macos"))]
        let config = config.with_recovery_bootstrap(test_recovery_bootstrap());
        root.1 = false;
        let prepared = Box::pin(prepare_desktop_local_runtime(
            CurrentOsUserAppDataRoot::from_current_os_user_app_data(&root.0)
                .map_err(|e| e.to_string())?,
            config,
        ))
        .await
        .map_err(|e| e.to_string())?;
        let populated = async {
            prepared
                .protocol()
                .bind_window(
                    "main",
                    prepared.auth_context().clone(),
                    Some(Duration::from_secs(60)),
                )
                .map_err(|e| e.to_string())?;
            let mut pids = Vec::new();
            for entry in fs::read_dir(&root.0).map_err(|e| e.to_string())? {
                let path = entry.map_err(|e| e.to_string())?.path();
                if path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("postgresql-17-"))
                    && path.is_dir()
                {
                    let pid = fs::read_to_string(path.join("postmaster.pid"))
                        .map_err(|e| e.to_string())?
                        .lines()
                        .next()
                        .ok_or("postmaster PID missing")?
                        .parse::<u32>()
                        .map_err(|_| "postmaster PID invalid")?;
                    pids.push(pid);
                }
            }
            require(pids.len() == 1, "expected exactly one postmaster")?;
            Ok::<u32, String>(pids[0])
        }
        .await;
        match populated {
            Ok(postmaster_pid) => Ok(Self {
                root,
                _assets_root: assets_root,
                prepared: Some(prepared),
                postmaster_pid,
            }),
            Err(error) => {
                let cleaned = prepared.shutdown().await;
                if cleaned.is_ok() {
                    root.1 = true;
                }
                Err(error)
            }
        }
    }

    fn prepared(&self) -> &PreparedDesktopLocalRuntime {
        self.prepared.as_ref().expect("prepared runtime active")
    }

    async fn finish(mut self) -> Result<(), String> {
        let prepared = self.prepared.take().expect("prepared runtime active");
        prepared.shutdown().await.map_err(|e| e.to_string())?;
        checked!(!pid_is_alive(self.postmaster_pid));
        self.root.1 = true;
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Root-owned pinned PG17 bundle; explicit include-ignored only"]
async fn prepared_local_account_bridge_full_lifecycle_fake_plugin_infer_disconnect_and_clean_shutdown()
 {
    let bundle = OwnedBundle::materialize().expect("owned pinned PG bundle");
    let bridge_root = OwnedRoot::new("ab-fake-normal").expect("bridge root");
    let pid_file = bridge_root.0.join("plugin.pids");
    let verified = write_verified_fake_bridge(&bridge_root.0, "normal", &pid_file, None)
        .expect("verified fake bridge");
    let browser_opener = Arc::new(RecordingBrowserOpener::default());

    let fixture = AbLocalFixture::new(
        &bundle,
        "ab-full-e2e",
        Some(verified),
        Some(browser_opener.clone()),
    )
    .await
    .expect("Prepared Local startup with v4 account bridge");

    let adapter = Arc::clone(
        fixture
            .prepared()
            .account_bridge_adapter()
            .expect("account bridge adapter must be mounted"),
    );

    let result: Result<(), String> = async {
        let prepared = fixture.prepared();
        let protocol = prepared.protocol();

        // 1) Begin login via Desktop HTTP route -> opens https URL in native opener, redacts from DTO.
        let begin_res = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    "/api/me/account-bridge-logins",
                    serde_json::to_vec(&json!({
                        "connector": "openai",
                        "name": "Fake Personal OpenAI"
                    }))
                    .map_err(|e| e.to_string())?,
                ),
            )
            .await;
        checked_eq!(begin_res.status(), StatusCode::CREATED);
        let begin_body = String::from_utf8_lossy(begin_res.body()).into_owned();
        checked!(!begin_body.contains("authorizationUrl"));
        let attempt: AccountBridgeLoginAttempt =
            serde_json::from_slice(begin_res.body()).map_err(|e| e.to_string())?;
        checked_eq!(attempt.state, AccountBridgeLoginAttemptState::Pending);
        checked_eq!(attempt.connector, AccountBridgeConnector::Openai);
        checked!(!browser_opener.0.lock().unwrap().is_empty());

        // 2) Poll login -> Completed with Ready connection.
        let poll_res = protocol
            .handle(
                "main",
                empty_get(&format!("/api/me/account-bridge-logins/{}", attempt.attempt_id)),
            )
            .await;
        checked_eq!(poll_res.status(), StatusCode::OK);
        let polled: AccountBridgeLoginAttempt =
            serde_json::from_slice(poll_res.body()).map_err(|e| e.to_string())?;
        checked_eq!(polled.state, AccountBridgeLoginAttemptState::Completed);
        let conn = polled.connection.ok_or("completed login missing connection")?;
        checked_eq!(conn.state, AccountBridgeConnectionState::Ready);
        checked_eq!(conn.account_id, "fixture-account-1");
        checked_eq!(conn.revision, 1);

        // 3) Refresh persisted model catalog & list page.
        let refresh_res = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    &format!(
                        "/api/me/account-bridge-connections/{}/model-catalog/refresh",
                        conn.id
                    ),
                    serde_json::to_vec(&json!({ "expectedConnectionRevision": conn.revision }))
                        .map_err(|e| e.to_string())?,
                ),
            )
            .await;
        checked_eq!(refresh_res.status(), StatusCode::OK);
        let refreshed: AccountBridgeModelCatalogRefresh =
            serde_json::from_slice(refresh_res.body()).map_err(|e| e.to_string())?;
        checked_eq!(refreshed.active_count, 2);

        let catalog_res = protocol
            .handle("main", empty_get("/api/me/account-bridge-model-catalog"))
            .await;
        checked_eq!(catalog_res.status(), StatusCode::OK);
        let catalog: AccountBridgeModelCatalogPage =
            serde_json::from_slice(catalog_res.body()).map_err(|e| e.to_string())?;
        let entry = catalog
            .models
            .iter()
            .find(|item| item.model == "fixture-model")
            .ok_or("fixture-model missing from catalog")?;
        checked_eq!(entry.connection_id, conn.id);
        checked_eq!(entry.catalog_revision, 1);

        // 4) Start v2 thread run using source="account_bridge" & stream through real fake-plugin subprocess!
        let thread = ThreadIdentity::new(prepared.auth_context().deployment())
            .mint_from_entropy([0x69; 16]);
        let send_res = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    &format!("/api/threads/{}/runs", thread.as_str()),
                    serde_json::to_vec(&json!({
                        "runId": "owned-local-ab-v2-run",
                        "botId": "desktop-assistant",
                        "anchor": { "kind": "direct_bot" },
                        "message": "Say hi through Account Bridge.",
                        "modelSelection": {
                            "schemaVersion": 2,
                            "source": "account_bridge",
                            "connectionId": entry.connection_id,
                            "expectedConnectionRevision": entry.connection_revision,
                            "modelId": entry.model_id,
                            "expectedCatalogRevision": entry.catalog_revision
                        }
                    }))
                    .map_err(|e| e.to_string())?,
                ),
            )
            .await;
        checked_eq!(send_res.status(), StatusCode::CREATED);
        let receipt: ThreadRunStarted =
            serde_json::from_slice(send_res.body()).map_err(|e| e.to_string())?;
        checked!(!receipt.replayed);

        let mut subscription = protocol
            .open_structured_subscription(
                "main",
                SubscriptionRequest::ThreadEvents {
                    thread_id: receipt.thread_id.clone(),
                    after_event_sequence: Some(receipt.event_sequence),
                },
            )
            .await
            .map_err(|e| e.to_string())?;

        let mut streamed_text = String::new();
        let mut completed_seen = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        tokio::time::timeout_at(deadline, async {
            while let Some(frame) = subscription
                .next_frame()
                .await
                .map_err(|e| format!("{e:?}"))?
            {
                if let DesktopStructuredEventFrame::Event {
                    event: AppEvent::ThreadRunEvent(ev),
                    ..
                } = frame
                {
                    match ev.event_type {
                        ThreadRunEventKind::SemanticChunk => {
                            if let Some(chunk) = ev.payload.get("delta").and_then(Value::as_str) {
                                streamed_text.push_str(chunk);
                            } else if let Some(chunk) =
                                ev.payload.get("text").and_then(Value::as_str)
                            {
                                streamed_text.push_str(chunk);
                            }
                        }
                        ThreadRunEventKind::Completed => {
                            completed_seen = true;
                            break;
                        }
                        ThreadRunEventKind::Failed
                        | ThreadRunEventKind::Cancelled
                        | ThreadRunEventKind::ReconciliationRequired => {
                            return Err(format!(
                                "account bridge run ended unexpectedly: {:?} payload={}",
                                ev.event_type, ev.payload
                            ));
                        }
                        ThreadRunEventKind::Started | ThreadRunEventKind::Checkpoint => {}
                    }
                }
            }
            Ok::<(), String>(())
        })
        .await
        .map_err(|_| "timed out waiting for account bridge streaming run".to_owned())??;
        drop(subscription);
        checked!(completed_seen);
        checked!(streamed_text.contains("Hi"));

        // 5) Verify persisted conversation, 22-column snapshot, and Unpriced usage in PG.
        let conv_res = protocol
            .handle(
                "main",
                empty_get(&format!("/api/threads/{}/conversation", thread.as_str())),
            )
            .await;
        checked_eq!(conv_res.status(), StatusCode::OK);
        let conv: Value = serde_json::from_slice(conv_res.body()).map_err(|e| e.to_string())?;
        checked!(
            conv["messages"]
                .as_array()
                .is_some_and(|msgs| msgs.iter().any(|m| m.to_string().contains("Hi")))
        );

        {
            let client = prepared.pool().get().await.map_err(|e| e.to_string())?;
            let snap_row = client
                .query_one(
                    "SELECT source, credential_policy, secret_id, account_subject, protocol, endpoint, model
                     FROM openbot_internal.run_model_selection_v2_snapshots
                     WHERE run_id = $1",
                    &[&"owned-local-ab-v2-run"],
                )
                .await
                .map_err(|e| e.to_string())?;
            checked_eq!(snap_row.get::<_, String>("source"), "account_bridge");
            checked_eq!(
                snap_row.get::<_, String>("credential_policy"),
                "account_bridge_strict_token_v1"
            );
            checked_eq!(snap_row.get::<_, Option<uuid::Uuid>>("secret_id"), None);
            checked_eq!(
                snap_row.get::<_, Option<String>>("account_subject").as_deref(),
                Some("fixture-account-1")
            );
            checked_eq!(snap_row.get::<_, String>("protocol"), "anthropic_messages");
            checked_eq!(snap_row.get::<_, String>("endpoint"), "openai");
            checked_eq!(snap_row.get::<_, String>("model"), "fixture-model");
        }

        // 6) Disconnect locally + verify single remote revoke succeeded.
        let disc_res = protocol
            .handle(
                "main",
                json_request(
                    Method::DELETE,
                    &format!("/api/me/account-bridge-connections/{}", conn.id),
                    serde_json::to_vec(&json!({ "expectedConnectionRevision": conn.revision }))
                        .map_err(|e| e.to_string())?,
                ),
            )
            .await;
        checked_eq!(disc_res.status(), StatusCode::OK);
        let disconnected: AccountBridgeConnectionDisconnected =
            serde_json::from_slice(disc_res.body()).map_err(|e| e.to_string())?;
        checked!(disconnected.local_disconnected);
        checked_eq!(
            disconnected.remote_revocation,
            AccountBridgeRemoteRevocation::Revoked
        );

        Ok(())
    }
    .await;

    let pids_before_shutdown = read_recorded_pids(&pid_file).expect("recorded plugin PIDs");
    let closed = fixture.finish().await;
    result.expect("full Account Bridge Prepared Local lifecycle");
    closed.expect("Prepared Local clean shutdown");

    assert_eq!(
        pids_before_shutdown.len(),
        1,
        "expected exactly 1 spawned plugin generation"
    );
    let plugin_pid = pids_before_shutdown[0];
    assert!(
        !pid_is_alive(plugin_pid),
        "plugin subprocess PID {plugin_pid} must be reaped before shutdown returns"
    );

    // G3 permanent shutdown latch: late concurrent/post-shutdown calls must fail closed with zero respawn!
    assert_eq!(
        adapter
            .login_start(uuid::Uuid::now_v7(), AccountBridgeConnector::Openai)
            .await
            .unwrap_err(),
        AccountBridgePluginError::Unavailable
    );
    assert!(!adapter.send_cancel("late-req").await.unwrap());
    let pids_after_shutdown = read_recorded_pids(&pid_file).expect("recorded plugin PIDs after");
    assert_eq!(
        pids_after_shutdown, pids_before_shutdown,
        "closed latch must never respawn plugin subprocess after shutdown"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Root-owned pinned PG17 bundle; explicit include-ignored only"]
async fn prepared_local_account_bridge_subprocess_crash_commit_unknown_then_gen2_recovery() {
    let bundle = OwnedBundle::materialize().expect("owned pinned PG bundle");
    let bridge_root = OwnedRoot::new("ab-fake-crash").expect("bridge root");
    let pid_file = bridge_root.0.join("plugin.pids");
    let crash_marker = bridge_root.0.join("crashed.marker");
    let verified = write_verified_fake_bridge(
        &bridge_root.0,
        "crash-first-infer-then-ok",
        &pid_file,
        Some(&crash_marker),
    )
    .expect("verified crashing fake bridge");
    let browser_opener = Arc::new(RecordingBrowserOpener::default());

    let fixture = AbLocalFixture::new(
        &bundle,
        "ab-crash-gen2",
        Some(verified),
        Some(browser_opener),
    )
    .await
    .expect("Prepared Local startup for crash recovery");

    let result: Result<(), String> = async {
        let prepared = fixture.prepared();
        let protocol = prepared.protocol();

        // Login + catalog refresh on gen-1.
        let begin_res = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    "/api/me/account-bridge-logins",
                    serde_json::to_vec(&json!({
                        "connector": "openai",
                        "name": "Crash Recovery Bridge"
                    }))
                    .map_err(|e| e.to_string())?,
                ),
            )
            .await;
        checked_eq!(begin_res.status(), StatusCode::CREATED);
        let attempt: AccountBridgeLoginAttempt =
            serde_json::from_slice(begin_res.body()).map_err(|e| e.to_string())?;
        let poll_res = protocol
            .handle(
                "main",
                empty_get(&format!(
                    "/api/me/account-bridge-logins/{}",
                    attempt.attempt_id
                )),
            )
            .await;
        checked_eq!(poll_res.status(), StatusCode::OK);
        let polled: AccountBridgeLoginAttempt =
            serde_json::from_slice(poll_res.body()).map_err(|e| e.to_string())?;
        let conn = polled.connection.ok_or("missing connection")?;

        let refresh_res = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    &format!(
                        "/api/me/account-bridge-connections/{}/model-catalog/refresh",
                        conn.id
                    ),
                    serde_json::to_vec(&json!({ "expectedConnectionRevision": conn.revision }))
                        .map_err(|e| e.to_string())?,
                ),
            )
            .await;
        checked_eq!(refresh_res.status(), StatusCode::OK);
        let catalog_res = protocol
            .handle("main", empty_get("/api/me/account-bridge-model-catalog"))
            .await;
        checked_eq!(catalog_res.status(), StatusCode::OK);
        let catalog: AccountBridgeModelCatalogPage =
            serde_json::from_slice(catalog_res.body()).map_err(|e| e.to_string())?;
        let entry = catalog
            .models
            .iter()
            .find(|item| item.model == "fixture-model")
            .ok_or("fixture-model missing")?;

        let selection = json!({
            "schemaVersion": 2,
            "source": "account_bridge",
            "connectionId": entry.connection_id,
            "expectedConnectionRevision": entry.connection_revision,
            "modelId": entry.model_id,
            "expectedCatalogRevision": entry.catalog_revision
        });

        // Run 1 crashes mid-infer -> CommitUnknown -> ReconciliationRequired with zero automatic resend!
        let thread1 =
            ThreadIdentity::new(prepared.auth_context().deployment()).mint_from_entropy([0x71; 16]);
        let run1_res = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    &format!("/api/threads/{}/runs", thread1.as_str()),
                    serde_json::to_vec(&json!({
                        "runId": "ab-crash-run-1",
                        "botId": "desktop-assistant",
                        "anchor": { "kind": "direct_bot" },
                        "message": "Trigger gen-1 crash mid-infer.",
                        "modelSelection": selection
                    }))
                    .map_err(|e| e.to_string())?,
                ),
            )
            .await;
        checked_eq!(run1_res.status(), StatusCode::CREATED);

        let deadline1 = tokio::time::Instant::now() + Duration::from_secs(20);
        let run1_status = loop {
            let client = prepared.pool().get().await.map_err(|e| e.to_string())?;
            let status: String = client
                .query_one(
                    "SELECT status FROM public.runs WHERE run_id = 'ab-crash-run-1'",
                    &[],
                )
                .await
                .map_err(|e| e.to_string())?
                .get(0);
            if status != "running" {
                break status;
            }
            require(
                tokio::time::Instant::now() < deadline1,
                "run 1 did not reach terminal after plugin crash",
            )?;
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        checked_eq!(run1_status, "reconciliation_required");
        checked!(crash_marker.exists());
        let pids_after_crash = read_recorded_pids(&pid_file)?;
        checked_eq!(pids_after_crash.len(), 1);

        // Run 2 transparently spawns generation 2 and completes cleanly!
        let thread2 =
            ThreadIdentity::new(prepared.auth_context().deployment()).mint_from_entropy([0x72; 16]);
        let run2_res = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    &format!("/api/threads/{}/runs", thread2.as_str()),
                    serde_json::to_vec(&json!({
                        "runId": "ab-recover-run-2",
                        "botId": "desktop-assistant",
                        "anchor": { "kind": "direct_bot" },
                        "message": "Run on generation 2 after crash.",
                        "modelSelection": selection
                    }))
                    .map_err(|e| e.to_string())?,
                ),
            )
            .await;
        checked_eq!(run2_res.status(), StatusCode::CREATED);

        let deadline2 = tokio::time::Instant::now() + Duration::from_secs(20);
        let run2_status = loop {
            let client = prepared.pool().get().await.map_err(|e| e.to_string())?;
            let status: String = client
                .query_one(
                    "SELECT status FROM public.runs WHERE run_id = 'ab-recover-run-2'",
                    &[],
                )
                .await
                .map_err(|e| e.to_string())?
                .get(0);
            if status != "running" {
                break status;
            }
            require(
                tokio::time::Instant::now() < deadline2,
                "run 2 did not complete on generation 2",
            )?;
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        checked_eq!(run2_status, "completed");

        let pids_after_gen2 = read_recorded_pids(&pid_file)?;
        checked_eq!(pids_after_gen2.len(), 2);
        checked!(pids_after_gen2[0] != pids_after_gen2[1]);
        checked!(!pid_is_alive(pids_after_gen2[0]));
        Ok(())
    }
    .await;

    let closed = fixture.finish().await;
    result.expect("crash -> CommitUnknown -> gen-2 recovery");
    closed.expect("clean shutdown after gen-2 recovery");

    for pid in read_recorded_pids(&pid_file).expect("recorded PIDs") {
        assert!(!pid_is_alive(pid), "plugin PID {pid} leaked after shutdown");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Root-owned pinned PG17 bundle; explicit include-ignored only"]
async fn prepared_local_without_account_bridge_v3_boots_cleanly_and_fails_closed_on_account_bridge_v2()
 {
    let bundle = OwnedBundle::materialize().expect("owned pinned PG bundle");
    let fixture = AbLocalFixture::new(&bundle, "ab-absent-v3", None, None)
        .await
        .expect("Prepared Local startup without account bridge");

    let result: Result<(), String> = async {
        let prepared = fixture.prepared();
        let protocol = prepared.protocol();
        checked!(prepared.account_bridge_adapter().is_none());

        let list_res = protocol
            .handle("main", empty_get("/api/me/account-bridge-connections"))
            .await;
        checked_eq!(list_res.status(), StatusCode::SERVICE_UNAVAILABLE);

        // Without an account_bridge release segment (v1-v3), capabilities project level-1
        // release_dependency_missing and keep model_selection_v2 unconfigured.
        let caps = read_capabilities(protocol).await?;
        let bridge_cap = cap_entry(&caps, RuntimeCapabilityId::ModelAccountBridge)?;
        checked_eq!(bridge_cap.state(), RuntimeCapabilityState::Unavailable);
        checked_eq!(
            bridge_cap.reason_code(),
            RuntimeCapabilityReasonCode::ReleaseDependencyMissing
        );
        let sel_cap = cap_entry(&caps, RuntimeCapabilityId::ModelSelectionV2)?;
        checked_eq!(sel_cap.state(), RuntimeCapabilityState::Unconfigured);
        checked_eq!(
            sel_cap.reason_code(),
            RuntimeCapabilityReasonCode::ConfigurationMissing
        );

        let thread = ThreadIdentity::new(prepared.auth_context().deployment())
            .mint_from_entropy([0x73; 16]);
        let run_res = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    &format!("/api/threads/{}/runs", thread.as_str()),
                    serde_json::to_vec(&json!({
                        "runId": "ab-unmounted-run",
                        "botId": "desktop-assistant",
                        "anchor": { "kind": "direct_bot" },
                        "message": "Should fail before creating run.",
                        "modelSelection": {
                            "schemaVersion": 2,
                            "source": "account_bridge",
                            "connectionId": "01234567-89ab-4def-8123-456789abcdef",
                            "expectedConnectionRevision": 1,
                            "modelId": "account_bridge:01234567-89ab-4def-8123-456789abcdef:fixture-model",
                            "expectedCatalogRevision": 1
                        }
                    }))
                    .map_err(|e| e.to_string())?,
                ),
            )
            .await;
        checked_eq!(run_res.status(), StatusCode::BAD_REQUEST);
        Ok(())
    }
    .await;

    let closed = fixture.finish().await;
    result.expect("v3 absent account_bridge fail-closed checks");
    closed.expect("clean PG sidecar shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Root-owned pinned PG17 bundle; explicit include-ignored only"]
async fn prepared_local_account_bridge_capabilities_unproven_default_and_blocked_by_digest_or_hello()
 {
    let bundle = OwnedBundle::materialize().expect("owned pinned PG bundle");

    // (A) Production default (a2_2_proven = false): reports account_bridge_source_unproven
    //     both with 0 connections and even after real login + fresh catalog refresh, and never
    //     spawns a plugin child during GET /api/me/capabilities.
    Box::pin(async {
        let bridge_root_a = OwnedRoot::new("ab-cap-unproven").expect("bridge root a");
        let pid_file_a = bridge_root_a.0.join("plugin.pids");
        let verified_a = write_verified_fake_bridge(&bridge_root_a.0, "normal", &pid_file_a, None)
            .expect("verified fake bridge a");
        let opener_a = Arc::new(RecordingBrowserOpener::default());
        let fixture_a =
            AbLocalFixture::new(&bundle, "ab-cap-unproven", Some(verified_a), Some(opener_a))
                .await
                .expect("Prepared Local startup default unproven");

        let res_a: Result<(), String> = async {
            let prepared = fixture_a.prepared();
            let protocol = prepared.protocol();
            let adapter = prepared
                .account_bridge_adapter()
                .ok_or("account bridge adapter missing")?;

            // 0 connections -> account_bridge_source_unproven (source gate precedes zero-connection),
            // model_selection_v2 stays configuration_missing (unproven bridge never pollutes v2),
            // and zero subprocesses spawned!
            let caps = read_capabilities(protocol).await?;
            let bridge_cap = cap_entry(&caps, RuntimeCapabilityId::ModelAccountBridge)?;
            checked_eq!(bridge_cap.state(), RuntimeCapabilityState::Unavailable);
            checked_eq!(
                bridge_cap.reason_code(),
                RuntimeCapabilityReasonCode::AccountBridgeSourceUnproven
            );
            let sel_cap = cap_entry(&caps, RuntimeCapabilityId::ModelSelectionV2)?;
            checked_eq!(sel_cap.state(), RuntimeCapabilityState::Unconfigured);
            checked_eq!(
                sel_cap.reason_code(),
                RuntimeCapabilityReasonCode::ConfigurationMissing
            );
            checked!(adapter.supervisor().current_generation().await.is_none());
            checked!(!pid_file_a.exists());

            // Complete real login + catalog refresh -> still unproven under production default.
            let begin_res = protocol
                .handle(
                    "main",
                    json_request(
                        Method::POST,
                        "/api/me/account-bridge-logins",
                        serde_json::to_vec(
                            &json!({ "connector": "openai", "name": "Unproven Acc" }),
                        )
                        .map_err(|e| e.to_string())?,
                    ),
                )
                .await;
            checked_eq!(begin_res.status(), StatusCode::CREATED);
            let attempt: AccountBridgeLoginAttempt =
                serde_json::from_slice(begin_res.body()).map_err(|e| e.to_string())?;
            let poll_res = protocol
                .handle(
                    "main",
                    empty_get(&format!(
                        "/api/me/account-bridge-logins/{}",
                        attempt.attempt_id
                    )),
                )
                .await;
            checked_eq!(poll_res.status(), StatusCode::OK);
            let completed: AccountBridgeLoginAttempt =
                serde_json::from_slice(poll_res.body()).map_err(|e| e.to_string())?;
            let conn = completed.connection.ok_or("missing connection")?;
            let refresh_res = protocol
                .handle(
                    "main",
                    json_request(
                        Method::POST,
                        &format!(
                            "/api/me/account-bridge-connections/{}/model-catalog/refresh",
                            conn.id
                        ),
                        serde_json::to_vec(&json!({ "expectedConnectionRevision": conn.revision }))
                            .map_err(|e| e.to_string())?,
                    ),
                )
                .await;
            checked_eq!(refresh_res.status(), StatusCode::OK);

            let caps_after = read_capabilities(protocol).await?;
            let bridge_after = cap_entry(&caps_after, RuntimeCapabilityId::ModelAccountBridge)?;
            checked_eq!(bridge_after.state(), RuntimeCapabilityState::Unavailable);
            checked_eq!(
                bridge_after.reason_code(),
                RuntimeCapabilityReasonCode::AccountBridgeSourceUnproven
            );
            let sel_after = cap_entry(&caps_after, RuntimeCapabilityId::ModelSelectionV2)?;
            checked_eq!(sel_after.state(), RuntimeCapabilityState::Unconfigured);
            checked_eq!(
                sel_after.reason_code(),
                RuntimeCapabilityReasonCode::ConfigurationMissing
            );
            Ok(())
        }
        .await;
        let closed_a = fixture_a.finish().await;
        res_a.expect("unproven default capability checks");
        closed_a.expect("clean shutdown a");
    })
    .await;

    // (B) Tamper 1 byte on disk before first launch under production default (a2_2_proven = false):
    //     blocked/digest check runs BEFORE !a2_2_proven and without spawning any subprocess!
    Box::pin(async {
        let bridge_root_b = OwnedRoot::new("ab-cap-digest-tamper").expect("bridge root b");
        let pid_file_b = bridge_root_b.0.join("plugin.pids");
        let verified_b = write_verified_fake_bridge(&bridge_root_b.0, "normal", &pid_file_b, None)
            .expect("verified fake bridge b");
        let fixture_b =
            AbLocalFixture::new(&bundle, "ab-cap-digest-tamper", Some(verified_b), None)
                .await
                .expect("Prepared Local startup digest tamper");

        let res_b: Result<(), String> = async {
            let prepared = fixture_b.prepared();
            let protocol = prepared.protocol();
            let bin_path = bridge_root_b
                .0
                .join(ACCOUNT_BRIDGE_ROOT)
                .join("wrok-account-bridge");
            let mut bytes = fs::read(&bin_path).map_err(|e| e.to_string())?;
            bytes.push(b'\n');
            fs::write(&bin_path, &bytes).map_err(|e| e.to_string())?;

            let caps = read_capabilities(protocol).await?;
            let bridge_cap = cap_entry(&caps, RuntimeCapabilityId::ModelAccountBridge)?;
            checked_eq!(bridge_cap.state(), RuntimeCapabilityState::Unconfigured);
            checked_eq!(
                bridge_cap.reason_code(),
                RuntimeCapabilityReasonCode::AccountBridgeSourceBlocked
            );
            checked!(!pid_file_b.exists());
            Ok(())
        }
        .await;
        let closed_b = fixture_b.finish().await;
        res_b.expect("disk digest tamper blocked check");
        closed_b.expect("clean shutdown b");
    })
    .await;

    // (C) Hello pluginVersion mismatch flips hello_state to Blocked -> account_bridge_source_blocked.
    Box::pin(async {
        let bridge_root_c = OwnedRoot::new("ab-cap-hello-bad").expect("bridge root c");
        let pid_file_c = bridge_root_c.0.join("plugin.pids");
        let verified_c =
            write_verified_fake_bridge(&bridge_root_c.0, "hello-mismatch", &pid_file_c, None)
                .expect("verified fake bridge c");
        let opener_c = Arc::new(RecordingBrowserOpener::default());
        let fixture_c = AbLocalFixture::new_with_proven(
            &bundle,
            "ab-cap-hello-bad",
            Some(verified_c),
            Some(opener_c),
            true,
        )
        .await
        .expect("Prepared Local startup hello mismatch");

        let res_c: Result<(), String> = async {
            let prepared = fixture_c.prepared();
            let protocol = prepared.protocol();

            // Before first spawn: healthy disk digest + proven + 0 connections -> unconfigured
            // (proving zero chicken-and-egg deadlock and zero spawn during GET).
            let caps_before = read_capabilities(protocol).await?;
            let bridge_before = cap_entry(&caps_before, RuntimeCapabilityId::ModelAccountBridge)?;
            checked_eq!(bridge_before.state(), RuntimeCapabilityState::Unconfigured);
            checked_eq!(
                bridge_before.reason_code(),
                RuntimeCapabilityReasonCode::ModelKeyMissing
            );
            checked!(!pid_file_c.exists());

            // First real action triggers hello handshake -> version mismatch -> 503 + Blocked.
            let begin_res = protocol
                .handle(
                    "main",
                    json_request(
                        Method::POST,
                        "/api/me/account-bridge-logins",
                        serde_json::to_vec(&json!({ "connector": "openai", "name": "Bad Hello" }))
                            .map_err(|e| e.to_string())?,
                    ),
                )
                .await;
            checked_eq!(begin_res.status(), StatusCode::SERVICE_UNAVAILABLE);

            let caps_after = read_capabilities(protocol).await?;
            let bridge_after = cap_entry(&caps_after, RuntimeCapabilityId::ModelAccountBridge)?;
            checked_eq!(bridge_after.state(), RuntimeCapabilityState::Unconfigured);
            checked_eq!(
                bridge_after.reason_code(),
                RuntimeCapabilityReasonCode::AccountBridgeSourceBlocked
            );
            Ok(())
        }
        .await;
        let closed_c = fixture_c.finish().await;
        res_c.expect("hello mismatch blocked check");
        closed_c.expect("clean shutdown c");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Root-owned pinned PG17 bundle; explicit include-ignored only"]
async fn prepared_local_account_bridge_capabilities_unconfigured_ready_expiry_crash_and_disconnect()
{
    let bundle = OwnedBundle::materialize().expect("owned pinned PG bundle");
    let bridge_root = OwnedRoot::new("ab-cap-ready").expect("bridge root");
    let pid_file = bridge_root.0.join("plugin.pids");
    let crash_marker = bridge_root.0.join("crashed-once.marker");
    let verified = write_verified_fake_bridge(
        &bridge_root.0,
        "crash-first-infer-then-ok",
        &pid_file,
        Some(&crash_marker),
    )
    .expect("verified fake bridge");
    let opener = Arc::new(RecordingBrowserOpener::default());
    let fixture = AbLocalFixture::new_with_proven(
        &bundle,
        "ab-cap-ready",
        Some(verified),
        Some(opener),
        true,
    )
    .await
    .expect("Prepared Local startup proven");

    let res: Result<(), String> = async {
        let prepared = fixture.prepared();
        let protocol = prepared.protocol();

        // 1) 0 connections -> unconfigured + model_key_missing, model_selection_v2 unconfigured,
        //    zero child processes spawned on GET.
        let caps0 = read_capabilities(protocol).await?;
        checked_eq!(
            cap_entry(&caps0, RuntimeCapabilityId::ModelAccountBridge)?.state(),
            RuntimeCapabilityState::Unconfigured
        );
        checked_eq!(
            cap_entry(&caps0, RuntimeCapabilityId::ModelAccountBridge)?.reason_code(),
            RuntimeCapabilityReasonCode::ModelKeyMissing
        );
        checked_eq!(
            cap_entry(&caps0, RuntimeCapabilityId::ModelSelectionV2)?.state(),
            RuntimeCapabilityState::Unconfigured
        );
        checked!(!pid_file.exists());

        // 2) Complete real login with realistic external-browser focus loss (`Focused(false)`)
        //    between `POST /api/me/account-bridge-logins` and `GET /api/me/account-bridge-logins/:id`:
        //    `get_login` performs bounded initial catalog sync inside the sole permit branch
        //    (`spec revision R495`), so BOTH `model_account_bridge` and `model_selection_v2` become
        //    immediately Ready while unfocused, whereas manual `POST /model-catalog/refresh` stays
        //    blocked with 401 `identity_sensitive_write_session_not_fresh` until re-confirmed!
        let begin_res = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    "/api/me/account-bridge-logins",
                    serde_json::to_vec(&json!({ "connector": "openai", "name": "Ready Acc" }))
                        .map_err(|e| e.to_string())?,
                ),
            )
            .await;
        checked_eq!(begin_res.status(), StatusCode::CREATED);
        let attempt: AccountBridgeLoginAttempt =
            serde_json::from_slice(begin_res.body()).map_err(|e| e.to_string())?;

        // Simulate external-browser focus loss removing fresh window confirmation before `get_login`!
        protocol
            .unbind_window("main")
            .map_err(|e| e.to_string())?;
        protocol
            .bind_window("main", prepared.auth_context().clone(), None)
            .map_err(|e| e.to_string())?;

        let poll_res = protocol
            .handle(
                "main",
                empty_get(&format!(
                    "/api/me/account-bridge-logins/{}",
                    attempt.attempt_id
                )),
            )
            .await;
        checked_eq!(poll_res.status(), StatusCode::OK);
        let completed: AccountBridgeLoginAttempt =
            serde_json::from_slice(poll_res.body()).map_err(|e| e.to_string())?;
        let conn_id = completed.connection_id.ok_or("missing connection_id")?;
        let conn_uuid = uuid::Uuid::parse_str(&conn_id).map_err(|e| e.to_string())?;

        let caps_after_login = read_capabilities(protocol).await?;
        checked_eq!(
            cap_entry(&caps_after_login, RuntimeCapabilityId::ModelAccountBridge)?.state(),
            RuntimeCapabilityState::Ready
        );
        checked_eq!(
            cap_entry(&caps_after_login, RuntimeCapabilityId::ModelAccountBridge)?.reason_code(),
            RuntimeCapabilityReasonCode::CurrentChecksAvailable
        );
        checked_eq!(
            cap_entry(&caps_after_login, RuntimeCapabilityId::ModelSelectionV2)?.state(),
            RuntimeCapabilityState::Ready
        );

        // While still unfocused, manual POST /model-catalog/refresh must fail closed with 401.
        let unfocused_refresh = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    &format!("/api/me/account-bridge-connections/{conn_id}/model-catalog/refresh"),
                    serde_json::to_vec(&json!({ "expectedConnectionRevision": 1 }))
                        .map_err(|e| e.to_string())?,
                ),
            )
            .await;
        checked_eq!(unfocused_refresh.status(), StatusCode::UNAUTHORIZED);

        // Restore fresh confirmation for step 3's explicit manual refresh.
        protocol
            .unbind_window("main")
            .map_err(|e| e.to_string())?;
        protocol
            .bind_window(
                "main",
                prepared.auth_context().clone(),
                Some(Duration::from_secs(60)),
            )
            .map_err(|e| e.to_string())?;

        // 3) Manual catalog refresh remains idempotent and keeps both capabilities Ready.
        let refresh_res = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    &format!("/api/me/account-bridge-connections/{conn_id}/model-catalog/refresh"),
                    serde_json::to_vec(&json!({ "expectedConnectionRevision": 1 }))
                        .map_err(|e| e.to_string())?,
                ),
            )
            .await;
        checked_eq!(refresh_res.status(), StatusCode::OK);
        let _: AccountBridgeModelCatalogRefresh =
            serde_json::from_slice(refresh_res.body()).map_err(|e| e.to_string())?;
        let catalog_res = protocol
            .handle("main", empty_get("/api/me/account-bridge-model-catalog"))
            .await;
        checked_eq!(catalog_res.status(), StatusCode::OK);
        let page: AccountBridgeModelCatalogPage =
            serde_json::from_slice(catalog_res.body()).map_err(|e| e.to_string())?;
        let first_model = page.models.first().ok_or("empty bridge catalog")?;

        let caps_ready = read_capabilities(protocol).await?;
        checked_eq!(
            cap_entry(&caps_ready, RuntimeCapabilityId::ModelAccountBridge)?.state(),
            RuntimeCapabilityState::Ready
        );
        checked_eq!(
            cap_entry(&caps_ready, RuntimeCapabilityId::ModelAccountBridge)?.reason_code(),
            RuntimeCapabilityReasonCode::CurrentChecksAvailable
        );
        checked_eq!(
            cap_entry(&caps_ready, RuntimeCapabilityId::ModelSelectionV2)?.state(),
            RuntimeCapabilityState::Ready
        );
        checked_eq!(
            cap_entry(&caps_ready, RuntimeCapabilityId::ModelSelectionV2)?.reason_code(),
            RuntimeCapabilityReasonCode::CurrentChecksAvailable
        );

        // 4) Runtime subprocess crash during infer MUST NOT poison hello_state to Blocked.
        let thread = ThreadIdentity::new(prepared.auth_context().deployment())
            .mint_from_entropy([0x79; 16]);
        let run_res = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    &format!("/api/threads/{}/runs", thread.as_str()),
                    serde_json::to_vec(&json!({
                        "runId": "ab-cap-crash-run",
                        "botId": "desktop-assistant",
                        "anchor": { "kind": "direct_bot" },
                        "message": "Trigger gen-1 runtime crash.",
                        "modelSelection": {
                            "schemaVersion": 2,
                            "source": "account_bridge",
                            "connectionId": conn_id,
                            "expectedConnectionRevision": 1,
                            "modelId": first_model.model_id,
                            "expectedCatalogRevision": first_model.catalog_revision
                        }
                    }))
                    .map_err(|e| e.to_string())?,
                ),
            )
            .await;
        checked_eq!(run_res.status(), StatusCode::CREATED);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let client = prepared.pool().get().await.map_err(|e| e.to_string())?;
            let status: String = client
                .query_one(
                    "SELECT status FROM public.runs WHERE run_id = 'ab-cap-crash-run'",
                    &[],
                )
                .await
                .map_err(|e| e.to_string())?
                .get(0);
            if status != "running" {
                checked_eq!(status, "reconciliation_required");
                break;
            }
            require(
                tokio::time::Instant::now() < deadline,
                "crash run did not finish",
            )?;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let caps_after_crash = read_capabilities(protocol).await?;
        checked_eq!(
            cap_entry(&caps_after_crash, RuntimeCapabilityId::ModelAccountBridge)?.state(),
            RuntimeCapabilityState::Ready
        );

        // 5) Stale catalog (> 24h) -> provider_unproven while active catalog keeps v2 Ready;
        //    re-refreshing (on gen-2 respawn) returns model_account_bridge to Ready!
        {
            let client = prepared.pool().get().await.map_err(|e| e.to_string())?;
            client
                .execute(
                    "UPDATE public.account_bridge_model_catalogs \
                     SET refreshed_at = statement_timestamp() - interval '25 hours' \
                     WHERE connection_id = $1",
                    &[&conn_uuid],
                )
                .await
                .map_err(|e| e.to_string())?;
        }
        let caps_stale = read_capabilities(protocol).await?;
        checked_eq!(
            cap_entry(&caps_stale, RuntimeCapabilityId::ModelAccountBridge)?.state(),
            RuntimeCapabilityState::Unavailable
        );
        checked_eq!(
            cap_entry(&caps_stale, RuntimeCapabilityId::ModelAccountBridge)?.reason_code(),
            RuntimeCapabilityReasonCode::ProviderUnproven
        );
        checked_eq!(
            cap_entry(&caps_stale, RuntimeCapabilityId::ModelSelectionV2)?.state(),
            RuntimeCapabilityState::Ready
        );
        let refresh2 = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    &format!("/api/me/account-bridge-connections/{conn_id}/model-catalog/refresh"),
                    serde_json::to_vec(&json!({ "expectedConnectionRevision": 1 }))
                        .map_err(|e| e.to_string())?,
                ),
            )
            .await;
        checked_eq!(refresh2.status(), StatusCode::OK);
        let caps_fresh2 = read_capabilities(protocol).await?;
        checked_eq!(
            cap_entry(&caps_fresh2, RuntimeCapabilityId::ModelAccountBridge)?.state(),
            RuntimeCapabilityState::Ready
        );

        // 6) Mismatched auth_generation (restore axis) -> provider_expired & v2 unconfigured.
        {
            let client = prepared.pool().get().await.map_err(|e| e.to_string())?;
            client
                .execute(
                    "UPDATE public.account_bridge_connections \
                     SET auth_generation = auth_generation + 1 \
                     WHERE id = $1",
                    &[&conn_uuid],
                )
                .await
                .map_err(|e| e.to_string())?;
        }
        let caps_lagged = read_capabilities(protocol).await?;
        checked_eq!(
            cap_entry(&caps_lagged, RuntimeCapabilityId::ModelAccountBridge)?.state(),
            RuntimeCapabilityState::Unavailable
        );
        checked_eq!(
            cap_entry(&caps_lagged, RuntimeCapabilityId::ModelAccountBridge)?.reason_code(),
            RuntimeCapabilityReasonCode::ProviderExpired
        );
        checked_eq!(
            cap_entry(&caps_lagged, RuntimeCapabilityId::ModelSelectionV2)?.state(),
            RuntimeCapabilityState::Unconfigured
        );
        {
            let client = prepared.pool().get().await.map_err(|e| e.to_string())?;
            client
                .execute(
                    "UPDATE public.account_bridge_connections \
                     SET auth_generation = auth_generation - 1 \
                     WHERE id = $1",
                    &[&conn_uuid],
                )
                .await
                .map_err(|e| e.to_string())?;
        }

        // 7) rotation_pending < 60s -> provider_unproven; > 60s -> provider_expired;
        //    auth_required -> provider_expired.
        let op_id = uuid::Uuid::now_v7();
        let saved_secret_id: uuid::Uuid;
        {
            let client = prepared.pool().get().await.map_err(|e| e.to_string())?;
            let row = client
                .query_one(
                    "SELECT deployment_id, tenant_id, owner_user_id, revision, \
                            credential_generation, auth_generation, current_secret_id \
                     FROM public.account_bridge_connections WHERE id = $1",
                    &[&conn_uuid],
                )
                .await
                .map_err(|e| e.to_string())?;
            let dep: String = row.get(0);
            let ten: String = row.get(1);
            let owner: String = row.get(2);
            let rev: i64 = row.get(3);
            let cred_gen: i64 = row.get(4);
            let auth_gen: i64 = row.get(5);
            saved_secret_id = row.get(6);
            client
                .execute(
                    "INSERT INTO public.account_bridge_operations \
                     (id, connection_id, deployment_id, tenant_id, owner_user_id, \
                      expected_revision, auth_generation, from_generation, to_generation, \
                      state, candidate_secret_id, token_admitted_at, \
                      created_at, updated_at, completed_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'pending', NULL, NULL, \
                             statement_timestamp(), statement_timestamp(), NULL)",
                    &[
                        &op_id,
                        &conn_uuid,
                        &dep,
                        &ten,
                        &owner,
                        &rev,
                        &auth_gen,
                        &cred_gen,
                        &(cred_gen + 1),
                    ],
                )
                .await
                .map_err(|e| e.to_string())?;
            client
                .execute(
                    "UPDATE public.account_bridge_connections \
                     SET state = 'rotation_pending', pending_operation_id = $1 \
                     WHERE id = $2",
                    &[&op_id, &conn_uuid],
                )
                .await
                .map_err(|e| e.to_string())?;
        }
        let caps_rot_fresh = read_capabilities(protocol).await?;
        checked_eq!(
            cap_entry(&caps_rot_fresh, RuntimeCapabilityId::ModelAccountBridge)?.state(),
            RuntimeCapabilityState::Unavailable
        );
        checked_eq!(
            cap_entry(&caps_rot_fresh, RuntimeCapabilityId::ModelAccountBridge)?.reason_code(),
            RuntimeCapabilityReasonCode::ProviderUnproven
        );
        {
            let client = prepared.pool().get().await.map_err(|e| e.to_string())?;
            client
                .execute(
                    "UPDATE public.account_bridge_operations \
                     SET created_at = statement_timestamp() - interval '90 seconds' \
                     WHERE id = $1",
                    &[&op_id],
                )
                .await
                .map_err(|e| e.to_string())?;
        }
        let caps_rot_expired = read_capabilities(protocol).await?;
        checked_eq!(
            cap_entry(&caps_rot_expired, RuntimeCapabilityId::ModelAccountBridge)?.state(),
            RuntimeCapabilityState::Unavailable
        );
        checked_eq!(
            cap_entry(&caps_rot_expired, RuntimeCapabilityId::ModelAccountBridge)?.reason_code(),
            RuntimeCapabilityReasonCode::ProviderExpired
        );
        // Check auth_required -> provider_expired & v2 unconfigured, then restore ready before disconnect.
        {
            let client = prepared.pool().get().await.map_err(|e| e.to_string())?;
            client
                .execute(
                    "UPDATE public.account_bridge_connections \
                     SET state = 'auth_required', current_secret_id = NULL, pending_operation_id = NULL \
                     WHERE id = $1",
                    &[&conn_uuid],
                )
                .await
                .map_err(|e| e.to_string())?;
            client
                .execute(
                    "UPDATE public.account_bridge_operations \
                     SET state = 'cleared', completed_at = statement_timestamp() \
                     WHERE id = $1",
                    &[&op_id],
                )
                .await
                .map_err(|e| e.to_string())?;
        }
        let caps_auth_req = read_capabilities(protocol).await?;
        checked_eq!(
            cap_entry(&caps_auth_req, RuntimeCapabilityId::ModelAccountBridge)?.state(),
            RuntimeCapabilityState::Unavailable
        );
        checked_eq!(
            cap_entry(&caps_auth_req, RuntimeCapabilityId::ModelAccountBridge)?.reason_code(),
            RuntimeCapabilityReasonCode::ProviderExpired
        );
        checked_eq!(
            cap_entry(&caps_auth_req, RuntimeCapabilityId::ModelSelectionV2)?.state(),
            RuntimeCapabilityState::Unconfigured
        );
        {
            let client = prepared.pool().get().await.map_err(|e| e.to_string())?;
            client
                .execute(
                    "UPDATE public.account_bridge_connections \
                     SET state = 'ready', current_secret_id = $1 \
                     WHERE id = $2",
                    &[&saved_secret_id, &conn_uuid],
                )
                .await
                .map_err(|e| e.to_string())?;
        }

        // 8) Local disconnect (state = 'missing') -> back to unconfigured + model_key_missing.
        let disc_res = protocol
            .handle(
                "main",
                json_request(
                    Method::DELETE,
                    &format!("/api/me/account-bridge-connections/{conn_id}"),
                    serde_json::to_vec(&json!({ "expectedConnectionRevision": 1 }))
                        .map_err(|e| e.to_string())?,
                ),
            )
            .await;
        checked_eq!(disc_res.status(), StatusCode::OK);
        let caps_disc = read_capabilities(protocol).await?;
        checked_eq!(
            cap_entry(&caps_disc, RuntimeCapabilityId::ModelAccountBridge)?.state(),
            RuntimeCapabilityState::Unconfigured
        );
        checked_eq!(
            cap_entry(&caps_disc, RuntimeCapabilityId::ModelAccountBridge)?.reason_code(),
            RuntimeCapabilityReasonCode::ModelKeyMissing
        );
        checked_eq!(
            cap_entry(&caps_disc, RuntimeCapabilityId::ModelSelectionV2)?.state(),
            RuntimeCapabilityState::Unconfigured
        );
        Ok(())
    }
    .await;

    let closed = fixture.finish().await;
    res.expect("unconfigured/ready/expiry/crash/disconnect capability checks");
    closed.expect("clean shutdown");
    for pid in read_recorded_pids(&pid_file).expect("recorded PIDs") {
        assert!(!pid_is_alive(pid), "plugin PID {pid} leaked after shutdown");
    }
}

#[tokio::test]
async fn r495_desktop_focus_loss_after_begin_login_completes_initial_sync_while_blocking_post_refresh()
 {
    use openmybot_application::account_bridge::{
        AccountBridgeAttemptPermit, AccountBridgeAuthority, AccountBridgeAuthorityPortError,
        AccountBridgeCatalogItemInput, AccountBridgeCatalogRefreshRecord, AccountBridgeCatalogRow,
        AccountBridgeConnectionRecord, AccountBridgeCoordinator, AccountBridgeDisconnectRecord,
        AccountBridgeFetchedModel, AccountBridgeLoginAttemptRecord, AccountBridgeLoginCompletion,
        AccountBridgePlugin, AccountBridgePluginChallenge, AccountBridgePluginPoll,
        AccountBridgePluginRefreshed, AccountBridgeReadyCredentials, AccountBridgeRefreshStart,
    };
    use openmybot_contracts::auth::{AuthContext, AuthContextBuilder, AuthGeneration, Role};
    use openmybot_contracts::command::ChannelSummary;
    use openmybot_contracts::ids::{ActorId, DeploymentId, TenantId};
    use openmybot_contracts::model_connections::ModelConnectionSource;
    use std::sync::Mutex;
    use time::OffsetDateTime;

    struct EmptyChannels;

    #[async_trait]
    impl openmybot_application::ports::ChannelReader for EmptyChannels {
        async fn list_visible_channels(
            &self,
            _: &ActorId,
            _: u32,
            _: Option<openmybot_application::cursor::ChannelCursor>,
        ) -> Result<Vec<ChannelSummary>, openmybot_application::ports::PortError> {
            panic!("focus-loss test must not reach channel port")
        }
    }

    struct MemAuthority {
        attempts: Mutex<BTreeMap<uuid::Uuid, AccountBridgeLoginAttemptRecord>>,
        connections: Mutex<BTreeMap<uuid::Uuid, AccountBridgeConnectionRecord>>,
        catalog: Mutex<Vec<AccountBridgeCatalogRow>>,
    }

    #[async_trait]
    impl AccountBridgeAuthority for MemAuthority {
        async fn begin_login_attempt(
            &self,
            _auth: &AuthContext,
            connector: AccountBridgeConnector,
            target_connection_id: Option<uuid::Uuid>,
        ) -> Result<AccountBridgeAttemptPermit, AccountBridgeAuthorityPortError> {
            let now = OffsetDateTime::now_utc();
            let expires_at = now + time::Duration::minutes(10);
            let id = uuid::Uuid::now_v7();
            let rec = AccountBridgeLoginAttemptRecord {
                id,
                connector,
                connection_id: target_connection_id,
                state: AccountBridgeLoginAttemptState::Pending,
                created_at: now,
                expires_at,
                completed_at: None,
            };
            self.attempts.lock().unwrap().insert(id, rec);
            Ok(AccountBridgeAttemptPermit::new(
                id,
                connector,
                target_connection_id,
                now,
                expires_at,
                (),
            ))
        }
        async fn get_login_attempt(
            &self,
            _auth: &AuthContext,
            attempt_id: uuid::Uuid,
        ) -> Result<AccountBridgeLoginAttemptRecord, AccountBridgeAuthorityPortError> {
            self.attempts
                .lock()
                .unwrap()
                .get(&attempt_id)
                .cloned()
                .ok_or(AccountBridgeAuthorityPortError::NotVisible)
        }
        async fn cancel_login_attempt(
            &self,
            _auth: &AuthContext,
            _attempt_id: uuid::Uuid,
        ) -> Result<(), AccountBridgeAuthorityPortError> {
            Ok(())
        }
        async fn fail_login_attempt(
            &self,
            _auth: &AuthContext,
            attempt_id: uuid::Uuid,
        ) -> Result<(), AccountBridgeAuthorityPortError> {
            if let Some(a) = self.attempts.lock().unwrap().get_mut(&attempt_id) {
                a.state = AccountBridgeLoginAttemptState::Failed;
            }
            Ok(())
        }
        async fn expire_login_attempt(
            &self,
            _auth: &AuthContext,
            _attempt_id: uuid::Uuid,
        ) -> Result<bool, AccountBridgeAuthorityPortError> {
            Ok(false)
        }
        async fn complete_login_attempt(
            &self,
            _auth: &AuthContext,
            permit: AccountBridgeAttemptPermit,
            completion: AccountBridgeLoginCompletion<'_>,
        ) -> Result<AccountBridgeConnectionRecord, AccountBridgeAuthorityPortError> {
            let now = OffsetDateTime::now_utc();
            let cid = permit
                .target_connection_id()
                .unwrap_or_else(uuid::Uuid::now_v7);
            if let Some(a) = self.attempts.lock().unwrap().get_mut(&permit.attempt_id()) {
                a.state = AccountBridgeLoginAttemptState::Completed;
                a.connection_id = Some(cid);
                a.completed_at = Some(now);
            }
            let conn = AccountBridgeConnectionRecord {
                id: cid,
                name: completion.connection_name.to_owned(),
                connector: permit.connector(),
                account_id: completion.account_id.to_owned(),
                enabled: true,
                revision: 1,
                credential_generation: 1,
                state: AccountBridgeConnectionState::Ready,
                created_at: now,
                updated_at: now,
            };
            self.connections.lock().unwrap().insert(cid, conn.clone());
            Ok(conn)
        }
        async fn list_connections(
            &self,
            _auth: &AuthContext,
        ) -> Result<Vec<AccountBridgeConnectionRecord>, AccountBridgeAuthorityPortError> {
            Ok(self.connections.lock().unwrap().values().cloned().collect())
        }
        async fn get_connection(
            &self,
            _auth: &AuthContext,
            connection_id: uuid::Uuid,
        ) -> Result<AccountBridgeConnectionRecord, AccountBridgeAuthorityPortError> {
            self.connections
                .lock()
                .unwrap()
                .get(&connection_id)
                .cloned()
                .ok_or(AccountBridgeAuthorityPortError::NotVisible)
        }
        async fn disconnect_local(
            &self,
            _auth: &AuthContext,
            _connection_id: uuid::Uuid,
            _expected_revision: i64,
        ) -> Result<AccountBridgeDisconnectRecord, AccountBridgeAuthorityPortError> {
            Err(AccountBridgeAuthorityPortError::Unavailable)
        }
        async fn load_ready_credentials(
            &self,
            _auth: &AuthContext,
            connection_id: uuid::Uuid,
            _expected_revision: Option<i64>,
        ) -> Result<AccountBridgeReadyCredentials, AccountBridgeAuthorityPortError> {
            let connection = self
                .connections
                .lock()
                .unwrap()
                .get(&connection_id)
                .cloned()
                .ok_or(AccountBridgeAuthorityPortError::NotVisible)?;
            Ok(AccountBridgeReadyCredentials {
                connection,
                token_set: SecretBytes::new(br#"{"access":"tok"}"#.to_vec()),
                expires_at: 4_102_444_800,
            })
        }
        async fn begin_refresh(
            &self,
            _auth: &AuthContext,
            _connection_id: uuid::Uuid,
            _expected_revision: i64,
        ) -> Result<AccountBridgeRefreshStart, AccountBridgeAuthorityPortError> {
            Err(AccountBridgeAuthorityPortError::Unavailable)
        }
        async fn refresh_model_catalog(
            &self,
            _auth: &AuthContext,
            connection_id: uuid::Uuid,
            expected_revision: i64,
            expected_credential_generation: Option<i64>,
            items: &[AccountBridgeCatalogItemInput],
        ) -> Result<AccountBridgeCatalogRefreshRecord, AccountBridgeAuthorityPortError> {
            let now = OffsetDateTime::now_utc();
            let conn = self
                .connections
                .lock()
                .unwrap()
                .get(&connection_id)
                .cloned()
                .ok_or(AccountBridgeAuthorityPortError::NotVisible)?;
            if conn.revision != expected_revision
                || expected_credential_generation
                    .is_some_and(|expected_gen| conn.credential_generation != expected_gen)
            {
                return Err(AccountBridgeAuthorityPortError::Conflict);
            }
            *self.catalog.lock().unwrap() = items
                .iter()
                .map(|item| AccountBridgeCatalogRow {
                    model_id: format!("account_bridge:{connection_id}:{}", item.model),
                    connection_id,
                    connection_revision: expected_revision,
                    connector: conn.connector,
                    model: item.model.clone(),
                    name: item.name.clone(),
                    catalog_revision: 1,
                    retired: false,
                    enabled: true,
                    refreshed_at: now,
                })
                .collect();
            Ok(AccountBridgeCatalogRefreshRecord {
                connection_revision: expected_revision,
                active_count: items.len(),
                retired_count: 0,
                refreshed_at: now,
            })
        }
        async fn list_model_catalog(
            &self,
            _auth: &AuthContext,
            _connection_id: Option<uuid::Uuid>,
            _include_retired: bool,
            _after_model_id: Option<&str>,
            limit: u32,
        ) -> Result<Vec<AccountBridgeCatalogRow>, AccountBridgeAuthorityPortError> {
            Ok(self
                .catalog
                .lock()
                .unwrap()
                .iter()
                .take(limit as usize)
                .cloned()
                .collect())
        }
    }

    struct MemPlugin;
    #[async_trait]
    impl AccountBridgePlugin for MemPlugin {
        async fn login_start(
            &self,
            _attempt_id: uuid::Uuid,
            _connector: AccountBridgeConnector,
        ) -> Result<AccountBridgePluginChallenge, AccountBridgePluginError> {
            Ok(AccountBridgePluginChallenge::Browser {
                authorization_url: "https://auth.openai.com/oauth/authorize?state=s1".to_owned(),
            })
        }
        async fn login_poll(
            &self,
            _attempt_id: uuid::Uuid,
        ) -> Result<AccountBridgePluginPoll, AccountBridgePluginError> {
            Ok(AccountBridgePluginPoll::Completed {
                account_id: "acct-focus-loss".to_owned(),
                token_set: SecretBytes::new(br#"{"access":"tok-focus"}"#.to_vec()),
                expires_at: 4_102_444_800,
            })
        }
        async fn login_cancel(
            &self,
            _attempt_id: uuid::Uuid,
        ) -> Result<(), AccountBridgePluginError> {
            Ok(())
        }
        async fn refresh(
            &self,
            _connection_id: uuid::Uuid,
            _connector: AccountBridgeConnector,
            _credential_generation: u64,
            _current_token_set: &SecretBytes,
        ) -> Result<AccountBridgePluginRefreshed, AccountBridgePluginError> {
            Err(AccountBridgePluginError::Unavailable)
        }
        async fn fetch_models(
            &self,
            _connection_id: uuid::Uuid,
            _connector: AccountBridgeConnector,
            _credential_generation: u64,
            _token_set: &SecretBytes,
        ) -> Result<Vec<AccountBridgeFetchedModel>, AccountBridgePluginError> {
            Ok(vec![AccountBridgeFetchedModel {
                id: "gpt-5-focus".to_owned(),
                display_name: "GPT-5 Focus".to_owned(),
            }])
        }
        async fn fetch_usage(
            &self,
            _connection_id: uuid::Uuid,
            _connector: AccountBridgeConnector,
            _credential_generation: u64,
            _token_set: &SecretBytes,
        ) -> Result<serde_json::Map<String, serde_json::Value>, AccountBridgePluginError> {
            Ok(serde_json::Map::new())
        }
        async fn revoke(
            &self,
            _connection_id: uuid::Uuid,
            _connector: AccountBridgeConnector,
            _token_set: &SecretBytes,
        ) -> AccountBridgeRemoteRevocation {
            AccountBridgeRemoteRevocation::NotSupported
        }
    }

    let authority = Arc::new(MemAuthority {
        attempts: Mutex::new(BTreeMap::new()),
        connections: Mutex::new(BTreeMap::new()),
        catalog: Mutex::new(Vec::new()),
    });
    let coord = Arc::new(AccountBridgeCoordinator::new(
        authority,
        Arc::new(MemPlugin),
        Arc::new(RecordingBrowserOpener::default()),
    ));
    let app: Arc<dyn openmybot_application::service::ApplicationService> = Arc::new(
        openmybot_application::OpenMyBotApplication::new(EmptyChannels).with_account_bridge(coord),
    );
    let assets_root = OwnedRoot::new("ab-focus-loss-assets").expect("assets root");
    fs::write(
        assets_root.0.join("index.html"),
        "<!doctype html><html lang=\"en\"><head><script type=\"module\" src=\"/openmybot-bootstrap.mjs\"></script></head><body></body></html>",
    )
    .unwrap();
    fs::write(assets_root.0.join("openmybot-bootstrap.mjs"), "export {};").unwrap();
    use crate::local_confirmation::{
        ConfirmationAttempt, NativeCompletionToken, NativeDisposition, NativeOutcome,
    };
    use crate::local_confirmation_authority::LocalConfirmationAuthority;
    use crate::local_confirmation_host::{LocalConfirmationDispatcher, LocalConfirmationHost};
    use crate::local_confirmation_service::{
        FinishLocalConfirmation, LocalConfirmationNative, LocalConfirmationService,
        PrepareLocalConfirmation, sample_now,
    };
    use openmybot_contracts::desktop::local_confirmation::{
        LOCAL_CONFIRMATION_PATH, LocalConfirmationOutcome, LocalConfirmationReceipt,
    };
    use openmybot_contracts::ui::UiLocale;
    use std::sync::Weak;
    use tokio::sync::oneshot;

    struct InstantAuthority;
    #[async_trait]
    impl LocalConfirmationAuthority for InstantAuthority {
        async fn verify_current(&self, expected: &AuthContext) -> Result<AuthContext, AppError> {
            Ok(expected.clone())
        }
    }

    struct InstantNative;
    impl LocalConfirmationNative for InstantNative {
        fn is_available(&self) -> bool {
            true
        }
        fn start(
            &self,
            _: UiLocale,
            completion: NativeCompletionToken,
        ) -> Result<oneshot::Receiver<NativeDisposition>, AppError> {
            let (tx, rx) = oneshot::channel();
            let disp = completion
                .record_outcome(NativeOutcome::Succeeded { at: sample_now() }, sample_now())
                .unwrap();
            let _ = tx.send(disp);
            completion.native_stopped();
            Ok(rx)
        }
        fn stop(&self) {}
    }

    struct InlineDispatcher(Weak<DesktopTauriProtocol>);
    #[async_trait]
    impl LocalConfirmationDispatcher for InlineDispatcher {
        fn cleanup_on_main_thread(&self) -> Result<(), AppError> {
            Ok(())
        }
        fn is_native_stopped(&self) -> bool {
            true
        }
        async fn prepare(
            &self,
            label: &str,
            binding_id: u64,
            job: PrepareLocalConfirmation,
        ) -> Result<ConfirmationAttempt, AppError> {
            self.0
                .upgrade()
                .ok_or(AppError::Unauthenticated)?
                .prepare_local_confirmation(label, binding_id, job)
        }
        async fn finish(
            &self,
            label: &str,
            binding_id: u64,
            job: FinishLocalConfirmation,
        ) -> Result<LocalConfirmationReceipt, AppError> {
            self.0
                .upgrade()
                .ok_or(AppError::Unauthenticated)?
                .finish_local_confirmation(label, binding_id, job)
        }
    }

    let protocol = Arc::new(
        DesktopTauriProtocol::open(
            &assets_root.0,
            Arc::new(crate::InProcessTransport::new(app)),
        )
        .unwrap(),
    );
    let local_service = Arc::new(
        LocalConfirmationService::new(
            "focus-loss-test-install",
            Arc::new(InstantAuthority),
            Some(Arc::new(InstantNative)),
        )
        .unwrap(),
    );
    protocol
        .install_local_confirmation(LocalConfirmationHost {
            service: local_service,
            dispatcher: Arc::new(InlineDispatcher(Arc::downgrade(&protocol))),
        })
        .unwrap();

    let owner_auth = AuthContextBuilder::from_verified_session(
        DeploymentId::new("desktop-dep"),
        TenantId::new("desktop-ten"),
        ActorId::new("owner"),
        AuthGeneration::new(0),
        true,
    )
    .with_roles([Role::Admin])
    .build();
    protocol.bind_window("main", owner_auth, None).unwrap();

    // 0) Confirm local presence -> fresh LocalConfirmationBinding grant.
    let confirm_res = protocol
        .handle(
            "main",
            Request::builder()
                .method(Method::POST)
                .uri(LOCAL_CONFIRMATION_PATH)
                .body(Vec::new())
                .unwrap(),
        )
        .await;
    assert_eq!(confirm_res.status(), StatusCode::OK);
    let receipt: LocalConfirmationReceipt = serde_json::from_slice(confirm_res.body()).unwrap();
    assert_eq!(receipt.outcome, LocalConfirmationOutcome::Confirmed);

    // 1) Begin login while focused/fresh -> 201 Created.
    let begin_res = protocol
        .handle(
            "main",
            json_request(
                Method::POST,
                "/api/me/account-bridge-logins",
                serde_json::to_vec(&json!({ "connector": "openai", "name": "Focus Test" }))
                    .unwrap(),
            ),
        )
        .await;
    assert_eq!(begin_res.status(), StatusCode::CREATED);
    let attempt: AccountBridgeLoginAttempt = serde_json::from_slice(begin_res.body()).unwrap();

    // 2) Simulate system browser stealing window focus (`Focused(false)`) -> revokes local grant!
    let lifecycle =
        crate::tauri_lifecycle::DesktopWindowLifecycle::new("openmybot", protocol.clone()).unwrap();
    lifecycle
        .handle_window_event("main", &tauri::WindowEvent::Focused(false))
        .unwrap();

    // 3) GET login poll succeeds WITHOUT freshness and populates initial catalog directly!
    let poll_res = protocol
        .handle(
            "main",
            empty_get(&format!(
                "/api/me/account-bridge-logins/{}",
                attempt.attempt_id
            )),
        )
        .await;
    assert_eq!(poll_res.status(), StatusCode::OK);
    let completed: AccountBridgeLoginAttempt = serde_json::from_slice(poll_res.body()).unwrap();
    assert_eq!(completed.state, AccountBridgeLoginAttemptState::Completed);
    let conn_id = completed.connection_id.expect("connection_id");

    // 4) GET model catalog immediately exposes the synced model while STILL unfocused!
    let catalog_res = protocol
        .handle("main", empty_get("/api/me/account-bridge-model-catalog"))
        .await;
    assert_eq!(catalog_res.status(), StatusCode::OK);
    let page: AccountBridgeModelCatalogPage = serde_json::from_slice(catalog_res.body()).unwrap();
    assert_eq!(page.models.len(), 1);
    assert_eq!(page.models[0].source, ModelConnectionSource::AccountBridge);
    assert_eq!(page.models[0].model, "gpt-5-focus");

    // 5) Manual POST /model-catalog/refresh remains blocked with 401 while unfocused!
    let blocked_refresh = protocol
        .handle(
            "main",
            json_request(
                Method::POST,
                &format!("/api/me/account-bridge-connections/{conn_id}/model-catalog/refresh"),
                serde_json::to_vec(&json!({ "expectedConnectionRevision": 1 })).unwrap(),
            ),
        )
        .await;
    assert_eq!(blocked_refresh.status(), StatusCode::UNAUTHORIZED);
    let err_body: Value = serde_json::from_slice(blocked_refresh.body()).unwrap();
    assert_eq!(
        err_body["code"],
        "identity_sensitive_write_session_not_fresh"
    );

    // 6) Re-confirming local presence re-enables manual POST /model-catalog/refresh.
    let reconfirm = protocol
        .handle(
            "main",
            Request::builder()
                .method(Method::POST)
                .uri(LOCAL_CONFIRMATION_PATH)
                .body(Vec::new())
                .unwrap(),
        )
        .await;
    assert_eq!(reconfirm.status(), StatusCode::OK);
    let ok_refresh = protocol
        .handle(
            "main",
            json_request(
                Method::POST,
                &format!("/api/me/account-bridge-connections/{conn_id}/model-catalog/refresh"),
                serde_json::to_vec(&json!({ "expectedConnectionRevision": 1 })).unwrap(),
            ),
        )
        .await;
    assert_eq!(ok_refresh.status(), StatusCode::OK);
}
