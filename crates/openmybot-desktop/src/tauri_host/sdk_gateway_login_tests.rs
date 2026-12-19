//! Genuine Prepared Local SDK Gateway login, re-authorization, disconnect, `needsLogin`,
//! `truncated`, unknown-commit restart, and zero-leakage acceptance tests (`spec revision R490`).
#![cfg(all(feature = "desktop-local-runtime", target_os = "macos"))]

use super::*;
use crate::desktop_vault::ReviewedDesktopVaultKeyStoreService;
use crate::os_secret_store::{OsSecretStore, OsSecretStoreError};
use crate::postgres_sidecar::{
    POSTGRES_SOURCE_SHA256, POSTGRES_VERSION, PostgresBundleDigest,
    ReviewedPostgresKeyStoreService, ReviewedPostgresSigningIdentity, VerifiedPostgresBundle,
};
use crate::sdk_gateway_login::validate_sdk_gateway_authorization_url;
use crate::tauri_background::{
    DesktopLocalApplicationInput, DesktopLocalReleaseInput, DesktopLocalRuntimeConfig,
    PreparedDesktopLocalRuntime, prepare_desktop_local_runtime,
};
use crate::{DesktopAgentBudgets, DesktopOpenAiProviderInput};
use async_trait::async_trait;
use openmybot_application::AgentContextSource as _;
use openmybot_application::provider::{ProviderAdapter as _, ProviderEvent};
use openmybot_application::run_runtime::RunExecutionLease;
use openmybot_application::tenant::package::{
    LoadedTenantPackage, TenantPackageFiles, validate_tenant_package,
};
use openmybot_contracts::auth::{AuthContextBuilder, AuthGeneration, Role};
use openmybot_contracts::ids::thread::ThreadIdentity;
use openmybot_contracts::ids::{BotId, RunId, ThreadId};
use openmybot_contracts::request_binding::{
    GatewayAuthorizationCallbackUrlReceiver, HostRequestBindingError,
};
use openmybot_domain::thread::FencingToken;
use openmybot_domain::vault::SecretBytes;
use openmybot_infra::auth::single_user::desktop_local::CurrentOsUserAppDataRoot;
use openmybot_infra::net::safe_http::{
    CidrAllowlist, DnsResolver, DnsUnavailable, EgressPolicy, SafeDialer,
};
use openmybot_infra::provider::context::PostgresAgentContextSource;
use openmybot_infra::provider::sdk_gateway::PostgresSdkGatewayProvider;
use openmybot_infra::recovery_control::RecoveryReadGate;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::io::{BufRead as _, Read as _, Write as _};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

struct LogCaptureSubscriber {
    sink: Arc<Mutex<String>>,
    next_id: std::sync::atomic::AtomicU64,
}

struct LogFieldVisitor<'a>(&'a mut String);
impl tracing::field::Visit for LogFieldVisitor<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        let _ = std::fmt::Write::write_fmt(self.0, format_args!(" {}={:?}", field.name(), value));
    }
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        let _ = std::fmt::Write::write_fmt(self.0, format_args!(" {}={}", field.name(), value));
    }
}

impl tracing::Subscriber for LogCaptureSubscriber {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        let mut line = format!("SPAN {}", span.metadata().name());
        span.record(&mut LogFieldVisitor(&mut line));
        line.push('\n');
        self.sink.lock().unwrap().push_str(&line);
        let id = self
            .next_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .max(1);
        tracing::span::Id::from_u64(id)
    }
    fn record(&self, _span: &tracing::span::Id, values: &tracing::span::Record<'_>) {
        let mut line = String::from("RECORD");
        values.record(&mut LogFieldVisitor(&mut line));
        line.push('\n');
        self.sink.lock().unwrap().push_str(&line);
    }
    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut line = format!(
            "EVENT {}:{}",
            event.metadata().target(),
            event.metadata().name()
        );
        event.record(&mut LogFieldVisitor(&mut line));
        line.push('\n');
        self.sink.lock().unwrap().push_str(&line);
    }
    fn enter(&self, _span: &tracing::span::Id) {}
    fn exit(&self, _span: &tracing::span::Id) {}
}

fn captured_log_sink() -> Arc<Mutex<String>> {
    static SINK: OnceLock<Arc<Mutex<String>>> = OnceLock::new();
    Arc::clone(SINK.get_or_init(|| {
        let sink = Arc::new(Mutex::new(String::new()));
        let _ = tracing::subscriber::set_global_default(LogCaptureSubscriber {
            sink: Arc::clone(&sink),
            next_id: std::sync::atomic::AtomicU64::new(1),
        });
        sink
    }))
}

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
            concat!("sdk-login assertion: ", stringify!($condition)),
        )?
    };
}

macro_rules! checked_eq {
    ($actual:expr, $expected:expr) => {
        match (&$actual, &$expected) {
            (actual_val, expected_val) => {
                if actual_val != expected_val {
                    return Err(format!(
                        "sdk-login equality failed: {} ({:?}) != {} ({:?})",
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

struct OwnedRoot(PathBuf, bool);
impl OwnedRoot {
    fn new(label: &str) -> Result<Self, String> {
        let path = std::env::temp_dir().join(format!(
            "openmybot-sdk-login-{label}-{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|error| error.to_string())?;
        let mut owned = Self(path, true);
        let before = std::fs::symlink_metadata(&owned.0).map_err(|error| error.to_string())?;
        let canonical = std::fs::canonicalize(&owned.0).map_err(|error| error.to_string())?;
        let after = std::fs::symlink_metadata(&canonical).map_err(|error| error.to_string())?;
        require(
            before.file_type().is_dir()
                && !before.file_type().is_symlink()
                && after.file_type().is_dir()
                && !after.file_type().is_symlink()
                && before.dev() == after.dev()
                && before.ino() == after.ino(),
            "owned test root did not canonicalize safely",
        )?;
        owned.0 = canonical;
        Ok(owned)
    }
}
impl Drop for OwnedRoot {
    fn drop(&mut self) {
        if self.1 {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

#[derive(Default)]
struct MemorySecretStore {
    entries: Mutex<BTreeMap<(String, String), Vec<u8>>>,
}
impl OsSecretStore for MemorySecretStore {
    fn read(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<SecretBytes>, OsSecretStoreError> {
        Ok(self
            .entries
            .lock()
            .unwrap()
            .get(&(service.to_owned(), account.to_owned()))
            .cloned()
            .map(SecretBytes::new))
    }
    fn write(&self, service: &str, account: &str, secret: &[u8]) -> Result<(), OsSecretStoreError> {
        self.entries
            .lock()
            .unwrap()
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
            std::env::var_os("OPENBOT_TEST_POSTGRES_BIN_DIR")
                .ok_or("OPENBOT_TEST_POSTGRES_BIN_DIR required")?,
        );
        require(bin.is_absolute(), "PG bin dir must be absolute")?;
        let pg_config = bin.join("pg_config");
        let configuration = |flag: &str| -> Result<String, String> {
            let output = Command::new(&pg_config)
                .arg(flag)
                .stdin(Stdio::null())
                .output()
                .map_err(|error| error.to_string())?;
            require(output.status.success(), "pg_config failed")?;
            String::from_utf8(output.stdout)
                .map(|value| value.trim().to_owned())
                .map_err(|_| "pg_config invalid utf8".to_owned())
        };
        require(
            configuration("--version")? == format!("PostgreSQL {POSTGRES_VERSION}"),
            "PG installation version mismatch",
        )?;
        let share = PathBuf::from(configuration("--sharedir")?);
        let library = PathBuf::from(configuration("--pkglibdir")?);
        let root = OwnedRoot::new("bundle")?;
        std::fs::create_dir(root.0.join("bin")).map_err(|e| e.to_string())?;
        std::fs::create_dir(root.0.join("share")).map_err(|e| e.to_string())?;
        std::fs::create_dir(root.0.join("lib")).map_err(|e| e.to_string())?;
        let mut copied_files = 0;
        let mut copied_bytes = 0;
        for name in ["postgres", "initdb", "pg_ctl"] {
            copy_resources(
                &bin.join(name),
                &root.0.join("bin").join(name),
                0,
                &mut copied_files,
                &mut copied_bytes,
            )?;
        }
        copy_resources(
            &share,
            &root.0.join("share/postgresql"),
            0,
            &mut copied_files,
            &mut copied_bytes,
        )?;
        copy_resources(
            &library,
            &root.0.join("lib/postgresql"),
            0,
            &mut copied_files,
            &mut copied_bytes,
        )?;
        let mut files = BTreeMap::new();
        inventory_hashes(&root.0, &root.0, &mut files)?;
        let signing_text = "Developer ID Application: Example Product (ABCDE12345)";
        let signing = ReviewedPostgresSigningIdentity::from_reviewed_release(signing_text)
            .map_err(|e| e.to_string())?;
        let manifest = json!({
            "schema": "openbot-postgres-sidecar-bundle",
            "schema_version": 1,
            "platform": "macos",
            "arch": std::env::consts::ARCH,
            "postgresql_version": POSTGRES_VERSION,
            "source_archive_sha256": POSTGRES_SOURCE_SHA256,
            "release_epoch": openmybot_contracts::engine::ENGINE_RELEASE_EPOCH,
            "minimum_compatible_core": env!("CARGO_PKG_VERSION"),
            "signing_identity": signing_text,
            "programs": { "postgres": "bin/postgres", "initdb": "bin/initdb", "pg_ctl": "bin/pg_ctl" },
            "files": files,
        });
        let bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
        std::fs::write(root.0.join("manifest.json"), &bytes).map_err(|e| e.to_string())?;
        let digest = PostgresBundleDigest::from_hex(&format!("{:x}", Sha256::digest(&bytes)))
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

fn copy_resources(
    source: &Path,
    destination: &Path,
    depth: usize,
    files: &mut usize,
    bytes: &mut u64,
) -> Result<(), String> {
    require(depth <= 32, "depth exceeded")?;
    let metadata = std::fs::symlink_metadata(source).map_err(|e| e.to_string())?;
    if metadata.is_dir() {
        std::fs::create_dir(destination).map_err(|e| e.to_string())?;
        for entry in std::fs::read_dir(source).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            copy_resources(
                &entry.path(),
                &destination.join(entry.file_name()),
                depth + 1,
                files,
                bytes,
            )?;
        }
    } else {
        *bytes += metadata.len();
        std::fs::copy(source, destination).map_err(|e| e.to_string())?;
        *files += 1;
    }
    Ok(())
}

fn inventory_hashes(
    root: &Path,
    directory: &Path,
    files: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    for entry in std::fs::read_dir(directory).map_err(|e| e.to_string())? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if std::fs::symlink_metadata(&path)
            .map_err(|e| e.to_string())?
            .is_dir()
        {
            inventory_hashes(root, &path, files)?;
        } else {
            let relative = path
                .strip_prefix(root)
                .map_err(|_| "escaped root")?
                .to_str()
                .ok_or("not utf8")?
                .to_owned();
            let mut file = std::fs::File::open(&path).map_err(|e| e.to_string())?;
            let mut digest = Sha256::new();
            let mut buffer = [0_u8; 65_536];
            loop {
                let len = file.read(&mut buffer).map_err(|e| e.to_string())?;
                if len == 0 {
                    break;
                }
                digest.update(&buffer[..len]);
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
        "/controlled/sdk-login-local-package".to_owned(),
        "e".repeat(64),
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
        release_digest: [0x5a; 32],
    }
}

#[derive(Clone)]
enum BrowserBehavior {
    Approve { code: String },
    Deny,
    HoldOnly,
    FailHandoff,
}

struct CapturedAuthorization {
    url: String,
    redirect_uri: String,
    state: String,
}

struct ScriptedBrowserReceiver {
    expected_origin: String,
    behavior: Mutex<BrowserBehavior>,
    captured: Mutex<Vec<CapturedAuthorization>>,
}

impl ScriptedBrowserReceiver {
    fn new(expected_origin: String, behavior: BrowserBehavior) -> Self {
        Self {
            expected_origin,
            behavior: Mutex::new(behavior),
            captured: Mutex::new(Vec::new()),
        }
    }

    fn set_behavior(&self, behavior: BrowserBehavior) {
        *self.behavior.lock().unwrap() = behavior;
    }

    fn latest_capture(&self) -> Option<CapturedAuthorization> {
        self.captured
            .lock()
            .unwrap()
            .last()
            .map(|c| CapturedAuthorization {
                url: c.url.clone(),
                redirect_uri: c.redirect_uri.clone(),
                state: c.state.clone(),
            })
    }

    fn all_urls(&self) -> Vec<String> {
        self.captured
            .lock()
            .unwrap()
            .iter()
            .map(|c| c.url.clone())
            .collect()
    }
}

fn send_loopback_callback(redirect_uri: &str, query: &str) {
    if let Ok(target) = url::Url::parse(redirect_uri)
        && let Some(port) = target.port()
        && let Some(python) = std::env::var_os("OPENBOT_TEST_TLS_PYTHON")
    {
        let callback_url = format!("http://127.0.0.1:{port}/callback?{query}");
        let _ = Command::new(python)
            .args([
                "-I",
                "-c",
                "import sys,urllib.request\ntry:\n urllib.request.urlopen(sys.argv[1],timeout=2).read()\nexcept Exception:\n pass",
                &callback_url,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

impl GatewayAuthorizationCallbackUrlReceiver for ScriptedBrowserReceiver {
    fn accept_url(&self, url: &str) -> Result<(), HostRequestBindingError> {
        validate_sdk_gateway_authorization_url(&self.expected_origin, url)?;
        let parsed = url::Url::parse(url).map_err(|_| HostRequestBindingError::NotCurrent)?;
        let mut redirect_uri = None;
        let mut state = None;
        for (k, v) in parsed.query_pairs() {
            if k == "redirect_uri" {
                redirect_uri = Some(v.into_owned());
            } else if k == "state" {
                state = Some(v.into_owned());
            }
        }
        let redirect_uri = redirect_uri.ok_or(HostRequestBindingError::NotCurrent)?;
        let state = state.ok_or(HostRequestBindingError::NotCurrent)?;
        self.captured.lock().unwrap().push(CapturedAuthorization {
            url: url.to_owned(),
            redirect_uri: redirect_uri.clone(),
            state: state.clone(),
        });
        let behavior = self.behavior.lock().unwrap().clone();
        match behavior {
            BrowserBehavior::Approve { code } => {
                std::thread::spawn(move || {
                    send_loopback_callback(&redirect_uri, &format!("code={code}&state={state}"));
                });
                Ok(())
            }
            BrowserBehavior::Deny => {
                std::thread::spawn(move || {
                    send_loopback_callback(
                        &redirect_uri,
                        &format!("error=access_denied&state={state}"),
                    );
                });
                Ok(())
            }
            BrowserBehavior::HoldOnly => Ok(()),
            BrowserBehavior::FailHandoff => Err(HostRequestBindingError::Unavailable),
        }
    }
}

struct LoginLocalFixture {
    root: Option<OwnedRoot>,
    assets: PathBuf,
    secret_store: Arc<MemorySecretStore>,
    prepared: Option<PreparedDesktopLocalRuntime>,
    postmaster_pid: u32,
    postmaster_file: PathBuf,
}

impl LoginLocalFixture {
    async fn start_on(
        bundle: &OwnedBundle,
        mut root: OwnedRoot,
        secret_store: Arc<MemorySecretStore>,
        tls: &OwnedLoginTls,
        receiver: Arc<ScriptedBrowserReceiver>,
    ) -> Result<Self, String> {
        let assets = root.0.join("assets");
        if !assets.exists() {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&assets)
                .map_err(|e| e.to_string())?;
            std::fs::write(
                assets.join("index.html"),
                "<!doctype html><html lang=\"en\"><head><script type=\"module\" src=\"/openmybot-bootstrap.mjs\"></script></head><body></body></html>",
            )
            .map_err(|e| e.to_string())?;
            std::fs::write(assets.join("openmybot-bootstrap.mjs"), "export {};")
                .map_err(|e| e.to_string())?;
        }
        let budgets = DesktopAgentBudgets::new(
            Some(Duration::from_secs(30)),
            Some(Duration::from_secs(120)),
            16_384,
        )
        .map_err(|e| e.to_string())?;
        let release = DesktopLocalReleaseInput::new(
            &assets,
            "openmybot",
            "main",
            bundle.open()?,
            ReviewedPostgresKeyStoreService::from_reviewed_release(
                "com.example.review.sdk-login-scram",
            )
            .map_err(|e| e.to_string())?,
            ReviewedDesktopVaultKeyStoreService::from_reviewed_release(
                "com.example.review.sdk-login-vault",
            )
            .map_err(|e| e.to_string())?,
            Arc::clone(&secret_store) as Arc<dyn OsSecretStore>,
        )
        .map_err(|e| e.to_string())?;
        let application = DesktopLocalApplicationInput::new(
            DesktopOpenAiProviderInput::new(&tls.openai_base(), vec!["127.0.0.1/32".to_owned()])
                .map_err(|e| e.to_string())?
                .with_test_custom_model_dialer(tls.dialer()?),
            budgets,
        )
        .map_err(|e| e.to_string())?;
        let config = DesktopLocalRuntimeConfig::new(release, application, |authority| {
            package(authority.auth_context().tenant().as_str())
        })
        .with_test_sdk_gateway(tls.origin(), tls.dialer()?)
        .with_test_sdk_gateway_callback_receiver(receiver);
        #[cfg(all(feature = "desktop-launcher", target_os = "macos"))]
        let config = config.with_recovery_bootstrap(test_recovery_bootstrap());
        root.1 = false;
        let prepared = prepare_desktop_local_runtime(
            CurrentOsUserAppDataRoot::from_current_os_user_app_data(&root.0)
                .map_err(|e| e.to_string())?,
            config,
        )
        .await
        .map_err(|e| e.to_string())?;
        prepared
            .protocol()
            .bind_window(
                "main",
                prepared.auth_context().clone(),
                Some(Duration::from_secs(120)),
            )
            .map_err(|e| e.to_string())?;
        let mut pid_found = None;
        for entry in std::fs::read_dir(&root.0).map_err(|e| e.to_string())? {
            let path = entry.map_err(|e| e.to_string())?.path();
            if path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("postgresql-17-"))
                && path.is_dir()
            {
                let pid = std::fs::read_to_string(path.join("postmaster.pid"))
                    .map_err(|e| e.to_string())?
                    .lines()
                    .next()
                    .ok_or("PID missing")?
                    .parse::<u32>()
                    .map_err(|_| "PID invalid")?;
                pid_found = Some((pid, path.join("postmaster.pid")));
            }
        }
        let (postmaster_pid, postmaster_file) = pid_found.ok_or("postmaster PID not found")?;
        Ok(Self {
            root: Some(root),
            assets,
            secret_store,
            prepared: Some(prepared),
            postmaster_pid,
            postmaster_file,
        })
    }

    fn prepared(&self) -> &PreparedDesktopLocalRuntime {
        self.prepared.as_ref().expect("prepared active")
    }

    async fn stop_preserving_root(mut self) -> Result<(OwnedRoot, Arc<MemorySecretStore>), String> {
        let closing_ok = match self.prepared.take() {
            Some(prepared) => prepared.shutdown().await.is_ok(),
            None => true,
        };
        require(closing_ok, "prepared shutdown did not ACK")?;
        require(
            !owned_postmaster_live(self.postmaster_pid)? && !self.postmaster_file.exists(),
            "postmaster survived shutdown",
        )?;
        let _ = &self.assets;
        Ok((self.root.take().expect("root"), self.secret_store))
    }

    async fn finish(self) -> Result<(), String> {
        let (mut root, _) = self.stop_preserving_root().await?;
        root.1 = true;
        Ok(())
    }
}

fn owned_postmaster_live(pid: u32) -> Result<bool, String> {
    Command::new("/bin/kill")
        .args(["-0", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .map_err(|_| "kill -0 failed".to_owned())
}

fn json_request(method: Method, path: &str, body: Vec<u8>) -> Request<Vec<u8>> {
    Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .body(body)
        .expect("req")
}

fn empty_req(method: Method, path: &str) -> Request<Vec<u8>> {
    Request::builder()
        .method(method)
        .uri(path)
        .body(Vec::new())
        .expect("req")
}

async fn poll_login_until_state(
    protocol: &DesktopTauriProtocol,
    login_id: &str,
    predicate: impl Fn(&str) -> bool,
    timeout: Duration,
    all_bodies: &mut Vec<String>,
) -> Result<Value, String> {
    let deadline = Instant::now() + timeout;
    loop {
        let resp = protocol
            .handle(
                "main",
                empty_req(
                    Method::GET,
                    &format!("/api/me/sdk-gateway-logins/{login_id}"),
                ),
            )
            .await;
        checked_eq!(resp.status(), StatusCode::OK);
        let body_text = String::from_utf8(resp.body().clone()).map_err(|e| e.to_string())?;
        all_bodies.push(body_text.clone());
        let parsed: Value = serde_json::from_str(&body_text).map_err(|e| e.to_string())?;
        if let Some(state) = parsed["state"].as_str()
            && predicate(state)
        {
            return Ok(parsed);
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out polling login {login_id}; last={parsed}"));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn list_connections(
    protocol: &DesktopTauriProtocol,
    all_bodies: &mut Vec<String>,
) -> Result<Value, String> {
    let resp = protocol
        .handle(
            "main",
            empty_req(Method::GET, "/api/me/sdk-gateway-connections"),
        )
        .await;
    checked_eq!(resp.status(), StatusCode::OK);
    checked_eq!(
        resp.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let body_text = String::from_utf8(resp.body().clone()).map_err(|e| e.to_string())?;
    all_bodies.push(body_text.clone());
    serde_json::from_str(&body_text).map_err(|e| e.to_string())
}

async fn run_happy_login(
    protocol: &DesktopTauriProtocol,
    name: &str,
    all_bodies: &mut Vec<String>,
) -> Result<String, String> {
    let begin_resp = protocol
        .handle(
            "main",
            json_request(
                Method::POST,
                "/api/me/sdk-gateway-logins",
                json!({ "name": name }).to_string().into_bytes(),
            ),
        )
        .await;
    checked_eq!(begin_resp.status(), StatusCode::CREATED);
    let begin_text = String::from_utf8(begin_resp.body().clone()).map_err(|e| e.to_string())?;
    all_bodies.push(begin_text.clone());
    let begin: Value = serde_json::from_str(&begin_text).map_err(|e| e.to_string())?;
    checked_eq!(begin["state"], "starting");
    let login_id = begin["loginId"]
        .as_str()
        .ok_or("missing loginId")?
        .to_owned();
    let final_state = poll_login_until_state(
        protocol,
        &login_id,
        |s| !matches!(s, "starting" | "waiting" | "completing"),
        Duration::from_secs(10),
        all_bodies,
    )
    .await?;
    if final_state["state"] != "enrolled" {
        return Err(format!(
            "run_happy_login({name}) expected enrolled, got {final_state}"
        ));
    }
    Ok(final_state["connectionId"]
        .as_str()
        .ok_or("missing connectionId")?
        .to_owned())
}

async fn wait_for_catalog_model(
    protocol: &DesktopTauriProtocol,
    connection_id: &str,
    timeout: Duration,
    all_bodies: &mut Vec<String>,
) -> Result<Value, String> {
    let deadline = Instant::now() + timeout;
    loop {
        let resp = protocol
            .handle(
                "main",
                empty_req(Method::GET, "/api/me/sdk-gateway-model-catalog"),
            )
            .await;
        checked_eq!(resp.status(), StatusCode::OK);
        let text = String::from_utf8(resp.body().clone()).map_err(|e| e.to_string())?;
        all_bodies.push(text.clone());
        let page: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        if let Some(found) = page["models"]
            .as_array()
            .and_then(|arr| arr.iter().find(|m| m["connectionId"] == connection_id))
            .cloned()
        {
            return Ok(found);
        }
        if Instant::now() >= deadline {
            return Err(format!("catalog model for {connection_id} did not appear"));
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires pinned PG17 bundle and OPENBOT_TEST_TLS_PYTHON; genuine Prepared Local R490 suite"]
async fn prepared_local_sdk_gateway_login_lifecycle_errors_cancel_unknown_restart_and_zero_leakage()
{
    let log_sink = captured_log_sink();
    let log_offset = log_sink.lock().unwrap().len();
    let bundle = OwnedBundle::materialize().expect("owned PG17 bundle");
    let tls = OwnedLoginTls::new("lifecycle").expect("owned TLS");
    let secret_store = Arc::new(MemorySecretStore::default());
    let root = OwnedRoot::new("lifecycle").expect("owned root");
    let receiver = Arc::new(ScriptedBrowserReceiver::new(
        tls.origin(),
        BrowserBehavior::Approve {
            code: "AUTH_CODE_CANARY_094".to_owned(),
        },
    ));

    // Configure TLS to HOLD catalog requests initially so we prove `enrolled` precedes catalog refresh!
    tls.write_config(&json!({
        "account_id": "acct-login-094",
        "org_id": "org-login-094",
        "client_id": "client-login-094",
        "access_token": "QA_SDK_LOGIN_ACCESS_094",
        "refresh_token": "QA_SDK_LOGIN_REFRESH_094",
        "hold_catalog": true,
        "fail_catalog": false
    }))
    .expect("write tls config");

    let fixture = LoginLocalFixture::start_on(
        &bundle,
        root,
        Arc::clone(&secret_store),
        &tls,
        Arc::clone(&receiver),
    )
    .await
    .expect("start local fixture");

    let mut all_bodies = Vec::new();
    let mut commit_unknown_login_id = String::new();
    let result: Result<(), String> = async {
        let prepared = fixture.prepared();
        let protocol = prepared.protocol();

        // 1a. Full login: `Begin` returns 201 `starting` with ~180s expiry; `enrolled` is visible
        // STRICTLY BEFORE the post-enroll catalog refresh completes!
        let before_begin = time::OffsetDateTime::now_utc();
        let begin_resp = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    "/api/me/sdk-gateway-logins",
                    json!({ "name": "  Primary SDK  " })
                        .to_string()
                        .into_bytes(),
                ),
            )
            .await;
        checked_eq!(begin_resp.status(), StatusCode::CREATED);
        checked_eq!(
            begin_resp
                .headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let begin_text = String::from_utf8(begin_resp.body().clone()).map_err(|e| e.to_string())?;
        all_bodies.push(begin_text.clone());
        let begin_json: Value = serde_json::from_str(&begin_text).map_err(|e| e.to_string())?;
        checked_eq!(begin_json["state"], "starting");
        checked!(begin_json.get("connectionId").is_none());
        let expires_at = time::OffsetDateTime::parse(
            begin_json["expiresAt"]
                .as_str()
                .ok_or("missing expiresAt")?,
            &time::format_description::well_known::Rfc3339,
        )
        .map_err(|e| e.to_string())?;
        let ttl_secs = (expires_at - before_begin).whole_seconds();
        checked!((170..=185).contains(&ttl_secs));

        let login_id = begin_json["loginId"]
            .as_str()
            .ok_or("missing loginId")?
            .to_owned();
        let enrolled = poll_login_until_state(
            protocol,
            &login_id,
            |s| s == "enrolled",
            Duration::from_secs(10),
            &mut all_bodies,
        )
        .await?;
        let conn1_id = enrolled["connectionId"]
            .as_str()
            .ok_or("enrolled missing connectionId")?
            .to_owned();

        // Catalog is STILL held -> list must currently have 0 models while login is already `enrolled`!
        let empty_cat = protocol
            .handle(
                "main",
                empty_req(Method::GET, "/api/me/sdk-gateway-model-catalog"),
            )
            .await;
        checked_eq!(empty_cat.status(), StatusCode::OK);
        let empty_cat_json: Value =
            serde_json::from_slice(empty_cat.body()).map_err(|e| e.to_string())?;
        checked_eq!(empty_cat_json["models"].as_array().map(Vec::len), Some(0));

        // Release catalog hold -> model entry appears shortly!
        tls.write_config(&json!({
            "account_id": "acct-login-094",
            "org_id": "org-login-094",
            "client_id": "client-login-094",
            "access_token": "QA_SDK_LOGIN_ACCESS_094",
            "refresh_token": "QA_SDK_LOGIN_REFRESH_094",
            "hold_catalog": false,
            "fail_catalog": false
        }))?;
        let model = wait_for_catalog_model(
            protocol,
            &conn1_id,
            Duration::from_secs(10),
            &mut all_bodies,
        )
        .await?;
        checked_eq!(model["enabled"], true);

        // 1b. Catalog refresh fails with 500 -> login STILL reaches & stays `enrolled`!
        tls.write_config(&json!({
            "account_id": "acct-refresh-fail-094",
            "org_id": "org-rf-094",
            "client_id": "client-rf-094",
            "access_token": "QA_SDK_LOGIN_ACCESS_RF",
            "refresh_token": "QA_SDK_LOGIN_REFRESH_RF",
            "hold_catalog": false,
            "fail_catalog": true
        }))?;
        let conn2_id = run_happy_login(protocol, "Refresh Fail Account", &mut all_bodies).await?;
        checked!(conn2_id != conn1_id);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let listed = list_connections(protocol, &mut all_bodies).await?;
        checked_eq!(listed["connections"].as_array().map(Vec::len), Some(2));
        checked_eq!(listed["truncated"], false);

        // 1c. User denies authorization -> `denied`!
        receiver.set_behavior(BrowserBehavior::Deny);
        let deny_begin = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    "/api/me/sdk-gateway-logins",
                    json!({ "name": "Denied" }).to_string().into_bytes(),
                ),
            )
            .await;
        checked_eq!(deny_begin.status(), StatusCode::CREATED);
        let deny_id = serde_json::from_slice::<Value>(deny_begin.body())
            .map_err(|e| e.to_string())?["loginId"]
            .as_str()
            .ok_or("deny loginId")?
            .to_owned();
        let denied = poll_login_until_state(
            protocol,
            &deny_id,
            |s| !matches!(s, "starting" | "waiting" | "completing"),
            Duration::from_secs(10),
            &mut all_bodies,
        )
        .await?;
        checked_eq!(denied["state"], "denied");
        checked!(denied.get("connectionId").is_none());

        // 1d. Cancel while `waiting`: concurrent Begin -> 409; Cancel converges immediately to
        // `cancelled`; late callback sent afterward does NOT commit any connection!
        receiver.set_behavior(BrowserBehavior::HoldOnly);
        let cancel_begin = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    "/api/me/sdk-gateway-logins",
                    json!({ "name": "To Cancel" }).to_string().into_bytes(),
                ),
            )
            .await;
        checked_eq!(cancel_begin.status(), StatusCode::CREATED);
        let cancel_id = serde_json::from_slice::<Value>(cancel_begin.body())
            .map_err(|e| e.to_string())?["loginId"]
            .as_str()
            .ok_or("cancel loginId")?
            .to_owned();
        let _waiting = poll_login_until_state(
            protocol,
            &cancel_id,
            |s| s == "waiting",
            Duration::from_secs(10),
            &mut all_bodies,
        )
        .await?;
        let captured_for_late = receiver
            .latest_capture()
            .ok_or("waiting login must have handed off URL")?;

        // Concurrent Begin while active -> 409 request_conflict!
        let conflict_resp = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    "/api/me/sdk-gateway-logins",
                    json!({ "name": "Concurrent" }).to_string().into_bytes(),
                ),
            )
            .await;
        checked_eq!(conflict_resp.status(), StatusCode::CONFLICT);

        // Cancel converges immediately to `cancelled`!
        let cancel_resp = protocol
            .handle(
                "main",
                empty_req(
                    Method::POST,
                    &format!("/api/me/sdk-gateway-logins/{cancel_id}/cancel"),
                ),
            )
            .await;
        checked_eq!(cancel_resp.status(), StatusCode::OK);
        let cancel_text =
            String::from_utf8(cancel_resp.body().clone()).map_err(|e| e.to_string())?;
        all_bodies.push(cancel_text.clone());
        let cancel_json: Value = serde_json::from_str(&cancel_text).map_err(|e| e.to_string())?;
        checked_eq!(cancel_json["state"], "cancelled");

        // Send late callback after cancel -> discarded, no new connection!
        send_loopback_callback(
            &captured_for_late.redirect_uri,
            &format!("code=LATE_CALLBACK_CODE&state={}", captured_for_late.state),
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
        let listed_after_cancel = list_connections(protocol, &mut all_bodies).await?;
        checked_eq!(
            listed_after_cancel["connections"].as_array().map(Vec::len),
            Some(2)
        );

        // 1e. URL handoff failure -> Begin still returned 201 `starting`, Get returns `failed`!
        receiver.set_behavior(BrowserBehavior::FailHandoff);
        let fail_begin = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    "/api/me/sdk-gateway-logins",
                    json!({ "name": "Handoff Fails" }).to_string().into_bytes(),
                ),
            )
            .await;
        checked_eq!(fail_begin.status(), StatusCode::CREATED);
        let fail_begin_json: Value =
            serde_json::from_slice(fail_begin.body()).map_err(|e| e.to_string())?;
        checked_eq!(fail_begin_json["state"], "starting");
        let fail_id = fail_begin_json["loginId"]
            .as_str()
            .ok_or("fail loginId")?
            .to_owned();
        let failed = poll_login_until_state(
            protocol,
            &fail_id,
            |s| !matches!(s, "starting" | "waiting" | "completing"),
            Duration::from_secs(10),
            &mut all_bodies,
        )
        .await?;
        checked_eq!(failed["state"], "failed");
        checked!(failed.get("connectionId").is_none());

        // 1f. Enrollment CommitUnknown -> `unknown`, connection actually commits in PG after 6s,
        // and after Desktop Local restart: List shows it truthfully & 0 token/profile resends!
        {
            let db = prepared.pool().get().await.map_err(|e| e.to_string())?;
            db.batch_execute(
                "CREATE OR REPLACE FUNCTION public.test_slow_sdk_commit() RETURNS trigger AS $$
                 BEGIN
                     IF NEW.account_id = 'acct-commit-unknown' THEN
                         PERFORM pg_sleep(6);
                     END IF;
                     RETURN NEW;
                 END;
                 $$ LANGUAGE plpgsql;
                 DROP TRIGGER IF EXISTS trg_test_slow_sdk_commit ON public.sdk_gateway_connections;
                 CREATE CONSTRAINT TRIGGER trg_test_slow_sdk_commit
                     AFTER INSERT ON public.sdk_gateway_connections
                     DEFERRABLE INITIALLY DEFERRED
                     FOR EACH ROW EXECUTE FUNCTION public.test_slow_sdk_commit();",
            )
            .await
            .map_err(|e| e.to_string())?;
        }
        tls.write_config(&json!({
            "account_id": "acct-commit-unknown",
            "org_id": "org-unknown",
            "client_id": "client-unknown",
            "access_token": "QA_SDK_LOGIN_ACCESS_UNK",
            "refresh_token": "QA_SDK_LOGIN_REFRESH_UNK",
            "hold_catalog": false,
            "fail_catalog": false
        }))?;
        receiver.set_behavior(BrowserBehavior::Approve {
            code: "AUTH_CODE_COMMIT_UNK".to_owned(),
        });
        let unk_begin = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    "/api/me/sdk-gateway-logins",
                    json!({ "name": "Slow Commit Account" })
                        .to_string()
                        .into_bytes(),
                ),
            )
            .await;
        checked_eq!(unk_begin.status(), StatusCode::CREATED);
        commit_unknown_login_id = serde_json::from_slice::<Value>(unk_begin.body())
            .map_err(|e| e.to_string())?["loginId"]
            .as_str()
            .ok_or("unk loginId")?
            .to_owned();
        let unk = poll_login_until_state(
            protocol,
            &commit_unknown_login_id,
            |s| !matches!(s, "starting" | "waiting" | "completing"),
            Duration::from_secs(15),
            &mut all_bodies,
        )
        .await?;
        checked_eq!(unk["state"], "unknown");
        checked!(unk.get("connectionId").is_none());

        // Wait briefly for PG's 6s deferred trigger to finish committing in the background, then drop trigger.
        tokio::time::sleep(Duration::from_millis(1600)).await;
        {
            let db = prepared.pool().get().await.map_err(|e| e.to_string())?;
            db.batch_execute(
                "DROP TRIGGER IF EXISTS trg_test_slow_sdk_commit ON public.sdk_gateway_connections;
                 DROP FUNCTION IF EXISTS public.test_slow_sdk_commit();",
            )
            .await
            .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
    .await;

    let token_posts_before_restart = tls
        .captures()
        .expect("captures")
        .into_iter()
        .filter(|c| c["path"] == "/oauth/desktop/token")
        .count();
    let profile_gets_before_restart = tls
        .captures()
        .expect("captures")
        .into_iter()
        .filter(|c| c["path"] == "/api/oauth/profile")
        .count();

    let (preserved_root, preserved_secrets) = fixture
        .stop_preserving_root()
        .await
        .expect("clean shutdown before restart");
    result.expect("lifecycle phase 1");

    // Restart Desktop Local on the SAME app-data root and secret store!
    let restarted = LoginLocalFixture::start_on(
        &bundle,
        preserved_root,
        preserved_secrets,
        &tls,
        Arc::clone(&receiver),
    )
    .await
    .expect("restart Desktop Local on same app-data root");

    let restart_result: Result<(), String> = async {
        tokio::time::sleep(Duration::from_millis(400)).await;
        let protocol = restarted.prepared().protocol();

        // Old login_id is 404 after restart (host-memory only).
        let old_login = protocol
            .handle(
                "main",
                empty_req(
                    Method::GET,
                    &format!("/api/me/sdk-gateway-logins/{commit_unknown_login_id}"),
                ),
            )
            .await;
        checked_eq!(old_login.status(), StatusCode::NOT_FOUND);

        // Persisted connection list truthfully includes the committed connection (3 total)!
        let listed_after_restart = list_connections(protocol, &mut all_bodies).await?;
        let connections = listed_after_restart["connections"]
            .as_array()
            .ok_or("connections array")?;
        checked_eq!(connections.len(), 3);
        checked!(
            connections
                .iter()
                .any(|c| c["name"] == "Slow Commit Account")
        );

        // Zero token or profile resends after restart!
        let token_posts_after_restart = tls
            .captures()?
            .into_iter()
            .filter(|c| c["path"] == "/oauth/desktop/token")
            .count();
        let profile_gets_after_restart = tls
            .captures()?
            .into_iter()
            .filter(|c| c["path"] == "/api/oauth/profile")
            .count();
        checked_eq!(token_posts_after_restart, token_posts_before_restart);
        checked_eq!(profile_gets_after_restart, profile_gets_before_restart);

        // Zero sensitive material anywhere in HTTP replies OR captured tracing logs!
        let joined_replies = all_bodies.join("\n");
        let captured_logs = log_sink.lock().unwrap()[log_offset..].to_owned();
        for forbidden in [
            "AUTH_CODE_CANARY_094",
            "AUTH_CODE_COMMIT_UNK",
            "LATE_CALLBACK_CODE",
            "QA_SDK_LOGIN_ACCESS_094",
            "QA_SDK_LOGIN_REFRESH_094",
            "QA_SDK_LOGIN_ACCESS_RF",
            "QA_SDK_LOGIN_REFRESH_RF",
            "QA_SDK_LOGIN_ACCESS_UNK",
            "QA_SDK_LOGIN_REFRESH_UNK",
            "acct-login-094",
            "org-login-094",
            "client-login-094",
            "must-not-persist@example.test",
            "/oauth/desktop/authorize",
            "code_verifier",
            "code_challenge",
            "AuthorizationDenied",
            "CommitUnknown",
        ] {
            checked!(!joined_replies.contains(forbidden));
            checked!(!captured_logs.contains(forbidden));
        }
        // Also extract every dynamic `state` and `code_challenge` from captured authorization URLs
        // and verify neither replies nor logs ever expose them.
        for url in receiver.all_urls() {
            checked!(!joined_replies.contains(&url));
            checked!(!captured_logs.contains(&url));
            if let Ok(parsed) = url::Url::parse(&url) {
                for (k, v) in parsed.query_pairs() {
                    if matches!(k.as_ref(), "state" | "code_challenge") && !v.is_empty() {
                        checked!(!joined_replies.contains(v.as_ref()));
                        checked!(!captured_logs.contains(v.as_ref()));
                    }
                }
            }
        }
        // Extract actual PKCE `code_verifier` sent to `/oauth/desktop/token` from TLS captures
        // and verify zero occurrences in replies AND logs!
        for cap in tls.captures()? {
            if cap["path"] == "/oauth/desktop/token"
                && let Some(raw_body) = cap["body"].as_str()
            {
                for (k, v) in url::form_urlencoded::parse(raw_body.as_bytes()) {
                    if k == "code_verifier" && !v.is_empty() {
                        checked!(!joined_replies.contains(v.as_ref()));
                        checked!(!captured_logs.contains(v.as_ref()));
                    }
                }
            }
        }
        Ok(())
    }
    .await;

    let tls_closed = tls.finish();
    let local_closed = restarted.finish().await;
    restart_result.expect("restart & zero-leakage assertions");
    tls_closed.expect("owned TLS shutdown");
    local_closed.expect("restarted Local shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires pinned PG17 bundle and OPENBOT_TEST_TLS_PYTHON; genuine Prepared Local R490 reauth & disconnect suite"]
async fn prepared_local_sdk_gateway_login_reauth_four_states_org_bump_disconnect_needs_login_and_truncated()
 {
    let bundle = OwnedBundle::materialize().expect("owned PG17 bundle");
    let tls = OwnedLoginTls::new("reauth-disc").expect("owned TLS");
    let secret_store = Arc::new(MemorySecretStore::default());
    let root = OwnedRoot::new("reauth-disc").expect("owned root");
    let receiver = Arc::new(ScriptedBrowserReceiver::new(
        tls.origin(),
        BrowserBehavior::Approve {
            code: "AUTH_CODE_REAUTH_1".to_owned(),
        },
    ));
    tls.write_config(&json!({
        "account_id": "acct-reauth",
        "org_id": "org-1",
        "client_id": "client-reauth-1",
        "access_token": "ACCESS_REAUTH_1",
        "refresh_token": "REFRESH_REAUTH_1",
        "hold_catalog": false,
        "fail_catalog": false
    }))
    .expect("tls config");

    let fixture =
        LoginLocalFixture::start_on(&bundle, root, secret_store, &tls, Arc::clone(&receiver))
            .await
            .expect("start local fixture");

    let mut all_bodies = Vec::new();
    let result: Result<(), String> = async {
        let prepared = fixture.prepared();
        let protocol = prepared.protocol();
        let pool = prepared.pool();
        let (accounts, origin) = prepared
            .sdk_gateway_accounts()
            .ok_or("sdk_gateway_accounts must be assembled")?;
        let provider = PostgresSdkGatewayProvider::new(
            pool.clone(),
            prepared.auth_context().deployment().clone(),
            prepared.auth_context().tenant().clone(),
            Arc::clone(accounts),
            origin,
            Duration::from_secs(30),
            Duration::from_secs(5),
            RecoveryReadGate::outside_recovery_domain(
                pool,
                prepared.auth_context().deployment(),
                prepared.auth_context().tenant(),
            ),
        )
        .map_err(|e| format!("sdk provider: {e:?}"))?
        .with_model_dataset_binding(Arc::clone(prepared.model_dataset_binding()))
        .map_err(|e| format!("sdk provider binding: {e:?}"))?;
        let context_source = PostgresAgentContextSource::new(
            pool.clone(),
            prepared.auth_context().deployment().clone(),
            prepared.auth_context().tenant().clone(),
            Some(64),
        )
        .map_err(|e| format!("context source: {e:?}"))?
        .with_model_dataset_binding(Arc::clone(prepared.model_dataset_binding()))
        .map_err(|e| format!("context binding: {e:?}"))?;

        let wait_run_running_fencing = |run_id: &str| {
            let pool = pool.clone();
            let run_id = run_id.to_owned();
            async move {
                let deadline = Instant::now() + Duration::from_secs(10);
                loop {
                    let db = pool.get().await.map_err(|e| format!("pool get: {e:?}"))?;
                    let row = db
                        .query_one(
                            "SELECT status, fencing_token FROM public.runs WHERE run_id = $1",
                            &[&run_id],
                        )
                        .await
                        .map_err(|e| format!("query run: {e:?}"))?;
                    let status: String = row.get("status");
                    let fencing: i64 = row.get("fencing_token");
                    if status == "running" && fencing > 0 {
                        return Ok::<i64, String>(fencing);
                    }
                    if status != "queued" {
                        return Err(format!("run {run_id} settled early; status={status}"));
                    }
                    if Instant::now() >= deadline {
                        return Err(format!("run {run_id} did not enter running; status={status}"));
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        };

        // Helper: re-run `PostgresAgentContextSource::load` + `PostgresSdkGatewayProvider::start`
        // against the EXACT untouched live persisted `run_model_selection_v2_snapshots` row!
        let start_from_persisted_snapshot = |run_id: &str, thread_id: &str, fencing: i64| {
            let provider = &provider;
            let context_source = &context_source;
            let actor = prepared.auth_context().actor().clone();
            let run_id = run_id.to_owned();
            let thread_id = thread_id.to_owned();
            async move {
                let lease = RunExecutionLease::new(
                    RunId::new(&run_id),
                    ThreadId::new(&thread_id),
                    BotId::new("desktop-assistant"),
                    actor,
                    FencingToken::new(fencing).map_err(|e| format!("fencing: {e:?}"))?,
                    1,
                )
                .map_err(|e| format!("lease: {e:?}"))?;
                let req = match context_source.load(&lease).await {
                    Ok(req) => req,
                    Err(err) => {
                        return Ok::<Result<(bool, String), String>, String>(Err(format!(
                            "context load refused: {err:?}"
                        )));
                    }
                };
                match provider.start(req).await {
                    Ok(mut session) => {
                        let mut text = String::new();
                        let mut completed = false;
                        while let Some(ev) = session
                            .next_event()
                            .await
                            .map_err(|e| format!("stream err: {e:?}"))?
                        {
                            match ev {
                                ProviderEvent::TextDelta { delta, .. } => text.push_str(&delta),
                                ProviderEvent::Completed => {
                                    completed = true;
                                    break;
                                }
                                _ => {}
                            }
                        }
                        Ok(Ok((completed, text)))
                    }
                    Err(err) => Ok(Err(format!("provider start refused: {err:?}"))),
                }
            }
        };

        // 1. Initial login for `acct-reauth` (`org-1`) -> conn_a (rev 1, cred_gen 1).
        let conn_a = run_happy_login(protocol, "My Account", &mut all_bodies).await?;
        let conn_a_uuid = uuid::Uuid::parse_str(&conn_a).map_err(|e| e.to_string())?;
        let model_a =
            wait_for_catalog_model(protocol, &conn_a, Duration::from_secs(10), &mut all_bodies)
                .await?;
        let model_a_id = model_a["modelId"]
            .as_str()
            .ok_or("modelId missing")?
            .to_owned();
        checked_eq!(model_a["catalogRevision"], 1);

        // Hold the background agent's initial model POST for `run1_id` so `run1_id` stays
        // legitimately `running` with its untouched pre-reauth v2 snapshot!
        tls.write_config(&json!({
            "account_id": "acct-reauth",
            "org_id": "org-1",
            "client_id": "client-reauth-1",
            "access_token": "ACCESS_REAUTH_1",
            "refresh_token": "REFRESH_REAUTH_1",
            "hold_catalog": false,
            "fail_catalog": false,
            "hold_model_prompt": "Pre-reauth run"
        }))?;
        // Accept Run #1 BEFORE re-auth (persists `run_model_selection_v2_snapshots`).
        let thread1 = ThreadIdentity::new(prepared.auth_context().deployment())
            .mint_from_entropy([0x21; 16]);
        let run1_id = "r490-pre-reauth-run-1";
        let accept1 = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    &format!("/api/threads/{}/runs", thread1.as_str()),
                    json!({
                        "runId": run1_id,
                        "botId": "desktop-assistant",
                        "anchor": {"kind": "direct_bot"},
                        "message": "Pre-reauth run",
                        "modelSelection": {
                            "schemaVersion": 2,
                            "source": "sdk_gateway",
                            "connectionId": conn_a,
                            "expectedConnectionRevision": 1,
                            "modelId": model_a_id,
                            "expectedCatalogRevision": 1
                        }
                    })
                    .to_string()
                    .into_bytes(),
                ),
            )
            .await;
        checked_eq!(accept1.status(), StatusCode::CREATED);
        let run1_fencing = wait_run_running_fencing(run1_id).await?;
        let init_auth_gen = prepared.auth_context().auth_generation().get();

        // 2a. Re-login same account while `ready`: same connectionId, rev=1, name preserved,
        // cred_gen=2, old secret retired, pre-reauth Run #1 snapshot STILL passes `start`!
        tls.write_config(&json!({
            "account_id": "acct-reauth",
            "org_id": "org-1",
            "client_id": "client-reauth-2",
            "access_token": "ACCESS_REAUTH_2",
            "refresh_token": "REFRESH_REAUTH_2",
            "hold_catalog": false,
            "fail_catalog": false,
            "hold_model_prompt": "Pre-reauth run"
        }))?;
        let conn_a_2 = run_happy_login(protocol, "Ignored Name", &mut all_bodies).await?;
        checked_eq!(conn_a_2, conn_a);
        {
            let db = pool.get().await.map_err(|e| e.to_string())?;
            let row = db
                .query_one(
                    "SELECT name, revision, credential_generation, client_id, state \
                     FROM public.sdk_gateway_connections WHERE id = $1",
                    &[&conn_a_uuid],
                )
                .await
                .map_err(|e| e.to_string())?;
            checked_eq!(row.get::<_, String>("name"), "My Account");
            checked_eq!(row.get::<_, i64>("revision"), 1);
            checked_eq!(row.get::<_, i64>("credential_generation"), 2);
            checked_eq!(row.get::<_, String>("client_id"), "client-reauth-2");
            checked_eq!(row.get::<_, String>("state"), "ready");
            let active_secrets: i64 = db
                .query_one(
                    "SELECT count(*) FROM public.sdk_gateway_secrets \
                     WHERE connection_id = $1 AND retired_at IS NULL",
                    &[&conn_a_uuid],
                )
                .await
                .map_err(|e| e.to_string())?
                .get(0);
            checked_eq!(active_secrets, 1);
            let reauth_audits: i64 = db
                .query_one(
                    "SELECT count(*) FROM public.audit_events \
                     WHERE target_id = $1 AND payload::text LIKE '%gateway_connection_reauthorized%'",
                    &[&conn_a],
                )
                .await
                .map_err(|e| e.to_string())?
                .get(0);
            checked_eq!(reauth_audits, 1);
        }
        let (done_ready, text_ready) =
            start_from_persisted_snapshot(run1_id, thread1.as_str(), run1_fencing)
                .await?
                .map_err(|e| format!("recheck after ready reauth failed: {e}"))?;
        checked!(done_ready);
        checked!(text_ready.contains("Owned SDK Login v2 complete."));

        // 2b. Re-login same account while `missing`: same connectionId, rev=1, cred_gen=3,
        // old secret retired, pre-reauth Run #1 snapshot STILL passes `start`!
        {
            let db = pool.get().await.map_err(|e| e.to_string())?;
            db.execute(
                "UPDATE public.sdk_gateway_connections \
                 SET state='missing', current_secret_id=NULL, pending_operation_id=NULL \
                 WHERE id = $1",
                &[&conn_a_uuid],
            )
            .await
            .map_err(|e| e.to_string())?;
        }
        let list_missing = list_connections(protocol, &mut all_bodies).await?;
        checked_eq!(list_missing["connections"][0]["state"], "missing");
        checked_eq!(list_missing["connections"][0]["needsLogin"], true);

        let conn_a_3 = run_happy_login(protocol, "Ignored Name 2", &mut all_bodies).await?;
        checked_eq!(conn_a_3, conn_a);
        {
            let db = pool.get().await.map_err(|e| e.to_string())?;
            let row = db
                .query_one(
                    "SELECT revision, credential_generation, state \
                     FROM public.sdk_gateway_connections WHERE id = $1",
                    &[&conn_a_uuid],
                )
                .await
                .map_err(|e| e.to_string())?;
            checked_eq!(row.get::<_, i64>("revision"), 1);
            checked_eq!(row.get::<_, i64>("credential_generation"), 3);
            checked_eq!(row.get::<_, String>("state"), "ready");
        }
        let (done_missing, _) =
            start_from_persisted_snapshot(run1_id, thread1.as_str(), run1_fencing)
                .await?
                .map_err(|e| format!("recheck after missing reauth failed: {e}"))?;
        checked!(done_missing);

        // 2c. Re-login same account while stalled `rotation_pending` (from_gen=3, to_gen=4,
        // created_at = now - 61s): same conn_a, rev=1, cred_gen=max(3,4)+1 = 5, op='cleared',
        // pre-reauth Run #1 snapshot STILL passes `start`!
        let stalled_op_id = uuid::Uuid::now_v7();
        {
            let mut db = pool.get().await.map_err(|e| e.to_string())?;
            let tx = db.transaction().await.map_err(|e| e.to_string())?;
            tx.execute(
                "INSERT INTO public.sdk_gateway_operations(
                    id,connection_id,deployment_id,tenant_id,owner_user_id,expected_revision,
                    auth_generation,from_generation,to_generation,state,candidate_secret_id,
                    token_admitted_at,created_at,updated_at,completed_at
                 ) VALUES ($1,$2,$3,$4,$5,1,$6,3,4,'pending',NULL,NULL,
                           clock_timestamp() - interval '61 seconds',
                           clock_timestamp() - interval '61 seconds',NULL)",
                &[
                    &stalled_op_id,
                    &conn_a_uuid,
                    &prepared.auth_context().deployment().as_str(),
                    &prepared.auth_context().tenant().as_str(),
                    &prepared.auth_context().actor().as_str(),
                    &i64::try_from(init_auth_gen).unwrap(),
                ],
            )
            .await
            .map_err(|e| e.to_string())?;
            tx.execute(
                "UPDATE public.sdk_gateway_connections \
                 SET state='rotation_pending', pending_operation_id=$2 WHERE id=$1",
                &[&conn_a_uuid, &stalled_op_id],
            )
            .await
            .map_err(|e| e.to_string())?;
            tx.commit().await.map_err(|e| e.to_string())?;
        }
        let list_stalled = list_connections(protocol, &mut all_bodies).await?;
        checked_eq!(list_stalled["connections"][0]["state"], "rotation_pending");
        checked_eq!(list_stalled["connections"][0]["needsLogin"], true);

        let conn_a_4 = run_happy_login(protocol, "Ignored Name 3", &mut all_bodies).await?;
        checked_eq!(conn_a_4, conn_a);
        {
            let db = pool.get().await.map_err(|e| e.to_string())?;
            let row = db
                .query_one(
                    "SELECT revision, credential_generation, state, pending_operation_id \
                     FROM public.sdk_gateway_connections WHERE id = $1",
                    &[&conn_a_uuid],
                )
                .await
                .map_err(|e| e.to_string())?;
            checked_eq!(row.get::<_, i64>("revision"), 1);
            checked_eq!(row.get::<_, i64>("credential_generation"), 5);
            checked_eq!(row.get::<_, String>("state"), "ready");
            checked_eq!(row.get::<_, Option<uuid::Uuid>>("pending_operation_id"), None);
            let op_row = db
                .query_one(
                    "SELECT state, completed_at IS NOT NULL AS done \
                     FROM public.sdk_gateway_operations WHERE id = $1",
                    &[&stalled_op_id],
                )
                .await
                .map_err(|e| e.to_string())?;
            checked_eq!(op_row.get::<_, String>("state"), "cleared");
            checked!(op_row.get::<_, bool>("done"));
            let active_secrets: i64 = db
                .query_one(
                    "SELECT count(*) FROM public.sdk_gateway_secrets \
                     WHERE connection_id = $1 AND retired_at IS NULL",
                    &[&conn_a_uuid],
                )
                .await
                .map_err(|e| e.to_string())?
                .get(0);
            checked_eq!(active_secrets, 1);
        }
        let (done_rot, _) = start_from_persisted_snapshot(run1_id, thread1.as_str(), run1_fencing)
            .await?
            .map_err(|e| format!("recheck after stalled rotation_pending reauth failed: {e}"))?;
        checked!(done_rot);

        // 2d. `auth_required` + advanced actor `auth_generation`:
        // Check `needsLogin == true` both for `ready` with stale auth_generation AND for `auth_required`.
        let next_auth_gen = init_auth_gen + 1;
        {
            let db = pool.get().await.map_err(|e| e.to_string())?;
            db.execute(
                "UPDATE public.users SET auth_generation = $1 WHERE id = $2",
                &[
                    &i64::try_from(next_auth_gen).unwrap(),
                    &prepared.auth_context().actor().as_str(),
                ],
            )
            .await
            .map_err(|e| e.to_string())?;
        }
        // Rebind window with the advanced actor auth_generation.
        let bumped_auth = AuthContextBuilder::from_verified_session(
            prepared.auth_context().deployment().clone(),
            prepared.auth_context().tenant().clone(),
            prepared.auth_context().actor().clone(),
            AuthGeneration::new(next_auth_gen),
            true,
        )
        .with_roles([Role::Admin, Role::User])
        .build();
        protocol.unbind_window("main").map_err(|e| e.to_string())?;
        protocol
            .bind_window("main", bumped_auth, Some(Duration::from_secs(120)))
            .map_err(|e| e.to_string())?;

        // `ready` with stale auth_generation -> `needsLogin == true`!
        let list_stale_gen = list_connections(protocol, &mut all_bodies).await?;
        checked_eq!(list_stale_gen["connections"][0]["state"], "ready");
        checked_eq!(list_stale_gen["connections"][0]["needsLogin"], true);

        // Now mark `auth_required` -> `needsLogin == true`!
        {
            let db = pool.get().await.map_err(|e| e.to_string())?;
            db.execute(
                "UPDATE public.sdk_gateway_connections \
                 SET state='auth_required', current_secret_id=NULL, pending_operation_id=NULL \
                 WHERE id = $1",
                &[&conn_a_uuid],
            )
            .await
            .map_err(|e| e.to_string())?;
        }
        let list_auth_req = list_connections(protocol, &mut all_bodies).await?;
        checked_eq!(list_auth_req["connections"][0]["state"], "auth_required");
        checked_eq!(list_auth_req["connections"][0]["needsLogin"], true);

        // Re-login `acct-reauth` -> SAME conn_a, rev=1, cred_gen=6, auth_generation updated!
        let conn_a_5 = run_happy_login(protocol, "Ignored Name 4", &mut all_bodies).await?;
        checked_eq!(conn_a_5, conn_a);
        {
            let db = pool.get().await.map_err(|e| e.to_string())?;
            let row = db
                .query_one(
                    "SELECT revision, credential_generation, auth_generation, state \
                     FROM public.sdk_gateway_connections WHERE id = $1",
                    &[&conn_a_uuid],
                )
                .await
                .map_err(|e| e.to_string())?;
            checked_eq!(row.get::<_, i64>("revision"), 1);
            checked_eq!(row.get::<_, i64>("credential_generation"), 6);
            checked_eq!(
                row.get::<_, i64>("auth_generation"),
                i64::try_from(next_auth_gen).unwrap()
            );
            checked_eq!(row.get::<_, String>("state"), "ready");
        }
        // Old snapshot (from old `init_auth_gen`) is NOW INVALID (`start` rejected, ZERO model POSTs)!
        let posts_before_stale_snap = tls
            .captures()?
            .into_iter()
            .filter(|c| c["path"] == "/api/v4/managed-models/claude-sonnet-4/anthropic")
            .count();
        let old_snap_after_bump =
            start_from_persisted_snapshot(run1_id, thread1.as_str(), run1_fencing).await?;
        checked!(old_snap_after_bump.is_err());
        let posts_after_stale_snap = tls
            .captures()?
            .into_iter()
            .filter(|c| c["path"] == "/api/v4/managed-models/claude-sonnet-4/anthropic")
            .count();
        checked_eq!(posts_after_stale_snap, posts_before_stale_snap);

        // Release run1's background hold and hold run2's initial model POST instead.
        tls.write_config(&json!({
            "account_id": "acct-reauth",
            "org_id": "org-1",
            "client_id": "client-reauth-2",
            "access_token": "ACCESS_REAUTH_2",
            "refresh_token": "REFRESH_REAUTH_2",
            "hold_catalog": false,
            "fail_catalog": false,
            "hold_model_prompt": "Re-accepted unchanged selection"
        }))?;

        // Re-accepting with the UNCHANGED v2 selection (`conn_a`, rev 1, same `model_a_id`, cat rev 1)
        // SUCCEEDS!
        let thread2 = ThreadIdentity::new(prepared.auth_context().deployment())
            .mint_from_entropy([0x22; 16]);
        let run2_id = "r490-post-auth-req-run-2";
        let accept2 = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    &format!("/api/threads/{}/runs", thread2.as_str()),
                    json!({
                        "runId": run2_id,
                        "botId": "desktop-assistant",
                        "anchor": {"kind": "direct_bot"},
                        "message": "Re-accepted unchanged selection",
                        "modelSelection": {
                            "schemaVersion": 2,
                            "source": "sdk_gateway",
                            "connectionId": conn_a,
                            "expectedConnectionRevision": 1,
                            "modelId": model_a_id,
                            "expectedCatalogRevision": 1
                        }
                    })
                    .to_string()
                    .into_bytes(),
                ),
            )
            .await;
        checked_eq!(accept2.status(), StatusCode::CREATED);
        let run2_fencing = wait_run_running_fencing(run2_id).await?;
        let (done_reaccepted, _) =
            start_from_persisted_snapshot(run2_id, thread2.as_str(), run2_fencing)
                .await?
                .map_err(|e| format!("re-accepted unchanged selection start failed: {e}"))?;
        checked!(done_reaccepted);

        // 3. `organization_id` change bumps revision + 1 (`rev == 2`, `cred_gen == 7`)!
        tls.write_config(&json!({
            "account_id": "acct-reauth",
            "org_id": "org-2",
            "client_id": "client-reauth-3",
            "access_token": "ACCESS_REAUTH_3",
            "refresh_token": "REFRESH_REAUTH_3",
            "hold_catalog": false,
            "fail_catalog": false,
            "hold_model_prompt": "Re-accepted unchanged selection"
        }))?;
        let conn_a_org = run_happy_login(protocol, "Ignored Name 5", &mut all_bodies).await?;
        checked_eq!(conn_a_org, conn_a);
        {
            let db = pool.get().await.map_err(|e| e.to_string())?;
            let row = db
                .query_one(
                    "SELECT revision, credential_generation, organization_id \
                     FROM public.sdk_gateway_connections WHERE id = $1",
                    &[&conn_a_uuid],
                )
                .await
                .map_err(|e| e.to_string())?;
            checked_eq!(row.get::<_, i64>("revision"), 2);
            checked_eq!(row.get::<_, i64>("credential_generation"), 7);
            checked_eq!(
                row.get::<_, Option<String>>("organization_id").as_deref(),
                Some("org-2")
            );
        }

        // 4. Different account (`acct-other`) produces a NEW connection!
        tls.write_config(&json!({
            "account_id": "acct-other",
            "org_id": "org-other",
            "client_id": "client-other",
            "access_token": "ACCESS_OTHER",
            "refresh_token": "REFRESH_OTHER",
            "hold_catalog": false,
            "fail_catalog": false,
            "hold_model_prompt": "Re-accepted unchanged selection"
        }))?;
        let conn_b = run_happy_login(protocol, "Other Account", &mut all_bodies).await?;
        checked!(conn_b != conn_a);
        let conn_b_uuid = uuid::Uuid::parse_str(&conn_b).map_err(|e| e.to_string())?;

        // 5. Fresh (< 60s) `rotation_pending` -> `needsLogin == false`!
        let fresh_op_id = uuid::Uuid::now_v7();
        {
            let mut db = pool.get().await.map_err(|e| e.to_string())?;
            let tx = db.transaction().await.map_err(|e| e.to_string())?;
            tx.execute(
                "INSERT INTO public.sdk_gateway_operations(
                    id,connection_id,deployment_id,tenant_id,owner_user_id,expected_revision,
                    auth_generation,from_generation,to_generation,state,candidate_secret_id,
                    token_admitted_at,created_at,updated_at,completed_at
                 ) VALUES ($1,$2,$3,$4,$5,1,$6,1,2,'pending',NULL,NULL,
                           clock_timestamp(),clock_timestamp(),NULL)",
                &[
                    &fresh_op_id,
                    &conn_b_uuid,
                    &prepared.auth_context().deployment().as_str(),
                    &prepared.auth_context().tenant().as_str(),
                    &prepared.auth_context().actor().as_str(),
                    &i64::try_from(next_auth_gen).unwrap(),
                ],
            )
            .await
            .map_err(|e| e.to_string())?;
            tx.execute(
                "UPDATE public.sdk_gateway_connections \
                 SET state='rotation_pending', pending_operation_id=$2 WHERE id=$1",
                &[&conn_b_uuid, &fresh_op_id],
            )
            .await
            .map_err(|e| e.to_string())?;
            tx.commit().await.map_err(|e| e.to_string())?;
        }
        let list_fresh_rot = list_connections(protocol, &mut all_bodies).await?;
        let conn_b_entry = list_fresh_rot["connections"]
            .as_array()
            .and_then(|arr| arr.iter().find(|c| c["connectionId"] == conn_b))
            .ok_or("conn_b listed")?;
        checked_eq!(conn_b_entry["state"], "rotation_pending");
        checked_eq!(conn_b_entry["needsLogin"], false);

        // 6. `truncated == true` when actor has > 100 active connections (101 total -> returns 100)!
        let mut extra_ids = Vec::new();
        {
            let mut db = pool.get().await.map_err(|e| e.to_string())?;
            let tx = db.transaction().await.map_err(|e| e.to_string())?;
            for i in 0..99 {
                let cid = uuid::Uuid::now_v7();
                extra_ids.push(cid);
                let acct = format!("acct-extra-{i}");
                tx.execute(
                    "INSERT INTO public.sdk_gateway_connections(
                        id,deployment_id,tenant_id,owner_user_id,name,issuer,client_id,account_id,
                        organization_id,auth_contract_version,error_contract_version,enabled,revision,
                        credential_generation,auth_generation,state,current_secret_id,pending_operation_id,
                        created_at,updated_at,deleted_at
                     ) VALUES ($1,$2,$3,$4,'Extra',$5,'cli',$6,NULL,
                               2,1,true,1,1,$7,'missing',NULL,NULL,
                               clock_timestamp(),clock_timestamp(),NULL)",
                    &[
                        &cid,
                        &prepared.auth_context().deployment().as_str(),
                        &prepared.auth_context().tenant().as_str(),
                        &prepared.auth_context().actor().as_str(),
                        &origin,
                        &acct,
                        &i64::try_from(next_auth_gen).unwrap(),
                    ],
                )
                .await
                .map_err(|e| e.to_string())?;
            }
            tx.commit().await.map_err(|e| e.to_string())?;
        }
        let list_trunc = list_connections(protocol, &mut all_bodies).await?;
        checked_eq!(list_trunc["connections"].as_array().map(Vec::len), Some(100));
        checked_eq!(list_trunc["truncated"], true);

        // Clean up extra 99 rows so subsequent assertions stay focused.
        {
            let db = pool.get().await.map_err(|e| e.to_string())?;
            db.execute(
                "DELETE FROM public.sdk_gateway_connections WHERE id = ANY($1)",
                &[&extra_ids],
            )
            .await
            .map_err(|e| e.to_string())?;
        }

        // 7. Disconnect `conn_a` (wrong revision -> 409; right revision 2 -> 200 `not_attempted`,
        // zero `/oauth/desktop/revoke` calls; v2 accept & `start` rejected after disconnect)!
        let bad_rev = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    &format!("/api/me/sdk-gateway-connections/{conn_a}/disconnect"),
                    json!({ "expectedRevision": 1 }).to_string().into_bytes(),
                ),
            )
            .await;
        checked_eq!(bad_rev.status(), StatusCode::CONFLICT);

        let disc_a = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    &format!("/api/me/sdk-gateway-connections/{conn_a}/disconnect"),
                    json!({ "expectedRevision": 2 }).to_string().into_bytes(),
                ),
            )
            .await;
        checked_eq!(disc_a.status(), StatusCode::OK);
        let disc_a_json: Value =
            serde_json::from_slice(disc_a.body()).map_err(|e| e.to_string())?;
        checked_eq!(disc_a_json["connectionId"], conn_a);
        checked_eq!(disc_a_json["vendorRevocation"], "not_attempted");

        // Second disconnect on already-disconnected `conn_a` -> 404!
        let disc_again = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    &format!("/api/me/sdk-gateway-connections/{conn_a}/disconnect"),
                    json!({ "expectedRevision": 3 }).to_string().into_bytes(),
                ),
            )
            .await;
        checked_eq!(disc_again.status(), StatusCode::NOT_FOUND);

        // Disconnect `conn_b` (currently `rotation_pending`) via HTTP -> succeeds and clears op!
        let disc_b = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    &format!("/api/me/sdk-gateway-connections/{conn_b}/disconnect"),
                    json!({ "expectedRevision": 1 }).to_string().into_bytes(),
                ),
            )
            .await;
        checked_eq!(disc_b.status(), StatusCode::OK);
        {
            let db = pool.get().await.map_err(|e| e.to_string())?;
            let op_state: String = db
                .query_one(
                    "SELECT state FROM public.sdk_gateway_operations WHERE id = $1",
                    &[&fresh_op_id],
                )
                .await
                .map_err(|e| e.to_string())?
                .get(0);
            checked_eq!(op_state, "cleared");
        }

        // Zero vendor revocation HTTP calls!
        let revoke_calls = tls
            .captures()?
            .into_iter()
            .filter(|c| c["path"] == "/oauth/desktop/revoke")
            .count();
        checked_eq!(revoke_calls, 0);

        // After disconnect: v2 accept with `conn_a` is rejected, AND `start` on `run2_id` is rejected
        // with ZERO new model POSTs!
        let model_posts_before = tls
            .captures()?
            .into_iter()
            .filter(|c| c["path"] == "/api/v4/managed-models/claude-sonnet-4/anthropic")
            .count();
        let thread3 = ThreadIdentity::new(prepared.auth_context().deployment())
            .mint_from_entropy([0x23; 16]);
        let accept_after_disc = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    &format!("/api/threads/{}/runs", thread3.as_str()),
                    json!({
                        "runId": "r490-after-disconnect",
                        "botId": "desktop-assistant",
                        "anchor": {"kind": "direct_bot"},
                        "message": "Should be rejected",
                        "modelSelection": {
                            "schemaVersion": 2,
                            "source": "sdk_gateway",
                            "connectionId": conn_a,
                            "expectedConnectionRevision": 2,
                            "modelId": model_a_id,
                            "expectedCatalogRevision": 1
                        }
                    })
                    .to_string()
                    .into_bytes(),
                ),
            )
            .await;
        checked!(accept_after_disc.status().is_client_error());
        let start_after_disc =
            start_from_persisted_snapshot(run2_id, thread2.as_str(), run2_fencing).await?;
        checked!(start_after_disc.is_err());
        let model_posts_after = tls
            .captures()?
            .into_iter()
            .filter(|c| c["path"] == "/api/v4/managed-models/claude-sonnet-4/anthropic")
            .count();
        checked_eq!(model_posts_after, model_posts_before);

        // 8. Re-login SAME account (`acct-reauth`) AFTER disconnect -> brand NEW `connectionId`!
        tls.write_config(&json!({
            "account_id": "acct-reauth",
            "org_id": "org-2",
            "client_id": "client-reauth-after-disc",
            "access_token": "ACCESS_REAUTH_NEW",
            "refresh_token": "REFRESH_REAUTH_NEW",
            "hold_catalog": false,
            "fail_catalog": false
        }))?;
        let conn_c = run_happy_login(protocol, "Fresh After Disconnect", &mut all_bodies).await?;
        checked!(conn_c != conn_a);
        checked!(conn_c != conn_b);
        let list_final = list_connections(protocol, &mut all_bodies).await?;
        checked_eq!(list_final["connections"].as_array().map(Vec::len), Some(1));
        checked_eq!(list_final["connections"][0]["connectionId"], conn_c);
        checked_eq!(list_final["connections"][0]["revision"], 1);
        checked_eq!(list_final["connections"][0]["name"], "Fresh After Disconnect");
        checked_eq!(list_final["connections"][0]["needsLogin"], false);

        Ok(())
    }
    .await;

    let tls_closed = tls.finish();
    let local_closed = fixture.finish().await;
    result.expect("reauth, org bump, needsLogin, truncated, and disconnect matrix");
    tls_closed.expect("owned TLS shutdown");
    local_closed.expect("local fixture shutdown");
}

struct OwnedLoginTls {
    root: PathBuf,
    child: Option<Child>,
    address: SocketAddr,
    ca: Vec<u8>,
    stdout_reader: Option<std::thread::JoinHandle<Result<Vec<u8>, String>>>,
    root_removed: bool,
}

impl OwnedLoginTls {
    fn new(label: &str) -> Result<Self, String> {
        let interpreter = PathBuf::from(
            std::env::var_os("OPENBOT_TEST_TLS_PYTHON")
                .ok_or("OPENBOT_TEST_TLS_PYTHON required")?,
        );
        let root = std::env::temp_dir().join(format!(
            "openmybot-sdk-login-tls-{label}-{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir(&root).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| e.to_string())?;
        }
        let child = Command::new(&interpreter)
            .args(["-I", "-u", "-c", PYTHON_LOGIN_TLS])
            .arg(&root)
            .args([TEST_CA, TEST_LEAF, TEST_KEY])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| e.to_string())?;
        let mut fixture = Self {
            root,
            child: Some(child),
            address: "127.0.0.1:0".parse().unwrap(),
            ca: Vec::new(),
            stdout_reader: None,
            root_removed: false,
        };
        let stdout = fixture
            .child
            .as_mut()
            .unwrap()
            .stdout
            .take()
            .ok_or("stdout missing")?;
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        fixture.stdout_reader = Some(std::thread::spawn(move || {
            let mut reader = std::io::BufReader::new(stdout);
            let mut line = String::new();
            reader
                .by_ref()
                .take(8193)
                .read_line(&mut line)
                .map_err(|e| e.to_string())?;
            tx.send(line).map_err(|e| e.to_string())?;
            let mut tail = Vec::new();
            reader
                .take(65537)
                .read_to_end(&mut tail)
                .map_err(|e| e.to_string())?;
            Ok(tail)
        }));
        let line = rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|e| format!("TLS startup failed: {e}"))?;
        let ready: Value = serde_json::from_str(&line).map_err(|e| e.to_string())?;
        let port = u16::try_from(ready["port"].as_u64().ok_or("port missing")?)
            .map_err(|_| "port invalid")?;
        fixture.address = SocketAddr::from(([127, 0, 0, 1], port));
        fixture.ca = serde_json::from_value(ready["ca"].clone()).map_err(|e| e.to_string())?;
        Ok(fixture)
    }

    fn origin(&self) -> String {
        format!("https://idp.test:{}", self.address.port())
    }

    fn openai_base(&self) -> String {
        format!("https://idp.test:{}/v1", self.address.port())
    }

    fn dialer(&self) -> Result<SafeDialer, String> {
        SafeDialer::with_extra_roots(
            EgressPolicy::new(
                CidrAllowlist::parse_exact(["127.0.0.1/32"]).map_err(|e| e.to_string())?,
            ),
            Arc::new(OwnedDns(self.address)),
            [self.ca.clone().into()],
        )
        .map_err(|e| e.to_string())
    }

    fn write_config(&self, config: &Value) -> Result<(), String> {
        let tmp = self.root.join("config.json.tmp");
        std::fs::write(&tmp, config.to_string()).map_err(|e| e.to_string())?;
        std::fs::rename(tmp, self.root.join("config.json")).map_err(|e| e.to_string())
    }

    fn captures(&self) -> Result<Vec<Value>, String> {
        let path = self.root.join("captures.jsonl");
        if !path.exists() {
            return Ok(Vec::new());
        }
        let contents = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        contents
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|line| serde_json::from_str(line).map_err(|e| e.to_string()))
            .collect()
    }

    fn finish(mut self) -> Result<(), String> {
        let _ = self.write_config(&json!({"hold_catalog": false, "fail_catalog": false}));
        let child = self.child.as_mut().ok_or("child missing")?;
        child
            .stdin
            .as_mut()
            .ok_or("stdin missing")?
            .write_all(b"x")
            .map_err(|e| e.to_string())?;
        drop(child.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                require(status.success(), "TLS child non-zero exit")?;
                break;
            }
            if Instant::now() >= deadline {
                return Err("TLS child did not stop".to_owned());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(self.child.take());
        let tail = self
            .stdout_reader
            .take()
            .ok_or("reader missing")?
            .join()
            .map_err(|_| "reader panicked")??;
        let stopped: Value = serde_json::from_slice(&tail).map_err(|e| e.to_string())?;
        require(stopped["stopped"] == true, "TLS stop marker missing")?;
        std::fs::remove_dir_all(&self.root).map_err(|e| e.to_string())?;
        self.root_removed = true;
        Ok(())
    }
}

impl Drop for OwnedLoginTls {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(reader) = self.stdout_reader.take() {
            let _ = reader.join();
        }
        if !self.root_removed {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
}

struct OwnedDns(SocketAddr);
#[async_trait]
impl DnsResolver for OwnedDns {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, DnsUnavailable> {
        if host == "idp.test" && port == self.0.port() {
            Ok(vec![self.0])
        } else {
            Err(DnsUnavailable)
        }
    }
}

const PYTHON_LOGIN_TLS: &str = r#"
import base64,http.server,json,os,pathlib,ssl,sys,threading,time
root=pathlib.Path(sys.argv[1]); os.umask(0o077)
ca,leaf,key=[base64.b64decode(x,validate=True) for x in sys.argv[2:5]]
def pem(kind,data): return ('-----BEGIN '+kind+'-----\n'+base64.encodebytes(data).decode()+'-----END '+kind+'-----\n')
(root/'leaf.pem').write_text(pem('CERTIFICATE',leaf)); (root/'key.pem').write_text(pem('PRIVATE KEY',key))
stop=threading.Event(); lock=threading.Lock()
def stopping(): sys.stdin.buffer.read(1); stop.set()
thread=threading.Thread(target=stopping); thread.start()
def load_cfg():
    p=root/'config.json'
    if not p.exists(): return {}
    try: return json.loads(p.read_text())
    except Exception: return {}
def anthropic_sse():
    frames=[
        ('message_start',{'type':'message_start','message':{'id':'msg-sdk-094','type':'message','role':'assistant','content':[],'usage':{'input_tokens':10,'output_tokens':1}}}),
        ('content_block_start',{'type':'content_block_start','index':0,'content_block':{'type':'text','text':''}}),
        ('content_block_delta',{'type':'content_block_delta','index':0,'delta':{'type':'text_delta','text':'Owned SDK Login v2 complete.'}}),
        ('content_block_stop',{'type':'content_block_stop','index':0}),
        ('message_delta',{'type':'message_delta','delta':{'stop_reason':'end_turn'},'usage':{'output_tokens':5}}),
        ('message_stop',{'type':'message_stop'}),
    ]
    return ''.join(f'event: {ev}\ndata: '+json.dumps(obj,separators=(',',':'))+'\n\n' for ev,obj in frames).encode()
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def record(self,body_obj=None):
        entry={'method':self.command,'path':self.path,'authorization':self.headers.get('Authorization'),'body':body_obj}
        with lock:
            with (root/'captures.jsonl').open('a') as f:
                f.write(json.dumps(entry,separators=(',',':'))+'\n'); f.flush()
    def send_json(self,code,obj):
        data=json.dumps(obj,separators=(',',':')).encode()
        self.send_response(code); self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(data))); self.send_header('Connection','close'); self.end_headers(); self.wfile.write(data); self.wfile.flush(); self.close_connection=True
    def do_GET(self):
        self.connection.settimeout(5)
        self.record()
        cfg=load_cfg()
        origin=f'https://idp.test:{self.server.server_port}'
        if self.path=='/.well-known/oauth-authorization-server/desktop':
            self.send_json(200,{'issuer':origin,'authorization_endpoint':origin+'/oauth/desktop/authorize','token_endpoint':origin+'/oauth/desktop/token','registration_endpoint':origin+'/oauth/desktop/register','revocation_endpoint':origin+'/oauth/desktop/revoke','scopes_supported':['ai','account'],'response_types_supported':['code'],'code_challenge_methods_supported':['S256'],'token_endpoint_auth_methods_supported':['none'],'grant_types_supported':['authorization_code','refresh_token'],'crabcode_auth_contract_version':2,'gateway_error_contract_version':1})
        elif self.path=='/api/oauth/profile':
            acct=cfg.get('account_id','acct-login-094')
            org=cfg.get('org_id','org-login-094')
            self.send_json(200,{'id':acct,'uuid':acct,'account':{'uuid':acct,'email':'must-not-persist@example.test'},'organization':{'uuid':org},'name':'Owned SDK User'})
        elif self.path.split('?')[0]=='/api/v4/managed-models':
            deadline=time.monotonic()+15
            while load_cfg().get('hold_catalog',False) and not stop.is_set():
                if time.monotonic()>=deadline: break
                time.sleep(0.02)
            if load_cfg().get('fail_catalog',False):
                self.send_json(500,{'error':'catalog_down'})
                return
            caps={'supports_thinking':False,'supports_adaptive_thinking':False,'supports_isp':False,'supports_web_search':False,'supports_tool_search':False,'supports_structured_output':False,'supports_effort':False,'supports_max_effort':False,'supports_fast_mode':False,'supports_auto_mode':False,'supports_1m_context':False,'supports_prompt_cache':True,'supports_cache_editing':False,'supports_token_efficient':False,'supports_redact_thinking':False,'max_input_tokens':2048,'max_output_tokens':256}
            self.send_json(200,{'code':0,'data':[{'id':'claude-sonnet-4','name':'Owned Claude Sonnet 4','provider':'anthropic','modelId':'upstream-claude-sonnet-4','maxTokens':4096,'isEnabled':True,'chatRuntimeSupported':True,'inputModalities':['text','image'],'capabilities':caps}]})
        else:
            self.send_json(404,{'error':'not_found'})
    def do_POST(self):
        self.connection.settimeout(5)
        n=int(self.headers.get('Content-Length','0'))
        raw=self.rfile.read(n) if n>0 else b''
        try: body_obj=json.loads(raw) if raw else None
        except Exception: body_obj=raw.decode('utf-8','replace')
        self.record(body_obj)
        cfg=load_cfg()
        if self.path=='/oauth/desktop/register':
            self.send_json(201,{'client_id':cfg.get('client_id','client-login-094')})
        elif self.path=='/oauth/desktop/token':
            self.send_json(200,{'access_token':cfg.get('access_token','QA_SDK_LOGIN_ACCESS_094'),'refresh_token':cfg.get('refresh_token','QA_SDK_LOGIN_REFRESH_094'),'token_type':'Bearer','expires_in':3600,'scope':'ai account'})
        elif self.path=='/api/v4/managed-models/claude-sonnet-4/anthropic':
            hold_prompt=cfg.get('hold_model_prompt')
            should_hold=False
            if hold_prompt and isinstance(body_obj,dict):
                auth_hdr=self.headers.get('Authorization','')
                if hold_prompt in json.dumps(body_obj) and auth_hdr in ('Bearer ACCESS_REAUTH_1','Bearer ACCESS_REAUTH_2'):
                    with lock:
                        held_key=f'held:{hold_prompt}'
                        if not getattr(self.server,'_held',set()).__contains__(held_key):
                            if not hasattr(self.server,'_held'): self.server._held=set()
                            self.server._held.add(held_key)
                            should_hold=True
            data=anthropic_sse()
            split_at=data.index(b'\n\n')+2
            head,tail=data[:split_at],data[split_at:]
            self.send_response(200); self.send_header('Content-Type','text/event-stream'); self.send_header('Content-Length',str(len(data))); self.send_header('Connection','close'); self.end_headers()
            self.wfile.write(head); self.wfile.flush()
            if should_hold:
                deadline=time.monotonic()+25
                while load_cfg().get('hold_model_prompt')==hold_prompt and not stop.is_set():
                    if time.monotonic()>=deadline: break
                    time.sleep(0.02)
            self.wfile.write(tail); self.wfile.flush(); self.close_connection=True
        else:
            self.send_json(404,{'error':'not_found'})
context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); context.load_cert_chain(root/'leaf.pem',root/'key.pem')
class Server(http.server.ThreadingHTTPServer):
    daemon_threads=True
    def get_request(self):
        raw,address=self.socket.accept(); raw.settimeout(5)
        try: return context.wrap_socket(raw,server_side=True),address
        except BaseException: raw.close(); raise
server=Server(('127.0.0.1',0),Handler); server.timeout=.2
print(json.dumps({'port':server.server_port,'ca':list(ca)}),flush=True)
try:
    while not stop.is_set(): server.handle_request()
finally: server.server_close(); stop.set(); thread.join(timeout=2)
print(json.dumps({'stopped':True}),flush=True)
"#;

const TEST_CA: &str = "MIIBYTCCAROgAwIBAgIUV2Gyaxvee9eFEK3h9B3MJM3RdHMwBQYDK2VwMB0xGzAZBgNVBAMMEk9wZW5Cb3QgVzcgVGVzdCBDQTAgFw0yNjA4MjMxNzIxNTNaGA8yMTI2MDczMDE3MjE1M1owHTEbMBkGA1UEAwwST3BlbkJvdCBXNyBUZXN0IENBMCowBQYDK2VwAyEApgBzSV/LoqKcnUaH8XyHAyeVHmSdWzs/pG1QLsZtLXujYzBhMB0GA1UdDgQWBBRGuULlFEmfV4B1pDoFKLlyG87ckjAfBgNVHSMEGDAWgBRGuULlFEmfV4B1pDoFKLlyG87ckjAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAFBgMrZXADQQAhZqm1u2PwIPUkIhbQpjQhEbNUYoF2Abyx+fdXyy5b0QRLqnEK/8DY350B6fiQHd7a6BEa+qN+qhUQNauulgwB";
const TEST_LEAF: &str = "MIIBgDCCATKgAwIBAgIUWFITT9Bap6fPTrUyiQds6m7YbW4wBQYDK2VwMB0xGzAZBgNVBAMMEk9wZW5Cb3QgVzcgVGVzdCBDQTAgFw0yNjA4MjMxNzIxNTNaGA8yMTI2MDczMDE3MjE1M1owEzERMA8GA1UEAwwIaWRwLnRlc3QwKjAFBgMrZXADIQDUfQYU3Rio5WectHhNXvjIzi67mD9xT6HD7WzyBqMdIKOBizCBiDAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATATBgNVHREEDDAKgghpZHAudGVzdDAdBgNVHQ4EFgQU7WAFDj1TPql991Rys+6HvGt+f2kwHwYDVR0jBBgwFoAURrlC5RRJn1eAdaQ6BSi5chvO3JIwBQYDK2VwA0EAhqOV0ZqpgZsjy3YMiwb4D94mGVQmVikza22FtbWfcC2F4b1GV0YKYCOwdIN9ruFVxguKPy//7tlCnuSzoUzkBQ==";
const TEST_KEY: &str = "MC4CAQAwBQYDK2VwBCIEIIhvzdQUg5xdTDZfBbx3RK3yTMHjMv2r8AJ5/hgshUDa";
