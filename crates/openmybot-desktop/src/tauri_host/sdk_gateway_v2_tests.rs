//! Genuine Prepared Local SDK Gateway v2 assembly, capability readback, and full
//! `refresh -> list -> v2 send -> streaming readback` tests (`spec revision R489`).
#![cfg(all(feature = "desktop-local-runtime", target_os = "macos"))]

use super::*;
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
use openmybot_application::tenant::package::{
    LoadedTenantPackage, TenantPackageFiles, validate_tenant_package,
};
use openmybot_contracts::auth::{AuthContext, AuthContextBuilder, Role};
use openmybot_contracts::command::{
    AppEvent, SubscriptionRequest, ThreadRunEventKind, ThreadRunStarted,
};
use openmybot_contracts::engine::ENGINE_RELEASE_EPOCH;
use openmybot_contracts::ids::ActorId;
use openmybot_contracts::ids::thread::ThreadIdentity;
use openmybot_contracts::model_connections::ModelConnection;
use openmybot_contracts::recovery::{
    RecoveryAdmissionLease, RecoveryAdmissionPurpose, RecoveryAdmissionWitness, RestoreCohortRef,
};
use openmybot_contracts::request_binding::{
    GatewayAuthorizationCallbackUrlInvocation, GatewayAuthorizationCallbackUrlPort,
    GatewayAuthorizationCallbackUrlReceiver, GatewayAuthorizationHostObservation,
    GatewayAuthorizationHostTailFactory, GatewayAuthorizationHostTailWitness,
    GatewayAuthorizationHostTarget, GatewayAuthorizationSessionFacts, HostRequestBindingError,
    HostRequestBindingGuard, HostRequestBindingIdentity, HostRequestBindingKind,
    RequestBindingIssuer, RequestBindingOwnerLease, RequestBindingOwnerObservation,
    ServerSessionBindingIdentity, VerifiedHostRequestBinding,
};
use openmybot_contracts::runtime_capabilities::{
    RuntimeCapabilitiesResponse, RuntimeCapabilityId, RuntimeCapabilityReasonCode,
    RuntimeCapabilityState,
};
use openmybot_contracts::sdk_gateway_model_catalog::{
    SdkGatewayModelCatalogPage, SdkGatewayModelCatalogRefresh,
};
use openmybot_domain::vault::SecretBytes;
use openmybot_infra::auth::single_user::desktop_local::CurrentOsUserAppDataRoot;
use openmybot_infra::gateway_account::{GatewayAccountClient, GatewayDesktopMetadata};
use openmybot_infra::gateway_authority::{GatewayConnectionReceipt, PostgresGatewayAccounts};
use openmybot_infra::gateway_transport::{
    GatewayAttempt, GatewayFenceError, GatewayHttpAuthority, GatewayHttpOutcomes,
    GatewayHttpPermit, GatewayOAuthEndpoints, GatewayOAuthProfile, GatewayRequestDescriptor,
    GatewayRequestKind, GatewayTransportFactory, GatewayTransportLimits, VerifiedGatewayEndpoints,
};
use openmybot_infra::net::safe_http::{
    CidrAllowlist, DnsResolver, DnsUnavailable, EgressPolicy, SafeDialer,
};
use openmybot_infra::{
    GatewayAuthorizationCancellationToken, GatewayAuthorizationJournal,
    GatewayAuthorizationJournalRuntimeOwner,
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::future::Future;
use std::io::{BufRead as _, Read as _, Write as _};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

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
            concat!("sdk-v2 assertion: ", stringify!($condition)),
        )?
    };
}

macro_rules! checked_eq {
    ($actual:expr, $expected:expr) => {
        match (&$actual, &$expected) {
            (actual_val, expected_val) => {
                if actual_val != expected_val {
                    return Err(format!(
                        "sdk-v2 equality failed: {} ({:?}) != {} ({:?})",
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
        let path =
            std::env::temp_dir().join(format!("openmybot-sdk-v2-{label}-{}", uuid::Uuid::now_v7()));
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
                && before.ino() == after.ino()
                && before.uid() == after.uid()
                && before.mode() & 0o7777 == 0o700
                && after.mode() & 0o7777 == 0o700,
            "owned Local root canonicalization changed the original private inode",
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
        let removed = std::fs::remove_dir_all(&self.0);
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
        require(
            bin.is_absolute(),
            "owned PostgreSQL bin directory is not absolute",
        )?;
        let configuration = |option: &str| -> Result<String, String> {
            let output = Command::new(bin.join("pg_config"))
                .env("LC_ALL", "C")
                .env("LANG", "C")
                .arg(option)
                .stdin(Stdio::null())
                .output()
                .map_err(|_| "matching pg_config unavailable")?;
            require(
                output.status.success()
                    && output.stdout.len() <= 4096
                    && output.stderr.len() <= 4096,
                "owned pg_config failed or was unbounded",
            )?;
            String::from_utf8(output.stdout)
                .map(|value| value.trim().to_owned())
                .map_err(|_| "pg_config output invalid".to_owned())
        };
        require(
            configuration("--version")? == format!("PostgreSQL {POSTGRES_VERSION}"),
            "owned PG installation is not the exact pinned version",
        )?;
        let share = PathBuf::from(configuration("--sharedir")?);
        let library = PathBuf::from(configuration("--pkglibdir")?);
        let root = OwnedRoot::new("bundle")?;
        std::fs::create_dir(root.0.join("bin")).map_err(|error| error.to_string())?;
        std::fs::create_dir(root.0.join("share")).map_err(|error| error.to_string())?;
        std::fs::create_dir(root.0.join("lib")).map_err(|error| error.to_string())?;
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
            .map_err(|error| error.to_string())?;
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
            "files": files,
        });
        let bytes = serde_json::to_vec_pretty(&manifest).map_err(|error| error.to_string())?;
        std::fs::write(root.0.join("manifest.json"), &bytes).map_err(|error| error.to_string())?;
        let digest = PostgresBundleDigest::from_hex(&format!("{:x}", Sha256::digest(&bytes)))
            .map_err(|error| error.to_string())?;
        VerifiedPostgresBundle::open(&root.0, digest, &signing)
            .map_err(|error| error.to_string())?;
        Ok(Self {
            root,
            digest,
            signing,
        })
    }
    fn open(&self) -> Result<VerifiedPostgresBundle, String> {
        VerifiedPostgresBundle::open(&self.root.0, self.digest, &self.signing)
            .map_err(|error| error.to_string())
    }
}

fn copy_resources(
    source: &Path,
    destination: &Path,
    depth: usize,
    files: &mut usize,
    bytes: &mut u64,
) -> Result<(), String> {
    require(depth <= 32, "owned PG resource depth exceeded")?;
    let metadata = std::fs::symlink_metadata(source).map_err(|error| error.to_string())?;
    if metadata.is_dir() {
        std::fs::create_dir(destination).map_err(|error| error.to_string())?;
        for entry in std::fs::read_dir(source).map_err(|error| error.to_string())? {
            let entry = entry.map_err(|error| error.to_string())?;
            copy_resources(
                &entry.path(),
                &destination.join(entry.file_name()),
                depth + 1,
                files,
                bytes,
            )?;
        }
    } else {
        require(
            metadata.is_file() && *files < 8192,
            "owned PG resource is not regular or file budget exceeded",
        )?;
        *bytes = bytes
            .checked_add(metadata.len())
            .filter(|bytes| *bytes <= 2 * 1024 * 1024 * 1024)
            .ok_or("owned PG resource byte budget exceeded")?;
        std::fs::copy(source, destination).map_err(|error| error.to_string())?;
        *files += 1;
    }
    Ok(())
}

fn inventory_hashes(
    root: &Path,
    directory: &Path,
    files: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    for entry in std::fs::read_dir(directory).map_err(|error| error.to_string())? {
        let path = entry.map_err(|error| error.to_string())?.path();
        if std::fs::symlink_metadata(&path)
            .map_err(|error| error.to_string())?
            .is_dir()
        {
            inventory_hashes(root, &path, files)?;
        } else {
            let relative = path
                .strip_prefix(root)
                .map_err(|_| "owned inventory escaped root")?
                .to_str()
                .ok_or("owned inventory is not UTF-8")?
                .to_owned();
            let mut file = std::fs::File::open(&path).map_err(|error| error.to_string())?;
            let mut digest = Sha256::new();
            let mut buffer = [0_u8; 65_536];
            loop {
                let length = file.read(&mut buffer).map_err(|error| error.to_string())?;
                if length == 0 {
                    break;
                }
                digest.update(&buffer[..length]);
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
        "/controlled/sdk-v2-local-package".to_owned(),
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

struct LocalFixture {
    root: OwnedRoot,
    prepared: Option<PreparedDesktopLocalRuntime>,
    postmaster_pid: u32,
    postmaster_file: PathBuf,
}
impl LocalFixture {
    async fn new_with_budgets(
        bundle: &OwnedBundle,
        label: &str,
        tls: &OwnedTls,
        budgets: DesktopAgentBudgets,
    ) -> Result<Self, String> {
        let mut root = OwnedRoot::new(label)?;
        let assets = root.0.join("assets");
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
        let release = DesktopLocalReleaseInput::new(
            &assets,
            "openmybot",
            "main",
            bundle.open()?,
            ReviewedPostgresKeyStoreService::from_reviewed_release(
                "com.example.review.sdk-v2-scram",
            )
            .map_err(|e| e.to_string())?,
            ReviewedDesktopVaultKeyStoreService::from_reviewed_release(
                "com.example.review.sdk-v2-vault",
            )
            .map_err(|e| e.to_string())?,
            Arc::new(MemorySecretStore::default()),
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
        .with_test_sdk_gateway(tls.origin(), tls.dialer()?);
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
                        .ok_or("owned PID missing")?
                        .parse::<u32>()
                        .map_err(|_| "owned PID invalid")?;
                    require(pid > 1, "owned postmaster PID invalid")?;
                    pids.push((pid, path.join("postmaster.pid")));
                }
            }
            require(
                pids.len() == 1,
                "actual Prepared did not own exactly one postmaster",
            )?;
            pids.into_iter()
                .next()
                .ok_or_else(|| "owned postmaster identity missing".to_owned())
        }
        .await;
        match populated {
            Ok((postmaster_pid, postmaster_file)) => Ok(Self {
                root,
                prepared: Some(prepared),
                postmaster_pid,
                postmaster_file,
            }),
            Err(error) => {
                let cleaned = prepared.shutdown().await;
                if cleaned.is_ok() {
                    root.1 = true;
                }
                require(cleaned.is_ok(), "failed Prepared setup cleanup did not ACK")?;
                Err(error)
            }
        }
    }
    fn prepared(&self) -> &PreparedDesktopLocalRuntime {
        self.prepared
            .as_ref()
            .expect("owned Prepared already moved")
    }
    async fn finish(mut self) -> Result<(), String> {
        let closing_ok = match self.prepared.take() {
            Some(prepared) => prepared.shutdown().await.is_ok(),
            None => true,
        };
        self.root.1 = false;
        require(
            !owned_postmaster_live(self.postmaster_pid)? && !self.postmaster_file.exists(),
            "owned original postmaster or PID file survived shutdown",
        )?;
        require(closing_ok, "actual Prepared shutdown did not ACK")?;
        self.root.1 = true;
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
        .map_err(|_| "owned postmaster liveness observation failed".to_owned())
}

fn json_request(method: Method, path: &str, body: Vec<u8>) -> Request<Vec<u8>> {
    Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .body(body)
        .expect("static request shape")
}

fn empty_get(path: &str) -> Request<Vec<u8>> {
    Request::builder()
        .method(Method::GET)
        .uri(path)
        .body(Vec::new())
        .expect("static GET shape")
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
            .get("cache-control")
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    serde_json::from_slice(response.body()).map_err(|error| error.to_string())
}

fn cap_status(
    reply: &RuntimeCapabilitiesResponse,
    id: RuntimeCapabilityId,
) -> (RuntimeCapabilityState, RuntimeCapabilityReasonCode) {
    let entry = reply
        .capabilities()
        .iter()
        .find(|entry| entry.id() == id)
        .expect("closed 13-capability vector");
    (entry.state(), entry.reason_code())
}

#[derive(Default)]
struct Outcomes(Mutex<Vec<GatewayAttempt>>);
impl GatewayHttpOutcomes for Outcomes {
    fn started(&self, attempt: GatewayAttempt) {
        self.0.lock().unwrap().push(attempt);
    }
}

struct DiscoveryPermit;
#[async_trait]
impl GatewayHttpPermit for DiscoveryPermit {
    async fn release_after_headers(self: Box<Self>) -> Result<(), GatewayFenceError> {
        Ok(())
    }
}

struct DiscoveryOnlyAuthority;
#[async_trait]
impl GatewayHttpAuthority for DiscoveryOnlyAuthority {
    async fn before_request(
        &self,
        request: GatewayRequestDescriptor,
        _cancel: GatewayAuthorizationCancellationToken,
    ) -> Result<Box<dyn GatewayHttpPermit>, GatewayFenceError> {
        match request.kind() {
            GatewayRequestKind::OAuthDiscovery => Ok(Box::new(DiscoveryPermit)),
            _ => Err(GatewayFenceError::Refused),
        }
    }
}

#[derive(Default)]
struct CallbackUrlCapture(Mutex<Option<String>>);
impl GatewayAuthorizationCallbackUrlReceiver for CallbackUrlCapture {
    fn accept_url(&self, url: &str) -> Result<(), HostRequestBindingError> {
        let mut slot = self.0.lock().unwrap();
        if slot.is_some() {
            return Err(HostRequestBindingError::Unavailable);
        }
        *slot = Some(url.to_owned());
        Ok(())
    }
}

struct EnrollmentHostState {
    pool: openmybot_infra::db::pool::DatabasePool,
    journal: OnceLock<Weak<GatewayAuthorizationJournal>>,
    callback_sink: Arc<CallbackUrlCapture>,
    expected_auth: AuthContext,
}

#[derive(Clone)]
struct EnrollmentHostTail {
    state: Weak<EnrollmentHostState>,
    owner: RequestBindingOwnerObservation,
    issuer: RequestBindingIssuer,
    original: AuthContext,
}

impl GatewayAuthorizationHostTailFactory for EnrollmentHostTail {
    fn witness(
        &self,
        auth: &AuthContext,
        session: Option<GatewayAuthorizationSessionFacts>,
        deadline: Instant,
    ) -> Result<Box<dyn GatewayAuthorizationHostTailWitness>, HostRequestBindingError> {
        if session.is_none() {
            return Err(HostRequestBindingError::NotCurrent);
        }
        self.verify_current(auth, deadline)?;
        Ok(Box::new(self.clone()))
    }
}

impl GatewayAuthorizationHostTailWitness for EnrollmentHostTail {
    fn verify_current(
        &self,
        auth: &AuthContext,
        deadline: Instant,
    ) -> Result<(), HostRequestBindingError> {
        if Instant::now() >= deadline || !self.owner.is_current() || auth != &self.original {
            return Err(HostRequestBindingError::NotCurrent);
        }
        let binding = auth
            .request_binding()
            .ok_or(HostRequestBindingError::Missing)?;
        if !self.issuer.owns_identity(binding.identity()) {
            return Err(HostRequestBindingError::NotCurrent);
        }
        let state = self
            .state
            .upgrade()
            .ok_or(HostRequestBindingError::NotCurrent)?;
        let journal = state
            .journal
            .get()
            .and_then(Weak::upgrade)
            .ok_or(HostRequestBindingError::Unavailable)?;
        if !journal.matches_pool_scope(&state.pool, auth.deployment(), auth.tenant()) {
            return Err(HostRequestBindingError::Unavailable);
        }
        Ok(())
    }
}

struct EnrollmentCallbackPort {
    state: Weak<EnrollmentHostState>,
    owner: RequestBindingOwnerObservation,
    issuer: RequestBindingIssuer,
    identity: HostRequestBindingIdentity,
    original: AuthContext,
}

impl GatewayAuthorizationCallbackUrlPort for EnrollmentCallbackPort {
    fn handoff(
        &self,
        auth: &AuthContext,
        target: &dyn GatewayAuthorizationHostTarget,
        invocation: GatewayAuthorizationCallbackUrlInvocation<'_>,
        deadline: Instant,
    ) -> Result<(), HostRequestBindingError> {
        if Instant::now() >= deadline
            || !self.owner.is_current()
            || auth != &self.original
            || !target.matches_auth(auth)
        {
            return Err(HostRequestBindingError::NotCurrent);
        }
        let state = self
            .state
            .upgrade()
            .ok_or(HostRequestBindingError::NotCurrent)?;
        invocation.deliver_to(&self.issuer, &self.identity, state.callback_sink.as_ref())
    }
}

struct EnrollmentNormalAdmission(AuthContext);
impl RecoveryAdmissionWitness for EnrollmentNormalAdmission {
    fn purpose(&self) -> RecoveryAdmissionPurpose {
        RecoveryAdmissionPurpose::Normal
    }
    fn verify_current_before(
        &self,
        _binding: &VerifiedHostRequestBinding,
        auth: &AuthContext,
        deadline: Instant,
    ) -> Result<(), HostRequestBindingError> {
        if Instant::now() >= deadline {
            return Err(HostRequestBindingError::Unavailable);
        }
        if auth == &self.0 {
            Ok(())
        } else {
            Err(HostRequestBindingError::NotCurrent)
        }
    }
    fn restore_cohort(&self) -> Option<RestoreCohortRef> {
        None
    }
}

struct EnrollmentHostGuard {
    state: Weak<EnrollmentHostState>,
    owner: RequestBindingOwnerObservation,
    issuer: RequestBindingIssuer,
}

impl HostRequestBindingGuard for EnrollmentHostGuard {
    fn borrow_recovery_admission_before<'a>(
        &'a self,
        _binding: &'a VerifiedHostRequestBinding,
        auth: &'a AuthContext,
        deadline: Instant,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<RecoveryAdmissionLease<'a>, HostRequestBindingError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            if Instant::now() >= deadline || !self.owner.is_current() {
                return Err(HostRequestBindingError::Unavailable);
            }
            let state = self
                .state
                .upgrade()
                .ok_or(HostRequestBindingError::NotCurrent)?;
            if &state.expected_auth != auth {
                return Err(HostRequestBindingError::NotCurrent);
            }
            Ok(Box::new(EnrollmentNormalAdmission(auth.clone())) as RecoveryAdmissionLease<'a>)
        })
    }

    fn borrow_gateway_authorization_host_before<'a>(
        &'a self,
        auth: &'a AuthContext,
        target: &'a dyn GatewayAuthorizationHostTarget,
        deadline: Instant,
    ) -> Result<GatewayAuthorizationHostObservation<'a>, HostRequestBindingError> {
        if !self.owner.is_current() || Instant::now() >= deadline || !target.matches_auth(auth) {
            return Err(HostRequestBindingError::NotCurrent);
        }
        let state = self
            .state
            .upgrade()
            .ok_or(HostRequestBindingError::NotCurrent)?;
        if &state.expected_auth != auth {
            return Err(HostRequestBindingError::NotCurrent);
        }
        let journal = state
            .journal
            .get()
            .and_then(Weak::upgrade)
            .ok_or(HostRequestBindingError::Unavailable)?;
        if !journal.matches_pool_scope(&state.pool, auth.deployment(), auth.tenant()) {
            return Err(HostRequestBindingError::Unavailable);
        }
        let binding = auth
            .request_binding()
            .ok_or(HostRequestBindingError::Missing)?;
        if binding.kind() != HostRequestBindingKind::ServerSession
            || !self.issuer.owns_identity(binding.identity())
        {
            return Err(HostRequestBindingError::NotCurrent);
        }
        let epoch = self
            .issuer
            .borrow_server_session_epoch(binding.identity())?;
        let tail = EnrollmentHostTail {
            state: self.state.clone(),
            owner: self.owner.clone(),
            issuer: self.issuer.clone(),
            original: auth.clone(),
        };
        GatewayAuthorizationHostObservation::with_callback_port(
            HostRequestBindingKind::ServerSession,
            binding.identity().clone(),
            Some(epoch),
            Box::new(tail),
            Box::new(EnrollmentCallbackPort {
                state: self.state.clone(),
                owner: self.owner.clone(),
                issuer: self.issuer.clone(),
                identity: binding.identity().clone(),
                original: auth.clone(),
            }),
        )
    }

    fn verify_current<'a>(
        &'a self,
        auth: &'a AuthContext,
    ) -> Pin<Box<dyn Future<Output = Result<(), HostRequestBindingError>> + Send + 'a>> {
        self.verify_current_before(auth, Instant::now() + Duration::from_secs(5))
    }

    fn verify_current_before<'a>(
        &'a self,
        auth: &'a AuthContext,
        deadline: Instant,
    ) -> Pin<Box<dyn Future<Output = Result<(), HostRequestBindingError>> + Send + 'a>> {
        Box::pin(async move {
            if !self.owner.is_current() || Instant::now() >= deadline {
                return Err(HostRequestBindingError::NotCurrent);
            }
            let state = self
                .state
                .upgrade()
                .ok_or(HostRequestBindingError::NotCurrent)?;
            if &state.expected_auth != auth {
                return Err(HostRequestBindingError::NotCurrent);
            }
            Ok(())
        })
    }
}

async fn fetch_desktop_metadata(
    tls: &OwnedTls,
    origin: &str,
) -> Result<GatewayDesktopMetadata, String> {
    let oauth = GatewayOAuthEndpoints::new(
        GatewayOAuthProfile::Desktop,
        &format!("{origin}/oauth/desktop/register"),
        &format!("{origin}/oauth/desktop/token"),
        Some(&format!("{origin}/oauth/desktop/revoke")),
    )
    .map_err(|e| e.to_string())?;
    let factory = GatewayTransportFactory::new(
        tls.dialer()?,
        VerifiedGatewayEndpoints::new(origin, None, Some(oauth)).map_err(|e| e.to_string())?,
        GatewayTransportLimits::new(Duration::from_secs(10), 65536).map_err(|e| e.to_string())?,
    );
    let transport = factory
        .for_operation(
            Arc::new(DiscoveryOnlyAuthority),
            Arc::new(Outcomes::default()),
            tokio::time::Instant::now() + Duration::from_secs(15),
            Duration::from_secs(2),
        )
        .map_err(|e| e.to_string())?;
    GatewayAccountClient::new(origin, transport)
        .map_err(|e| e.to_string())?
        .fetch_metadata(GatewayAuthorizationCancellationToken::new())
        .await
        .map_err(|e| e.to_string())
}

async fn enroll_ready_sdk_connection(
    prepared: &PreparedDesktopLocalRuntime,
    tls: &OwnedTls,
    accounts: &PostgresGatewayAccounts,
    origin: &str,
) -> Result<GatewayConnectionReceipt, String> {
    let local_auth = prepared.auth_context();
    let session_id = format!("owned-enroll-session-{}", uuid::Uuid::now_v7());
    let session_token = format!("owned-enroll-token-{}", uuid::Uuid::now_v7());
    let generation = local_auth.auth_generation();
    let raw_gen = i64::try_from(generation.get()).map_err(|e| e.to_string())?;
    let created_at: time::OffsetDateTime = {
        let client = prepared.pool().get().await.map_err(|e| e.to_string())?;
        let row = client
            .query_one(
                "INSERT INTO public.sessions(id,user_id,token,expires_at,ip_address,user_agent,created_at,updated_at,auth_generation)
                 VALUES ($1,$2,$3,clock_timestamp() + interval '1 hour',NULL,NULL,clock_timestamp(),clock_timestamp(),$4)
                 RETURNING created_at",
                &[
                    &session_id,
                    &local_auth.actor().as_str(),
                    &session_token,
                    &raw_gen,
                ],
            )
            .await
            .map_err(|e| e.to_string())?;
        row.try_get(0).map_err(|e| e.to_string())?
    };

    let (owner_lease, issuer) =
        RequestBindingOwnerLease::for_trusted_host(HostRequestBindingKind::ServerSession);
    let base_auth = AuthContextBuilder::from_verified_session(
        local_auth.deployment().clone(),
        local_auth.tenant().clone(),
        ActorId::new(local_auth.actor().as_str()),
        generation,
        false,
    )
    .with_role(Role::Admin)
    .build();
    let callback_sink = Arc::new(CallbackUrlCapture::default());
    let state = Arc::new(EnrollmentHostState {
        pool: prepared.pool().clone(),
        journal: OnceLock::new(),
        callback_sink: callback_sink.clone(),
        expected_auth: base_auth.clone(),
    });
    let guard = Arc::new(EnrollmentHostGuard {
        state: Arc::downgrade(&state),
        owner: issuer.observation(),
        issuer: issuer.clone(),
    });
    let session_identity = ServerSessionBindingIdentity::from_verified_row(
        session_id.clone(),
        ActorId::new(local_auth.actor().as_str()),
        session_token,
        created_at,
        generation,
    );
    let binding = issuer
        .bind_server_session(&base_auth, session_identity, guard)
        .map_err(|e| format!("{e:?}"))?;
    let host_auth = base_auth
        .with_verified_request_binding(binding)
        .map_err(|e| format!("{e:?}"))?;

    let runtime_owner = Arc::new(
        GatewayAuthorizationJournalRuntimeOwner::new(
            prepared.pool().clone(),
            local_auth.deployment().clone(),
            local_auth.tenant().clone(),
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        )
        .map_err(|e| format!("{e:?}"))?,
    );
    let journal = Arc::new(
        GatewayAuthorizationJournal::new(
            prepared.pool().clone(),
            local_auth.deployment().clone(),
            local_auth.tenant().clone(),
            SecretBytes::new(vec![0x59; 32]),
            &runtime_owner,
        )
        .map_err(|e| format!("{e:?}"))?,
    );
    journal
        .enroll_host_issuer(&issuer)
        .map_err(|e| format!("{e:?}"))?;
    let _ = state.journal.set(Arc::downgrade(&journal));

    let enroll_result = async {
        let metadata = fetch_desktop_metadata(tls, origin).await?;
        let oauth = GatewayOAuthEndpoints::new(
            GatewayOAuthProfile::Desktop,
            &format!("{origin}/oauth/desktop/register"),
            &format!("{origin}/oauth/desktop/token"),
            Some(&format!("{origin}/oauth/desktop/revoke")),
        )
        .map_err(|e| e.to_string())?;
        let factory = GatewayTransportFactory::new(
            tls.dialer()?,
            VerifiedGatewayEndpoints::new(origin, None, Some(oauth))
                .map_err(|e| e.to_string())?,
            GatewayTransportLimits::new(Duration::from_secs(10), 65536)
                .map_err(|e| e.to_string())?,
        );
        let deadline = Instant::now() + Duration::from_secs(45);
        let wait_owner = journal
            .start_callback(
                &host_auth,
                metadata,
                GatewayAuthorizationCancellationToken::new(),
                deadline,
                &factory,
            )
            .await
            .map_err(|e| format!("{e:?}"))?;

        let authorize_url = callback_sink
            .0
            .lock()
            .unwrap()
            .clone()
            .ok_or("callback authorize URL not captured")?;
        let parsed_auth = url::Url::parse(&authorize_url).map_err(|e| e.to_string())?;
        let mut state_param = None;
        let mut redirect_uri = None;
        for (k, v) in parsed_auth.query_pairs() {
            if k == "state" {
                state_param = Some(v.into_owned());
            } else if k == "redirect_uri" {
                redirect_uri = Some(v.into_owned());
            }
        }
        let state_param = state_param.ok_or("missing state parameter")?;
        let redirect_parsed =
            url::Url::parse(&redirect_uri.ok_or("missing redirect_uri")?).map_err(|e| e.to_string())?;
        let callback_port = redirect_parsed.port().ok_or("missing callback port")?;
        let callback_url = format!(
            "http://127.0.0.1:{callback_port}/callback?state={state_param}&code=owned-sdk-code-093"
        );
        let python = tls.interpreter.clone();
        let wait_fut = journal.wait_callback(&host_auth, wait_owner);
        let deliver_fut = async move {
            tokio::process::Command::new(python)
                .args([
                    "-I",
                    "-c",
                    "import sys,urllib.request; urllib.request.urlopen(sys.argv[1],timeout=5).read()",
                    &callback_url,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await
                .map_err(|e| e.to_string())
                .and_then(|status| {
                    require(status.success(), "owned Python loopback callback GET failed")
                })
        };
        let (verified_res, delivered) = tokio::join!(wait_fut, deliver_fut);
        delivered?;
        let verified_code = verified_res.map_err(|e| format!("{e:?}"))?;
        let token_owner = journal
            .dispatch_token(&host_auth, verified_code, &factory)
            .await
            .map_err(|e| format!("{e:?}"))?;
        journal
            .enroll_token_owner(
                &host_auth,
                token_owner,
                accounts,
                "Owned Desktop SDK Account",
                Arc::new(Outcomes::default()),
            )
            .await
            .map_err(|e| format!("{e:?}"))
    }
    .await;

    owner_lease.close();
    drop(runtime_owner);
    if let Ok(client) = prepared.pool().get().await {
        let _ = client
            .execute("DELETE FROM public.sessions WHERE id = $1", &[&session_id])
            .await;
    }
    enroll_result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Root-owned pinned PG17 bundle and Python SSL; genuine Prepared Local SDK Gateway v2"]
async fn genuine_prepared_local_sdk_gateway_capabilities_and_full_refresh_list_v2_streaming_chain()
{
    let bundle = OwnedBundle::materialize().expect("owned pinned PG bundle");
    let tls = OwnedTls::new("sdk-v2").expect("owned pinned Python TLS fixture");
    let budgets = DesktopAgentBudgets::new(
        Some(Duration::from_secs(5)),
        Some(Duration::from_secs(120)),
        16_384,
    )
    .expect("valid budgets");
    let fixture = LocalFixture::new_with_budgets(&bundle, "sdk-v2-full", &tls, budgets)
        .await
        .expect("genuine Prepared Local startup");

    let result: Result<(), String> = async {
        let prepared = fixture.prepared();
        let protocol = prepared.protocol();
        let (accounts, assembled_origin) = prepared
            .sdk_gateway_accounts()
            .ok_or("Prepared Desktop Local did not assemble PostgresGatewayAccounts")?
            .clone();
        checked_eq!(assembled_origin, tls.origin());

        // 1. No connections: 5-level evaluation reports model_key_missing (no 503 / no provider_unproven),
        //    and model_selection_v2 ignores missing default model_key (reports configuration_missing).
        let caps = read_capabilities(protocol).await?;
        checked_eq!(
            cap_status(&caps, RuntimeCapabilityId::ModelSdkGateway),
            (
                RuntimeCapabilityState::Unconfigured,
                RuntimeCapabilityReasonCode::ModelKeyMissing
            )
        );
        checked_eq!(
            cap_status(&caps, RuntimeCapabilityId::ModelSelectionV2),
            (
                RuntimeCapabilityState::Unconfigured,
                RuntimeCapabilityReasonCode::ConfigurationMissing
            )
        );

        // 2. Enabled custom connection alone makes model_selection_v2 Ready while model_sdk_gateway stays model_key_missing.
        let create_custom = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    "/api/me/model-connections",
                    serde_json::to_vec(&json!({
                        "name": "Owned Custom V2",
                        "protocol": "openai_responses",
                        "endpoint": tls.openai_base(),
                        "model": "owned-custom-model",
                        "enabled": true,
                        "apiKey": "OWNED_CUSTOM_SYNTHETIC_KEY"
                    }))
                    .map_err(|e| e.to_string())?,
                ),
            )
            .await;
        checked_eq!(create_custom.status(), StatusCode::CREATED);
        let custom_conn: ModelConnection =
            serde_json::from_slice(create_custom.body()).map_err(|e| e.to_string())?;
        let custom_uuid = uuid::Uuid::parse_str(&custom_conn.id).map_err(|e| e.to_string())?;

        let caps = read_capabilities(protocol).await?;
        checked_eq!(
            cap_status(&caps, RuntimeCapabilityId::ModelSelectionV2),
            (
                RuntimeCapabilityState::Ready,
                RuntimeCapabilityReasonCode::CurrentChecksAvailable
            )
        );
        checked_eq!(
            cap_status(&caps, RuntimeCapabilityId::ModelSdkGateway),
            (
                RuntimeCapabilityState::Unconfigured,
                RuntimeCapabilityReasonCode::ModelKeyMissing
            )
        );

        // Disable the custom connection so subsequent v2 readiness comes solely from SDK Gateway.
        {
            let client = prepared.pool().get().await.map_err(|e| e.to_string())?;
            client
                .execute(
                    "UPDATE public.model_connections SET enabled = false WHERE id = $1",
                    &[&custom_uuid],
                )
                .await
                .map_err(|e| e.to_string())?;
        }
        let caps = read_capabilities(protocol).await?;
        checked_eq!(
            cap_status(&caps, RuntimeCapabilityId::ModelSelectionV2),
            (
                RuntimeCapabilityState::Unconfigured,
                RuntimeCapabilityReasonCode::ConfigurationMissing
            )
        );

        // 3. Enroll a real `ready` SDK connection via `enroll_token_owner` on owned TLS.
        //    Before catalog refresh (empty catalog): provider_unproven + model_selection_v2 unconfigured.
        let enrolled =
            enroll_ready_sdk_connection(prepared, &tls, &accounts, &assembled_origin).await?;
        let conn_uuid = enrolled.id();
        let conn_id_str = conn_uuid.to_string();

        let caps = read_capabilities(protocol).await?;
        checked_eq!(
            cap_status(&caps, RuntimeCapabilityId::ModelSdkGateway),
            (
                RuntimeCapabilityState::Unavailable,
                RuntimeCapabilityReasonCode::ProviderUnproven
            )
        );
        checked_eq!(
            cap_status(&caps, RuntimeCapabilityId::ModelSelectionV2),
            (
                RuntimeCapabilityState::Unconfigured,
                RuntimeCapabilityReasonCode::ConfigurationMissing
            )
        );

        // 4. Refresh catalog through Tauri host route -> both model_sdk_gateway and model_selection_v2 become Ready!
        let refresh_path = format!(
            "/api/me/sdk-gateway-connections/{conn_id_str}/model-catalog/refresh"
        );
        let refresh_res = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    &refresh_path,
                    serde_json::to_vec(&json!({
                        "expectedConnectionRevision": enrolled.revision()
                    }))
                    .map_err(|e| e.to_string())?,
                ),
            )
            .await;
        checked_eq!(refresh_res.status(), StatusCode::OK);
        let refresh_dto: SdkGatewayModelCatalogRefresh =
            serde_json::from_slice(refresh_res.body()).map_err(|e| e.to_string())?;
        checked_eq!(refresh_dto.total, 1);
        checked_eq!(refresh_dto.added, 1);
        checked_eq!(refresh_dto.rejected, 0);

        let caps = read_capabilities(protocol).await?;
        checked_eq!(
            cap_status(&caps, RuntimeCapabilityId::ModelSdkGateway),
            (
                RuntimeCapabilityState::Ready,
                RuntimeCapabilityReasonCode::CurrentChecksAvailable
            )
        );
        checked_eq!(
            cap_status(&caps, RuntimeCapabilityId::ModelSelectionV2),
            (
                RuntimeCapabilityState::Ready,
                RuntimeCapabilityReasonCode::CurrentChecksAvailable
            )
        );

        // 5. `refreshed_at` > 24 hours ago projects `provider_unproven`, and refreshing once more restores `ready`!
        {
            let client = prepared.pool().get().await.map_err(|e| e.to_string())?;
            client
                .execute(
                    "UPDATE public.sdk_gateway_model_catalogs
                     SET refreshed_at = clock_timestamp() - interval '25 hours'
                     WHERE connection_id = $1",
                    &[&conn_uuid],
                )
                .await
                .map_err(|e| e.to_string())?;
        }
        let caps = read_capabilities(protocol).await?;
        checked_eq!(
            cap_status(&caps, RuntimeCapabilityId::ModelSdkGateway),
            (
                RuntimeCapabilityState::Unavailable,
                RuntimeCapabilityReasonCode::ProviderUnproven
            )
        );
        checked_eq!(
            cap_status(&caps, RuntimeCapabilityId::ModelSelectionV2),
            (
                RuntimeCapabilityState::Ready,
                RuntimeCapabilityReasonCode::CurrentChecksAvailable
            )
        );

        let refresh_again = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    &refresh_path,
                    serde_json::to_vec(&json!({
                        "expectedConnectionRevision": enrolled.revision()
                    }))
                    .map_err(|e| e.to_string())?,
                ),
            )
            .await;
        checked_eq!(refresh_again.status(), StatusCode::OK);
        let caps = read_capabilities(protocol).await?;
        checked_eq!(
            cap_status(&caps, RuntimeCapabilityId::ModelSdkGateway),
            (
                RuntimeCapabilityState::Ready,
                RuntimeCapabilityReasonCode::CurrentChecksAvailable
            )
        );

        // 6. Full Tauri host chain: List -> v2 Send -> Tauri structured streaming readback!
        let list_res = protocol
            .handle("main", empty_get("/api/me/sdk-gateway-model-catalog"))
            .await;
        checked_eq!(list_res.status(), StatusCode::OK);
        let page: SdkGatewayModelCatalogPage =
            serde_json::from_slice(list_res.body()).map_err(|e| e.to_string())?;
        checked_eq!(page.models.len(), 1);
        let entry = &page.models[0];
        checked!(entry.enabled);
        checked_eq!(entry.connection_id, conn_id_str);
        checked_eq!(entry.model, "claude-sonnet-4");

        // Allow `remember` tool so the run exercises tool call + second streaming turn.
        let policy = openmybot_contracts::policy::ActionPolicyDocument {
            mode: openmybot_contracts::policy::ActionPolicyMode::Enforce,
            deny: vec![],
            allow: vec![
                r#"tool.name == "remember" && bot.id == "desktop-assistant" && actor.id == "desktop-local-user""#
                    .to_owned(),
            ],
        };
        prepared
            .application()
            .execute(
                prepared.auth_context().clone(),
                openmybot_contracts::command::AppCommand::SetActionPolicy { policy },
            )
            .await
            .map_err(|e| e.to_string())?;

        let selection = json!({
            "schemaVersion": 2,
            "source": "sdk_gateway",
            "connectionId": entry.connection_id,
            "expectedConnectionRevision": entry.connection_revision,
            "modelId": entry.model_id,
            "expectedCatalogRevision": entry.catalog_revision
        });
        let thread = ThreadIdentity::new(prepared.auth_context().deployment())
            .mint_from_entropy([0x53; 16]);
        let run_path = format!("/api/threads/{}/runs", thread.as_str());
        let send_res = protocol
            .handle(
                "main",
                json_request(
                    Method::POST,
                    &run_path,
                    serde_json::to_vec(&json!({
                        "runId": "owned-local-sdk-v2-run",
                        "botId": "desktop-assistant",
                        "anchor": {"kind": "direct_bot"},
                        "message": "Please remember the owned SDK v2 fact and confirm.",
                        "modelSelection": selection
                    }))
                    .map_err(|e| e.to_string())?,
                ),
            )
            .await;
        checked_eq!(send_res.status(), StatusCode::CREATED);
        let receipt: ThreadRunStarted =
            serde_json::from_slice(send_res.body()).map_err(|e| e.to_string())?;
        checked!(!receipt.replayed);

        // Open Tauri structured streaming subscription before releasing TLS model response gate!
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
        tls.release()?;

        let mut streamed_text = String::new();
        let mut completed_seen = false;
        let stream_deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        tokio::time::timeout_at(stream_deadline, async {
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
                                "SDK v2 run ended unexpectedly: {:?} payload={}",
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
        .map_err(|_| "Tauri structured stream timed out waiting for SDK v2 run".to_owned())??;

        drop(subscription);
        checked!(completed_seen);
        checked!(streamed_text.contains("Owned SDK Desktop v2 complete."));

        let conv_res = protocol
            .handle(
                "main",
                empty_get(&format!("/api/threads/{}/conversation", thread.as_str())),
            )
            .await;
        checked_eq!(conv_res.status(), StatusCode::OK);
        let conv: Value =
            serde_json::from_slice(conv_res.body()).map_err(|e| e.to_string())?;
        checked!(
            conv["messages"]
                .as_array()
                .is_some_and(|messages| messages.iter().any(|m| {
                    m.to_string().contains("Owned SDK Desktop v2 complete.")
                }))
        );

        // Verify persisted v2 snapshot & tool receipt & TLS request count.
        {
            let client = prepared.pool().get().await.map_err(|e| e.to_string())?;
            let snap_row = client
                .query_one(
                    "SELECT source, credential_policy, secret_id, account_subject, protocol, model
                     FROM openbot_internal.run_model_selection_v2_snapshots
                     WHERE run_id = $1",
                    &[&"owned-local-sdk-v2-run"],
                )
                .await
                .map_err(|e| e.to_string())?;
            checked_eq!(snap_row.get::<_, String>("source"), "sdk_gateway");
            checked_eq!(
                snap_row.get::<_, String>("credential_policy"),
                "sdk_gateway_strict_token_v1"
            );
            checked_eq!(snap_row.get::<_, Option<uuid::Uuid>>("secret_id"), None);
            checked_eq!(
                snap_row.get::<_, Option<String>>("account_subject").as_deref(),
                Some("acct-desktop-093")
            );
            checked_eq!(snap_row.get::<_, String>("protocol"), "anthropic_messages");
            checked_eq!(snap_row.get::<_, String>("model"), "claude-sonnet-4");
            let remember_count: i64 = client
                .query_one(
                    "SELECT count(*) FROM public.remember_effect_receipts WHERE run_id = $1",
                    &[&"owned-local-sdk-v2-run"],
                )
                .await
                .map_err(|e| e.to_string())?
                .get(0);
            checked_eq!(remember_count, 1);
        }
        let model_posts = tls
            .captures()?
            .into_iter()
            .filter(|c| c["path"] == "/api/v4/managed-models/claude-sonnet-4/anthropic")
            .count();
        checked_eq!(model_posts, 2);

        // 7. Verify remaining Desktop Local capability states against real PG rows (<24h catalog still present!):
        // (a) `ready` connection whose `issuer` != current origin -> `provider_expired` & v2 `unconfigured`.
        {
            let client = prepared.pool().get().await.map_err(|e| e.to_string())?;
            client
                .execute(
                    "UPDATE public.sdk_gateway_connections
                     SET issuer = 'https://other-gateway.example.test'
                     WHERE id = $1",
                    &[&conn_uuid],
                )
                .await
                .map_err(|e| e.to_string())?;
        }
        let caps = read_capabilities(protocol).await?;
        checked_eq!(
            cap_status(&caps, RuntimeCapabilityId::ModelSdkGateway),
            (
                RuntimeCapabilityState::Unavailable,
                RuntimeCapabilityReasonCode::ProviderExpired
            )
        );
        checked_eq!(
            cap_status(&caps, RuntimeCapabilityId::ModelSelectionV2),
            (
                RuntimeCapabilityState::Unconfigured,
                RuntimeCapabilityReasonCode::ConfigurationMissing
            )
        );

        // Restore issuer, then test (b) `ready` with stale `auth_generation` -> `provider_expired` even with <24h catalog!
        // Note: on Desktop Local, user auth_generation is 0, so setting connection auth_generation = 1 makes it mismatched (`conn_auth_gen != current_generation`).
        {
            let client = prepared.pool().get().await.map_err(|e| e.to_string())?;
            client
                .execute(
                    "UPDATE public.sdk_gateway_connections
                     SET issuer = $2, auth_generation = 1
                     WHERE id = $1",
                    &[&conn_uuid, &assembled_origin],
                )
                .await
                .map_err(|e| e.to_string())?;
        }
        let caps = read_capabilities(protocol).await?;
        checked_eq!(
            cap_status(&caps, RuntimeCapabilityId::ModelSdkGateway),
            (
                RuntimeCapabilityState::Unavailable,
                RuntimeCapabilityReasonCode::ProviderExpired
            )
        );
        checked_eq!(
            cap_status(&caps, RuntimeCapabilityId::ModelSelectionV2),
            (
                RuntimeCapabilityState::Unconfigured,
                RuntimeCapabilityReasonCode::ConfigurationMissing
            )
        );

        // (c) `rotation_pending` with pending operation < 60s -> `provider_unproven`;
        //     `rotation_pending` with pending operation > 60s -> `provider_expired`.
        let op_id = uuid::Uuid::now_v7();
        {
            let auth = prepared.auth_context();
            let client = prepared.pool().get().await.map_err(|e| e.to_string())?;
            client
                .execute(
                    "INSERT INTO public.sdk_gateway_operations(
                        id,connection_id,deployment_id,tenant_id,owner_user_id,expected_revision,
                        auth_generation,from_generation,to_generation,state,candidate_secret_id,
                        token_admitted_at,created_at,updated_at,completed_at
                     ) VALUES ($1,$2,$3,$4,$5,1,0,1,2,'pending',NULL,NULL,
                               clock_timestamp() - interval '10 seconds',clock_timestamp(),NULL)",
                    &[
                        &op_id,
                        &conn_uuid,
                        &auth.deployment().as_str(),
                        &auth.tenant().as_str(),
                        &auth.actor().as_str(),
                    ],
                )
                .await
                .map_err(|e| e.to_string())?;
            client
                .execute(
                    "UPDATE public.sdk_gateway_connections
                     SET auth_generation = 0, state = 'rotation_pending', pending_operation_id = $2
                     WHERE id = $1",
                    &[&conn_uuid, &op_id],
                )
                .await
                .map_err(|e| e.to_string())?;
        }
        let caps = read_capabilities(protocol).await?;
        checked_eq!(
            cap_status(&caps, RuntimeCapabilityId::ModelSdkGateway),
            (
                RuntimeCapabilityState::Unavailable,
                RuntimeCapabilityReasonCode::ProviderUnproven
            )
        );

        {
            let client = prepared.pool().get().await.map_err(|e| e.to_string())?;
            client
                .execute(
                    "UPDATE public.sdk_gateway_operations
                     SET created_at = clock_timestamp() - interval '65 seconds'
                     WHERE id = $1",
                    &[&op_id],
                )
                .await
                .map_err(|e| e.to_string())?;
        }
        let caps = read_capabilities(protocol).await?;
        checked_eq!(
            cap_status(&caps, RuntimeCapabilityId::ModelSdkGateway),
            (
                RuntimeCapabilityState::Unavailable,
                RuntimeCapabilityReasonCode::ProviderExpired
            )
        );

        // (d) `auth_required` -> `provider_expired`; (e) `missing` -> `model_key_missing`.
        {
            let client = prepared.pool().get().await.map_err(|e| e.to_string())?;
            client
                .execute(
                    "UPDATE public.sdk_gateway_connections
                     SET state = 'auth_required', current_secret_id = NULL, pending_operation_id = NULL
                     WHERE id = $1",
                    &[&conn_uuid],
                )
                .await
                .map_err(|e| e.to_string())?;
        }
        let caps = read_capabilities(protocol).await?;
        checked_eq!(
            cap_status(&caps, RuntimeCapabilityId::ModelSdkGateway),
            (
                RuntimeCapabilityState::Unavailable,
                RuntimeCapabilityReasonCode::ProviderExpired
            )
        );

        {
            let client = prepared.pool().get().await.map_err(|e| e.to_string())?;
            client
                .execute(
                    "UPDATE public.sdk_gateway_connections
                     SET state = 'missing', current_secret_id = NULL, pending_operation_id = NULL
                     WHERE id = $1",
                    &[&conn_uuid],
                )
                .await
                .map_err(|e| e.to_string())?;
        }
        let caps = read_capabilities(protocol).await?;
        checked_eq!(
            cap_status(&caps, RuntimeCapabilityId::ModelSdkGateway),
            (
                RuntimeCapabilityState::Unconfigured,
                RuntimeCapabilityReasonCode::ModelKeyMissing
            )
        );

        Ok(())
    }
    .await;

    let tls_closed = tls.finish();
    let local_closed = fixture.finish().await;
    result.expect("genuine Local SDK Gateway v2 capabilities and full chain");
    tls_closed.expect("owned TLS normal child closure");
    local_closed.expect("genuine Prepared PG normal shutdown and original PID closure");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Root-owned pinned PG17 bundle and Python SSL; genuine Prepared Local missing SDK budget"]
async fn prepared_local_missing_either_sdk_budget_projects_release_dependency_missing_and_skips_sdk_assembly()
 {
    let bundle = OwnedBundle::materialize().expect("owned pinned PG bundle");
    let tls = OwnedTls::new("sdk-missing-budget").expect("owned pinned Python TLS fixture");

    for (label, stall_timeout, run_deadline) in [
        ("no-stall", None, Some(Duration::from_secs(120))),
        ("no-deadline", Some(Duration::from_secs(5)), None),
    ] {
        let budgets =
            DesktopAgentBudgets::new(stall_timeout, run_deadline, 16_384).expect("valid budgets");
        let fixture = LocalFixture::new_with_budgets(&bundle, label, &tls, budgets)
            .await
            .expect("genuine Prepared Local startup without full SDK budgets");
        let result: Result<(), String> = async {
            let prepared = fixture.prepared();
            let protocol = prepared.protocol();
            checked!(prepared.sdk_gateway_accounts().is_none());

            let caps = read_capabilities(protocol).await?;
            checked_eq!(
                cap_status(&caps, RuntimeCapabilityId::ModelSdkGateway),
                (
                    RuntimeCapabilityState::Unavailable,
                    RuntimeCapabilityReasonCode::ReleaseDependencyMissing
                )
            );
            checked_eq!(
                cap_status(&caps, RuntimeCapabilityId::ModelSelectionV2),
                (
                    RuntimeCapabilityState::Unconfigured,
                    RuntimeCapabilityReasonCode::ConfigurationMissing
                )
            );

            // Catalog service is not assembled -> 503 dependency_unavailable.
            let catalog_res = protocol
                .handle("main", empty_get("/api/me/sdk-gateway-model-catalog"))
                .await;
            checked_eq!(catalog_res.status(), StatusCode::SERVICE_UNAVAILABLE);

            // ThreadDirectory has no SDK accounts assembled -> 400 malformed_payload on sdk_gateway v2 run.
            let thread = ThreadIdentity::new(prepared.auth_context().deployment())
                .mint_from_entropy([0x61; 16]);
            let run_res = protocol
                .handle(
                    "main",
                    json_request(
                        Method::POST,
                        &format!("/api/threads/{}/runs", thread.as_str()),
                        serde_json::to_vec(&json!({
                            "runId": format!("unmounted-sdk-{label}"),
                            "botId": "desktop-assistant",
                            "anchor": {"kind": "direct_bot"},
                            "message": "Should fail before creating run.",
                            "modelSelection": {
                                "schemaVersion": 2,
                                "source": "sdk_gateway",
                                "connectionId": "01234567-89ab-4def-8123-456789abcdef",
                                "expectedConnectionRevision": 1,
                                "modelId": "sdk_gateway:01234567-89ab-4def-8123-456789abcdef:claude-sonnet-4",
                                "expectedCatalogRevision": 1
                            }
                        }))
                        .map_err(|e| e.to_string())?,
                    ),
                )
                .await;
            checked_eq!(run_res.status(), StatusCode::BAD_REQUEST);

            // Custom v2 still makes model_selection_v2 Ready while model_sdk_gateway remains release_dependency_missing!
            let create_custom = protocol
                .handle(
                    "main",
                    json_request(
                        Method::POST,
                        "/api/me/model-connections",
                        serde_json::to_vec(&json!({
                            "name": "Owned Custom Only",
                            "protocol": "openai_responses",
                            "endpoint": tls.openai_base(),
                            "model": "owned-custom-model",
                            "enabled": true,
                            "apiKey": "OWNED_CUSTOM_KEY"
                        }))
                        .map_err(|e| e.to_string())?,
                    ),
                )
                .await;
            checked_eq!(create_custom.status(), StatusCode::CREATED);
            let caps = read_capabilities(protocol).await?;
            checked_eq!(
                cap_status(&caps, RuntimeCapabilityId::ModelSelectionV2),
                (
                    RuntimeCapabilityState::Ready,
                    RuntimeCapabilityReasonCode::CurrentChecksAvailable
                )
            );
            checked_eq!(
                cap_status(&caps, RuntimeCapabilityId::ModelSdkGateway),
                (
                    RuntimeCapabilityState::Unavailable,
                    RuntimeCapabilityReasonCode::ReleaseDependencyMissing
                )
            );
            Ok(())
        }
        .await;
        let closed = fixture.finish().await;
        result.expect("missing SDK budget projection & non-assembly");
        closed.expect("clean PG sidecar shutdown");
    }

    tls.finish().expect("owned TLS normal child closure");
}

struct OwnedTls {
    interpreter: PathBuf,
    root: PathBuf,
    child: Option<Child>,
    address: SocketAddr,
    ca: Vec<u8>,
    stdout_reader: Option<std::thread::JoinHandle<Result<Vec<u8>, String>>>,
    root_removed: bool,
}

impl OwnedTls {
    fn new(label: &str) -> Result<Self, String> {
        let interpreter = PathBuf::from(
            std::env::var_os("OPENBOT_TEST_TLS_PYTHON")
                .ok_or("Root-pinned Python TLS interpreter missing")?,
        );
        if !interpreter.is_absolute() {
            return Err("TLS interpreter must be an absolute pinned input".to_owned());
        }
        let root = std::env::temp_dir().join(format!(
            "openmybot-sdk-v2-owned-tls-{label}-{}",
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
            .args(["-I", "-u", "-c", PYTHON_SDK_TLS])
            .arg(&root)
            .args([TEST_CA, TEST_LEAF, TEST_KEY])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| e.to_string())?;
        let mut fixture = Self {
            interpreter,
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
            .ok_or("owned TLS stdout missing")?;
        let (ready_send, ready_receive) = std::sync::mpsc::sync_channel(1);
        fixture.stdout_reader = Some(std::thread::spawn(move || {
            let mut reader = std::io::BufReader::new(stdout);
            let mut line = String::new();
            let bytes = reader
                .by_ref()
                .take(8193)
                .read_line(&mut line)
                .map_err(|e| e.to_string())?;
            if bytes == 0 || bytes > 8192 {
                return Err("owned TLS startup output missing or unbounded".to_owned());
            }
            ready_send.send(line).map_err(|e| e.to_string())?;
            let mut tail = Vec::new();
            reader
                .take(65537)
                .read_to_end(&mut tail)
                .map_err(|e| e.to_string())?;
            if tail.len() > 65536 {
                return Err("owned TLS stdout tail exceeded budget".to_owned());
            }
            Ok(tail)
        }));
        let line = ready_receive
            .recv_timeout(Duration::from_secs(5))
            .map_err(|e| format!("owned TLS startup not acknowledged: {e}"))?;
        let ready: Value = serde_json::from_str(&line).map_err(|e| e.to_string())?;
        let port = ready["port"]
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .ok_or("owned TLS port invalid")?;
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
    fn release(&self) -> Result<(), String> {
        std::fs::write(self.root.join("release"), b"owned").map_err(|e| e.to_string())
    }
    fn captures(&self) -> Result<Vec<Value>, String> {
        let path = self.root.join("captures.jsonl");
        if !path.exists() {
            return Ok(Vec::new());
        }
        let contents = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        contents
            .lines()
            .map(|line| serde_json::from_str(line).map_err(|e| e.to_string()))
            .collect()
    }
    fn finish(mut self) -> Result<(), String> {
        self.release()?;
        let child = self.child.as_mut().ok_or("owned TLS child absent")?;
        child
            .stdin
            .as_mut()
            .ok_or("owned TLS stop channel absent")?
            .write_all(b"x")
            .map_err(|e| e.to_string())?;
        drop(child.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                if !status.success() {
                    return Err("owned TLS child did not exit naturally with zero".to_owned());
                }
                break;
            }
            if Instant::now() >= deadline {
                return Err("owned TLS child did not acknowledge stop".to_owned());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(self.child.take());
        let tail = self
            .stdout_reader
            .take()
            .ok_or("owned TLS stdout reader absent")?
            .join()
            .map_err(|_| "owned TLS stdout reader panicked")??;
        let stopped: Value = serde_json::from_slice(&tail).map_err(|e| e.to_string())?;
        if stopped["stopped"] != true {
            return Err("owned TLS stop output missing".to_owned());
        }
        std::fs::remove_dir_all(&self.root).map_err(|e| e.to_string())?;
        self.root_removed = true;
        Ok(())
    }
}

impl Drop for OwnedTls {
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

const PYTHON_SDK_TLS: &str = r#"
import base64,http.server,json,os,pathlib,ssl,sys,threading,time
root=pathlib.Path(sys.argv[1]); os.umask(0o077)
ca,leaf,key=[base64.b64decode(x,validate=True) for x in sys.argv[2:5]]
def pem(kind,data): return ('-----BEGIN '+kind+'-----\n'+base64.encodebytes(data).decode()+'-----END '+kind+'-----\n')
(root/'leaf.pem').write_text(pem('CERTIFICATE',leaf)); (root/'key.pem').write_text(pem('PRIVATE KEY',key))
stop=threading.Event(); model_posts=0; total_requests=0
def stopping(): sys.stdin.buffer.read(1); stop.set()
thread=threading.Thread(target=stopping); thread.start()
def anthropic_sse(tool_turn):
    if tool_turn:
        args=json.dumps({'memoryKind':'fact','scope':'thread','content':'Owned SDK v2 fact','tags':[],'sensitivity':'normal'},separators=(',',':'))
        frames=[
            ('message_start',{'type':'message_start','message':{'id':'msg-sdk-093-1','type':'message','role':'assistant','content':[],'usage':{'input_tokens':12,'output_tokens':1}}}),
            ('content_block_start',{'type':'content_block_start','index':0,'content_block':{'type':'text','text':''}}),
            ('content_block_delta',{'type':'content_block_delta','index':0,'delta':{'type':'text_delta','text':'Remembering owned SDK fact. '}}),
            ('content_block_stop',{'type':'content_block_stop','index':0}),
            ('content_block_start',{'type':'content_block_start','index':1,'content_block':{'type':'tool_use','id':'sdk-tool-093-1','name':'remember','input':{}}}),
            ('content_block_delta',{'type':'content_block_delta','index':1,'delta':{'type':'input_json_delta','partial_json':args}}),
            ('content_block_stop',{'type':'content_block_stop','index':1}),
            ('message_delta',{'type':'message_delta','delta':{'stop_reason':'tool_use'},'usage':{'output_tokens':7}}),
            ('message_stop',{'type':'message_stop'}),
        ]
    else:
        frames=[
            ('message_start',{'type':'message_start','message':{'id':'msg-sdk-093-2','type':'message','role':'assistant','content':[],'usage':{'input_tokens':18,'output_tokens':1}}}),
            ('content_block_start',{'type':'content_block_start','index':0,'content_block':{'type':'text','text':''}}),
            ('content_block_delta',{'type':'content_block_delta','index':0,'delta':{'type':'text_delta','text':'Owned SDK Desktop v2 complete.'}}),
            ('content_block_stop',{'type':'content_block_stop','index':0}),
            ('message_delta',{'type':'message_delta','delta':{'stop_reason':'end_turn'},'usage':{'output_tokens':6}}),
            ('message_stop',{'type':'message_stop'}),
        ]
    return ''.join(f'event: {ev}\ndata: '+json.dumps(obj,separators=(',',':'))+'\n\n' for ev,obj in frames).encode()
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def record(self,body_obj=None):
        global total_requests
        total_requests+=1
        entry={'method':self.command,'path':self.path,'authorization':self.headers.get('Authorization'),'body':body_obj}
        with (root/'captures.jsonl').open('a') as f: f.write(json.dumps(entry,separators=(',',':'))+'\n'); f.flush()
    def send_json(self,code,obj):
        data=json.dumps(obj,separators=(',',':')).encode()
        self.send_response(code); self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(data))); self.send_header('Connection','close'); self.end_headers(); self.wfile.write(data); self.wfile.flush(); self.close_connection=True
    def do_GET(self):
        self.connection.settimeout(5)
        self.record()
        origin=f'https://idp.test:{self.server.server_port}'
        if self.path=='/.well-known/oauth-authorization-server/desktop':
            self.send_json(200,{'issuer':origin,'authorization_endpoint':origin+'/oauth/desktop/authorize','token_endpoint':origin+'/oauth/desktop/token','registration_endpoint':origin+'/oauth/desktop/register','revocation_endpoint':origin+'/oauth/desktop/revoke','scopes_supported':['ai','account'],'response_types_supported':['code'],'code_challenge_methods_supported':['S256'],'token_endpoint_auth_methods_supported':['none'],'grant_types_supported':['authorization_code','refresh_token'],'crabcode_auth_contract_version':2,'gateway_error_contract_version':1})
        elif self.path=='/api/oauth/profile':
            self.send_json(200,{'id':'acct-desktop-093','uuid':'acct-desktop-093','account':{'uuid':'acct-desktop-093','email':'must-not-persist@example.test'},'organization':{'uuid':'org-desktop-093'},'name':'Owned Desktop SDK User'})
        elif self.path.split('?')[0]=='/api/v4/managed-models':
            caps={'supports_thinking':False,'supports_adaptive_thinking':False,'supports_isp':False,'supports_web_search':False,'supports_tool_search':False,'supports_structured_output':False,'supports_effort':False,'supports_max_effort':False,'supports_fast_mode':False,'supports_auto_mode':False,'supports_1m_context':False,'supports_prompt_cache':True,'supports_cache_editing':False,'supports_token_efficient':False,'supports_redact_thinking':False,'max_input_tokens':2048,'max_output_tokens':256}
            self.send_json(200,{'code':0,'data':[{'id':'claude-sonnet-4','name':'Owned Claude Sonnet 4','provider':'anthropic','modelId':'upstream-claude-sonnet-4','maxTokens':4096,'isEnabled':True,'chatRuntimeSupported':True,'inputModalities':['text','image'],'capabilities':caps}]})
        else:
            self.send_json(404,{'error':'not_found'})
    def do_POST(self):
        global model_posts
        self.connection.settimeout(5)
        n=int(self.headers.get('Content-Length','0'))
        raw=self.rfile.read(n) if n>0 else b''
        try: body_obj=json.loads(raw) if raw else None
        except Exception: body_obj=raw.decode('utf-8','replace')
        self.record(body_obj)
        if self.path=='/oauth/desktop/register':
            self.send_json(201,{'client_id':'owned-desktop-client-093'})
        elif self.path=='/oauth/desktop/token':
            self.send_json(200,{'access_token':'QA_SDK_DESKTOP_ACCESS_093','refresh_token':'QA_SDK_DESKTOP_REFRESH_093','token_type':'Bearer','expires_in':3600,'scope':'ai account'})
        elif self.path=='/api/v4/managed-models/claude-sonnet-4/anthropic':
            deadline=time.monotonic()+15
            while not (root/'release').exists() and not stop.is_set():
                if time.monotonic()>=deadline: raise RuntimeError('owned response gate deadline')
                time.sleep(.01)
            model_posts+=1
            data=anthropic_sse(model_posts==1)
            self.send_response(200); self.send_header('Content-Type','text/event-stream'); self.send_header('Content-Length',str(len(data))); self.send_header('Connection','close'); self.end_headers(); self.wfile.write(data); self.wfile.flush(); self.close_connection=True
        else:
            self.send_json(404,{'error':'not_found'})
context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); context.load_cert_chain(root/'leaf.pem',root/'key.pem')
class Server(http.server.HTTPServer):
    def get_request(self):
        raw,address=self.socket.accept(); raw.settimeout(3)
        try: return context.wrap_socket(raw,server_side=True),address
        except BaseException: raw.close(); raise
server=Server(('127.0.0.1',0),Handler); server.timeout=.2
print(json.dumps({'port':server.server_port,'ca':list(ca)}),flush=True)
try:
    while not stop.is_set(): server.handle_request()
finally: server.server_close(); stop.set(); thread.join(timeout=2)
if thread.is_alive(): raise RuntimeError('owned stop reader did not join')
print(json.dumps({'stopped':True,'requests':total_requests}),flush=True)
"#;

const TEST_CA: &str = "MIIBYTCCAROgAwIBAgIUV2Gyaxvee9eFEK3h9B3MJM3RdHMwBQYDK2VwMB0xGzAZBgNVBAMMEk9wZW5Cb3QgVzcgVGVzdCBDQTAgFw0yNjA4MjMxNzIxNTNaGA8yMTI2MDczMDE3MjE1M1owHTEbMBkGA1UEAwwST3BlbkJvdCBXNyBUZXN0IENBMCowBQYDK2VwAyEApgBzSV/LoqKcnUaH8XyHAyeVHmSdWzs/pG1QLsZtLXujYzBhMB0GA1UdDgQWBBRGuULlFEmfV4B1pDoFKLlyG87ckjAfBgNVHSMEGDAWgBRGuULlFEmfV4B1pDoFKLlyG87ckjAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAFBgMrZXADQQAhZqm1u2PwIPUkIhbQpjQhEbNUYoF2Abyx+fdXyy5b0QRLqnEK/8DY350B6fiQHd7a6BEa+qN+qhUQNauulgwB";
const TEST_LEAF: &str = "MIIBgDCCATKgAwIBAgIUWFITT9Bap6fPTrUyiQds6m7YbW4wBQYDK2VwMB0xGzAZBgNVBAMMEk9wZW5Cb3QgVzcgVGVzdCBDQTAgFw0yNjA4MjMxNzIxNTNaGA8yMTI2MDczMDE3MjE1M1owEzERMA8GA1UEAwwIaWRwLnRlc3QwKjAFBgMrZXADIQDUfQYU3Rio5WectHhNXvjIzi67mD9xT6HD7WzyBqMdIKOBizCBiDAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATATBgNVHREEDDAKgghpZHAudGVzdDAdBgNVHQ4EFgQU7WAFDj1TPql991Rys+6HvGt+f2kwHwYDVR0jBBgwFoAURrlC5RRJn1eAdaQ6BSi5chvO3JIwBQYDK2VwA0EAhqOV0ZqpgZsjy3YMiwb4D94mGVQmVikza22FtbWfcC2F4b1GV0YKYCOwdIN9ruFVxguKPy//7tlCnuSzoUzkBQ==";
const TEST_KEY: &str = "MC4CAQAwBQYDK2VwBCIEIIhvzdQUg5xdTDZfBbx3RK3yTMHjMv2r8AJ5/hgshUDa";
