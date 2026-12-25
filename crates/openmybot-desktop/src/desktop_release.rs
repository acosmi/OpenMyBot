//! Closed, release-bound inputs for the macOS product launcher.
//!
//! The expected outer manifest digest is supplied to the reviewed core build. Reading a manifest
//! and hashing it at launch does not establish trust. This module verifies that binding and all
//! declared resources before any OS secret access or child process creation. Native signing and
//! notarization remain release gates; a matching digest is not a claim that those gates passed.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use openmybot_application::tenant::package::{
    LoadedTenantPackage, TENANT_PACKAGE_FILENAMES, TenantPackageError, TenantPackageFiles,
    validate_tenant_package,
};
use openmybot_contracts::engine::ENGINE_RELEASE_EPOCH;
use openmybot_domain::vault::SecretBytes;
use openmybot_infra::recovery_control::{OrdinaryStartupBounds, TrustedHostRecoveryLimits};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

use crate::account_bridge_supervisor::{AccountBridgeManifestSegment, AccountBridgeVerifyError};
pub use crate::account_bridge_supervisor::{VerifiedAccountBridge, VerifiedVendorHost};
use crate::postgres_sidecar::{
    PostgresBundleDigest, ReviewedPostgresKeyStoreService, ReviewedPostgresSigningIdentity,
    VerifiedPostgresBundle,
};
use crate::recovery::DesktopRestoreError;
use crate::recovery::entry::{
    ConfirmedLocalOwner, OriginalLocalConfirmation, OriginalLocalConfirmationRequest,
    OwnedVerifiedCurrentReconfirmationEntry,
};
use crate::tauri_background::{DesktopRecoveryBootstrap, DesktopUiResource};
use crate::tauri_host::{VerifiedUiAssets, static_asset_max_bytes};
use crate::{
    DesktopAgentBudgets, DesktopLocalApplicationInput, DesktopLocalReleaseInput,
    DesktopLocalRuntimeConfig, DesktopOpenAiProviderInput, MacOsKeychainSecretStore, OsSecretStore,
    OsSecretStoreError, ReviewedDesktopVaultKeyStoreService,
};
use openmybot_infra::restore_reconfirmation::ReconfirmationCommitFact;

/// Reviewed external product name; internal crate/protocol compatibility names are unchanged.
pub const PRODUCT_NAME: &str = "Wrok Bot";
/// Independent product bundle identity. This constant is not an Apple signing attestation.
pub const BUNDLE_IDENTIFIER: &str = "com.acosmi.wrokbot";
/// Only local application protocol installed by the product launcher.
pub const PROTOCOL_SCHEME: &str = "wrokbot";
/// Only window created by the verified background assembly.
pub const MAIN_WINDOW: &str = "main";
/// Independent current-user PostgreSQL Keychain service.
pub const POSTGRES_KEY_STORE_SERVICE: &str = "com.acosmi.wrokbot.postgresql";
/// Independent current-user application Vault Keychain service.
pub const VAULT_KEY_STORE_SERVICE: &str = "com.acosmi.wrokbot.vault";
/// Fixed outer manifest name beneath the release resource root.
pub const RELEASE_MANIFEST_FILE: &str = "wrok-bot-release.json";
/// The sole installation-bound variable in the release's first-party brand template.
pub const INSTANCE_BRAND_TEMPLATE: &str =
    "tenant:\n  id: ${WROK_BOT_INSTANCE_TENANT}\n  product_name: Wrok Bot\n";

mod capture_request;
use capture_request::CaptureField;
pub(crate) use capture_request::{
    CaptureProfile, ReviewedNormalCaptureRequest, TrustedDestination,
};

const MANIFEST_MAX_BYTES: u64 = 1024 * 1024;
const TENANT_FILE_MAX_BYTES: u64 = 1024 * 1024;
const TREE_MAX_BYTES: u64 = 256 * 1024 * 1024;
const TREE_MAX_ENTRIES: usize = 8192;
// Darwin fcntl.h: prevents following a final-component symlink during the actual open.
const O_NOFOLLOW: i32 = 0x100;
// A raced FIFO must not block before the opened-file type check below.
const O_NONBLOCK: i32 = 0x4;

/// Stable launcher failures. No resource path, release payload, URL, signer or secret is retained.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DesktopReleaseError {
    /// The reviewed core build did not supply a valid outer manifest binding.
    #[error("wrok_bot_release_trust_missing_or_invalid")]
    Trust,
    /// The resource bytes do not match the reviewed core's outer manifest binding.
    #[error("wrok_bot_release_digest_mismatch")]
    Digest,
    /// Closed schema, product, version, platform or resource metadata is invalid.
    #[error("wrok_bot_release_manifest_invalid")]
    Manifest,
    /// A file is missing, unbounded, linked, changed or outside the exact resource inventory.
    #[error("wrok_bot_release_resource_invalid")]
    Resource,
    /// The existing PostgreSQL bundle verifier rejected the release inputs.
    #[error("wrok_bot_release_postgres_invalid")]
    Postgres,
    /// The first-party package is not a valid installation-bound template.
    #[error("wrok_bot_release_tenant_invalid")]
    Tenant,
    /// The existing provider/budget/host configuration rejected the release inputs.
    #[error("wrok_bot_release_application_invalid")]
    Application,
    /// The compiled Tauri context differs from the reviewed product configuration.
    #[error("wrok_bot_release_context_invalid")]
    Context,
}

/// An opaque expected digest provided by reviewed build metadata, never inferred from disk.
#[derive(Clone, Copy)]
pub struct TrustedDesktopReleaseDigest([u8; 32]);

impl TrustedDesktopReleaseDigest {
    /// Decode the outer manifest hash supplied to the core build by the release process.
    pub fn from_reviewed_build(value: Option<&str>) -> Result<Self, DesktopReleaseError> {
        value
            .and_then(decode_digest)
            .map(Self)
            .ok_or(DesktopReleaseError::Trust)
    }
}

impl core::fmt::Debug for TrustedDesktopReleaseDigest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TrustedDesktopReleaseDigest(<reviewed-build-binding>)")
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseManifest {
    schema: String,
    schema_version: u32,
    product_name: String,
    bundle_identifier: String,
    scheme: String,
    window_label: String,
    core_version: String,
    release_epoch: u64,
    platform: String,
    arch: String,
    ui: ResourceTree,
    tenant: ResourceTree,
    postgres: PostgresResource,
    vault_key_store_service: String,
    provider: ProviderInput,
    agent_budgets: AgentBudgets,
    #[serde(default)]
    normal_capture: CaptureField,
    #[serde(default)]
    recovery_control: RecoveryControlField,
    #[serde(default)]
    account_bridge: AccountBridgeField,
}

/// Schema 4 carries the built-in account bridge plugin inventory (spec revision R486);
/// schemas 1 through 3 omit the key.
#[derive(Default)]
enum AccountBridgeField {
    #[default]
    Missing,
    Present(AccountBridgeManifestSegment),
}

impl<'de> Deserialize<'de> for AccountBridgeField {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        AccountBridgeManifestSegment::deserialize(d).map(Self::Present)
    }
}

/// Schema 3 carries the recovery control of the release; schemas 1 and 2 omit the key.
#[derive(Default)]
enum RecoveryControlField {
    #[default]
    Missing,
    Present(RecoveryControlRelease),
}

impl<'de> Deserialize<'de> for RecoveryControlField {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        RecoveryControlRelease::deserialize(d).map(Self::Present)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RecoveryControlRelease {
    version: u32,
    host_limits: TrustedHostRecoveryLimits,
    ordinary_startup_bounds: OrdinaryStartupBounds,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ResourceTree {
    root: String,
    files: Vec<ResourceFile>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ResourceFile {
    path: String,
    bytes: u64,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PostgresResource {
    root: String,
    manifest_sha256: String,
    signing_identity: String,
    key_store_service: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderInput {
    base_url: String,
    egress_allow_cidrs: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AgentBudgets {
    stall_timeout_ms: Option<u64>,
    run_deadline_ms: Option<u64>,
    max_output_tokens: u32,
}

impl ReleaseManifest {
    fn parse(bytes: &[u8]) -> Result<Self, DesktopReleaseError> {
        if bytes.len() as u64 > MANIFEST_MAX_BYTES {
            return Err(DesktopReleaseError::Manifest);
        }
        let manifest: Self =
            serde_json::from_slice(bytes).map_err(|_| DesktopReleaseError::Manifest)?;
        if manifest.schema != "wrok-bot-desktop-release"
            || !matches!(
                (
                    &manifest.schema_version,
                    &manifest.normal_capture,
                    &manifest.recovery_control,
                    &manifest.account_bridge,
                ),
                (
                    1,
                    CaptureField::Missing,
                    RecoveryControlField::Missing,
                    AccountBridgeField::Missing,
                ) | (
                    2,
                    CaptureField::Null | CaptureField::Request(_),
                    RecoveryControlField::Missing,
                    AccountBridgeField::Missing,
                ) | (
                    3,
                    CaptureField::Null | CaptureField::Request(_),
                    RecoveryControlField::Present(_),
                    AccountBridgeField::Missing,
                ) | (
                    4,
                    CaptureField::Null | CaptureField::Request(_),
                    RecoveryControlField::Present(_),
                    AccountBridgeField::Present(_),
                )
            )
            || manifest.product_name != PRODUCT_NAME
            || manifest.bundle_identifier != BUNDLE_IDENTIFIER
            || manifest.scheme != PROTOCOL_SCHEME
            || manifest.window_label != MAIN_WINDOW
            || manifest.core_version != env!("CARGO_PKG_VERSION")
            || manifest.release_epoch != ENGINE_RELEASE_EPOCH
            || manifest.platform != "macos"
            || manifest.arch != std::env::consts::ARCH
            || manifest.ui.root != "ui"
            || manifest.tenant.root != "tenant"
            || manifest.postgres.root != "postgres"
            || manifest.postgres.key_store_service != POSTGRES_KEY_STORE_SERVICE
            || manifest.vault_key_store_service != VAULT_KEY_STORE_SERVICE
            || decode_digest(&manifest.postgres.manifest_sha256).is_none()
        {
            return Err(DesktopReleaseError::Manifest);
        }
        if let CaptureField::Request(request) = &manifest.normal_capture {
            request.validate()?;
        }
        if let RecoveryControlField::Present(recovery) = &manifest.recovery_control
            && (recovery.version != 1 || recovery.host_limits.clone().checked().is_err())
        {
            return Err(DesktopReleaseError::Manifest);
        }
        if let AccountBridgeField::Present(account_bridge) = &manifest.account_bridge {
            account_bridge
                .validate_manifest()
                .map_err(|_| DesktopReleaseError::Manifest)?;
        }
        manifest.ui.inventory(static_asset_max_bytes)?;
        let tenant_inventory = manifest.tenant.inventory(|_| TENANT_FILE_MAX_BYTES)?;
        if tenant_inventory.keys().copied().collect::<BTreeSet<_>>()
            != TENANT_PACKAGE_FILENAMES.into_iter().collect()
            || !manifest
                .ui
                .files
                .iter()
                .any(|file| file.path == "index.html")
            || !manifest
                .ui
                .files
                .iter()
                .any(|file| file.path == "openmybot-bootstrap.mjs")
        {
            return Err(DesktopReleaseError::Manifest);
        }
        ReviewedPostgresSigningIdentity::from_reviewed_release(
            manifest.postgres.signing_identity.clone(),
        )
        .map_err(|_| DesktopReleaseError::Postgres)?;
        manifest.application_input()?;
        Ok(manifest)
    }

    fn application_input(&self) -> Result<DesktopLocalApplicationInput, DesktopReleaseError> {
        if self.provider.base_url.len() > 2048 || self.provider.egress_allow_cidrs.len() > 128 {
            return Err(DesktopReleaseError::Application);
        }
        let provider = DesktopOpenAiProviderInput::new(
            &self.provider.base_url,
            self.provider.egress_allow_cidrs.clone(),
        )
        .map_err(|_| DesktopReleaseError::Application)?;
        let budgets = DesktopAgentBudgets::new(
            self.agent_budgets
                .stall_timeout_ms
                .map(Duration::from_millis),
            self.agent_budgets
                .run_deadline_ms
                .map(Duration::from_millis),
            self.agent_budgets.max_output_tokens,
        )
        .map_err(|_| DesktopReleaseError::Application)?;
        DesktopLocalApplicationInput::new(provider, budgets)
            .map_err(|_| DesktopReleaseError::Application)
    }
}

impl ResourceTree {
    fn inventory(
        &self,
        file_limit: impl Fn(&str) -> u64,
    ) -> Result<BTreeMap<&str, &ResourceFile>, DesktopReleaseError> {
        if self.files.is_empty() || self.files.len() > TREE_MAX_ENTRIES {
            return Err(DesktopReleaseError::Manifest);
        }
        let mut names = BTreeSet::new();
        let mut inventory = BTreeMap::new();
        let mut total = 0_u64;
        for file in &self.files {
            if !valid_relative_path(&file.path)
                || file.bytes > file_limit(&file.path)
                || decode_digest(&file.sha256).is_none()
                || !names.insert(file.path.to_ascii_lowercase())
            {
                return Err(DesktopReleaseError::Manifest);
            }
            total = total
                .checked_add(file.bytes)
                .ok_or(DesktopReleaseError::Manifest)?;
            if total > TREE_MAX_BYTES {
                return Err(DesktopReleaseError::Manifest);
            }
            inventory.insert(file.path.as_str(), file);
        }
        Ok(inventory)
    }
}

/// All release resources verified without opening Keychain, creating app data, or spawning a child.
/// It contains only release-owned files; installation identity is supplied later by the existing
/// Desktop Local authority. The type deliberately exposes no raw path or signer accessor.
pub struct VerifiedDesktopRelease {
    ui: VerifiedUiAssets,
    pub(crate) postgres: VerifiedPostgresBundle,
    application: DesktopLocalApplicationInput,
    tenant: VerifiedTenantTemplate,
    capture: Option<ReviewedNormalCaptureRequest>,
    pub(crate) recovery: Option<DesktopRecoveryBootstrap>,
    pub(crate) account_bridge: Option<VerifiedAccountBridge>,
    pub(crate) original_release: Option<(File, OsString, File)>,
    #[cfg(test)]
    pub(crate) restore_test_store: Option<Arc<dyn OsSecretStore>>,
    #[cfg(test)]
    pub(crate) restore_test_publication: Option<Arc<crate::recovery::tests::PublicationTest>>,
}

impl core::fmt::Debug for VerifiedDesktopRelease {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("VerifiedDesktopRelease(<verified-release-resources>)")
    }
}

impl VerifiedDesktopRelease {
    /// Borrow the verified built-in account bridge release segment when present
    /// (`schema_version >= 4`, spec revision R486).
    pub fn account_bridge(&self) -> Option<&VerifiedAccountBridge> {
        self.account_bridge.as_ref()
    }

    /// Transfer this verified release and its original request to one bounded
    /// restore owner. No process, SQL or secret-store effect starts here.
    pub fn begin_restore(
        self,
        entry: crate::recovery::VerifiedRestoreEntry,
    ) -> Result<crate::recovery::OwnedDesktopRestore, DesktopRestoreError> {
        crate::recovery::OwnedDesktopRestore::new(self, entry)
    }

    /// Verify the outer trust binding first, then both exact resource inventories and the existing
    /// PostgreSQL release contract. `root` must be an absolute canonical directory with no symlink.
    pub fn open(
        root: &Path,
        expected: TrustedDesktopReleaseDigest,
    ) -> Result<Self, DesktopReleaseError> {
        if !root.is_absolute()
            || fs::canonicalize(root).map_err(|_| DesktopReleaseError::Resource)? != root
        {
            return Err(DesktopReleaseError::Resource);
        }
        require_directory(root)?;
        let parent_path = root.parent().ok_or(DesktopReleaseError::Resource)?;
        let component = root
            .file_name()
            .ok_or(DesktopReleaseError::Resource)?
            .to_os_string();
        let flags = rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC;
        let parent = rustix::fs::open(parent_path, flags, rustix::fs::Mode::empty())
            .map(File::from)
            .map_err(|_| DesktopReleaseError::Resource)?;
        let held_parent = parent
            .metadata()
            .map_err(|_| DesktopReleaseError::Resource)?;
        let original_root =
            rustix::fs::openat(&parent, &component, flags, rustix::fs::Mode::empty())
                .map(File::from)
                .map_err(|_| DesktopReleaseError::Resource)?;
        let held_root = original_root
            .metadata()
            .map_err(|_| DesktopReleaseError::Resource)?;
        let bytes = read_file(&root.join(RELEASE_MANIFEST_FILE), MANIFEST_MAX_BYTES)?;
        if <[u8; 32]>::from(Sha256::digest(&bytes)) != expected.0 {
            return Err(DesktopReleaseError::Digest);
        }
        let manifest = ReleaseManifest::parse(&bytes)?;
        let application = manifest.application_input()?;
        let recovery = match manifest.recovery_control {
            RecoveryControlField::Present(recovery) => Some(DesktopRecoveryBootstrap {
                host_limits: recovery.host_limits,
                bounds: recovery.ordinary_startup_bounds,
                release_digest: expected.0,
            }),
            RecoveryControlField::Missing => None,
        };
        let mut capture = match manifest.normal_capture {
            CaptureField::Request(request) => Some(request.verify(root, expected.0)?),
            CaptureField::Missing | CaptureField::Null => None,
        };
        let ui_files = verify_tree(root, &manifest.ui, static_asset_max_bytes)?;
        let ui = VerifiedUiAssets::from_verified_release(ui_files)
            .map_err(|_| DesktopReleaseError::Resource)?;
        let tenant_files = verify_tree(root, &manifest.tenant, |_| TENANT_FILE_MAX_BYTES)?;
        let tenant = VerifiedTenantTemplate::new(root.join(&manifest.tenant.root), tenant_files)?;
        let account_bridge = match manifest.account_bridge {
            AccountBridgeField::Present(account_bridge) => {
                Some(account_bridge.verify_tree(root).map_err(|err| match err {
                    AccountBridgeVerifyError::Manifest => DesktopReleaseError::Manifest,
                    AccountBridgeVerifyError::Resource => DesktopReleaseError::Resource,
                })?)
            }
            AccountBridgeField::Missing => None,
        };
        let signer = ReviewedPostgresSigningIdentity::from_reviewed_release(
            manifest.postgres.signing_identity,
        )
        .map_err(|_| DesktopReleaseError::Postgres)?;
        let expected_pg = PostgresBundleDigest::from_hex(&manifest.postgres.manifest_sha256)
            .map_err(|_| DesktopReleaseError::Postgres)?;
        let postgres =
            VerifiedPostgresBundle::open(root.join(&manifest.postgres.root), expected_pg, &signer)
                .map_err(|_| DesktopReleaseError::Postgres)?;
        // Only these already verified release inputs are sealed. The original maintenance
        // verify/FD/error order above is unchanged; nothing is published while DATA is absent.
        if let Some(capture) = capture.as_mut() {
            capture.bind_original_release_compatibility(
                (
                    manifest.schema_version,
                    manifest.core_version,
                    manifest.release_epoch,
                    manifest.platform,
                    manifest.arch,
                ),
                (manifest.ui, manifest.tenant),
                (
                    manifest.postgres.root,
                    manifest.postgres.manifest_sha256,
                    manifest.postgres.key_store_service,
                ),
                manifest.agent_budgets,
            )?;
        }
        let named_parent =
            fs::symlink_metadata(parent_path).map_err(|_| DesktopReleaseError::Resource)?;
        let named_root =
            rustix::fs::statat(&parent, &component, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|_| DesktopReleaseError::Resource)?;
        if !named_parent.is_dir()
            || named_parent.file_type().is_symlink()
            || (named_parent.dev(), named_parent.ino(), named_parent.uid())
                != (held_parent.dev(), held_parent.ino(), held_parent.uid())
            || (
                named_root.st_dev as u64,
                named_root.st_ino as u64,
                named_root.st_uid,
            ) != (held_root.dev(), held_root.ino(), held_root.uid())
        {
            return Err(DesktopReleaseError::Resource);
        }
        Ok(Self {
            ui,
            postgres,
            application,
            tenant,
            capture,
            recovery,
            account_bridge,
            original_release: Some((parent, component, original_root)),
            #[cfg(test)]
            restore_test_store: None,
            #[cfg(test)]
            restore_test_publication: None,
        })
    }

    /// Reuse the existing authority → real PG/SCRAM → current PG actor → OS Vault → Agent → window
    /// assembly. The lazy real Keychain adapter is first touched by that background assembly.
    pub fn into_runtime_config(self) -> Result<DesktopLocalRuntimeConfig, DesktopReleaseError> {
        let fixture =
            crate::tauri_background::bind_self_owned_capture_fixture(self.capture.as_ref())
                .map_err(|_| DesktopReleaseError::Application)?;
        let (fixture_binding, secret_store): (_, Arc<dyn OsSecretStore>) = match fixture {
            Some((binding, store)) => (Some(binding), store),
            None => (None, Arc::new(DeferredCurrentUserKeychain::default())),
        };
        let pg_service = ReviewedPostgresKeyStoreService::from_reviewed_release(
            POSTGRES_KEY_STORE_SERVICE.to_owned(),
        )
        .map_err(|_| DesktopReleaseError::Application)?;
        let vault_service = ReviewedDesktopVaultKeyStoreService::from_reviewed_release(
            VAULT_KEY_STORE_SERVICE.to_owned(),
        )
        .map_err(|_| DesktopReleaseError::Application)?;
        let release = DesktopLocalReleaseInput::new_with_ui(
            DesktopUiResource::Verified(self.ui),
            PROTOCOL_SCHEME,
            MAIN_WINDOW,
            self.postgres,
            pg_service,
            vault_service,
            secret_store,
        )
        .map_err(|_| DesktopReleaseError::Application)?;
        let tenant = self.tenant;
        let runtime = DesktopLocalRuntimeConfig::new(release, self.application, move |authority| {
            tenant.bind(authority.auth_context().tenant().as_str())
        })
        .with_reviewed_normal_capture(self.capture)
        .with_account_bridge(self.account_bridge);
        let runtime = match self.recovery {
            Some(bootstrap) => runtime.with_recovery_bootstrap(bootstrap),
            None => runtime,
        };
        Ok(match fixture_binding {
            Some(binding) => runtime.with_self_owned_capture_fixture(binding),
            None => runtime,
        })
    }
}

impl VerifiedDesktopRelease {
    /// Reconfirm the Local owner of a restored Current before any window: open
    /// the selected generation and read it back, consume exactly one OS
    /// confirmation of the current user under the original bounded request,
    /// then write the Local actor's `fresh_local_os` receipt and its audit in
    /// one new guarded transaction whose COMMIT must be acknowledged in time
    /// (spec revision R484 ¶8087–8089). A cancelled request, a locked or
    /// changed session, a native owner that did not provably stop, or a
    /// cleanup that is not proven writes no receipt.
    pub(crate) async fn reconfirm_restored_local_owner<N: OriginalLocalConfirmation>(
        self,
        entry: OwnedVerifiedCurrentReconfirmationEntry,
        request: OriginalLocalConfirmationRequest<N>,
    ) -> Result<ReconfirmationCommitFact, DesktopRestoreError> {
        let store = DeferredCurrentUserKeychain::default();
        self.reconfirm_with_store(entry, request, &store).await
    }

    /// The same path over a test secret store; the native owner is the
    /// request's, never a window or an authority.
    #[cfg(test)]
    pub(crate) async fn reconfirm_restored_local_owner_for_test<
        N: OriginalLocalConfirmation,
        S: OsSecretStore + ?Sized,
    >(
        self,
        entry: OwnedVerifiedCurrentReconfirmationEntry,
        request: OriginalLocalConfirmationRequest<N>,
        store: &S,
    ) -> Result<ReconfirmationCommitFact, DesktopRestoreError> {
        self.reconfirm_with_store(entry, request, store).await
    }

    async fn reconfirm_with_store<N: OriginalLocalConfirmation, S: OsSecretStore + ?Sized>(
        self,
        entry: OwnedVerifiedCurrentReconfirmationEntry,
        mut request: OriginalLocalConfirmationRequest<N>,
        store: &S,
    ) -> Result<ReconfirmationCommitFact, DesktopRestoreError> {
        use crate::desktop_local_bootstrap::{
            OpenedRestoredGeneration, RestoredOpenFailure, SqlDriverOutcome,
        };
        use openmybot_infra::restore_reconfirmation::RestoreReconfirmationError;
        let reconfirmation = |error| match error {
            RestoreReconfirmationError::NotConfirmed | RestoreReconfirmationError::NotVisible => {
                DesktopRestoreError::EntryInvalid
            }
            RestoreReconfirmationError::Unavailable | RestoreReconfirmationError::NotFresh => {
                DesktopRestoreError::OwnerLost
            }
            RestoreReconfirmationError::CommitUnknown => DesktopRestoreError::DatabaseUnknown,
            RestoreReconfirmationError::CommitAcknowledgedAfterDeadline => {
                DesktopRestoreError::EffectExpired
            }
        };
        let postgres_service = ReviewedPostgresKeyStoreService::from_reviewed_release(
            POSTGRES_KEY_STORE_SERVICE.to_owned(),
        )
        .map_err(|_| DesktopRestoreError::EntryInvalid)?;
        let vault_service = ReviewedDesktopVaultKeyStoreService::from_reviewed_release(
            VAULT_KEY_STORE_SERVICE.to_owned(),
        )
        .map_err(|_| DesktopRestoreError::EntryInvalid)?;
        let OwnedVerifiedCurrentReconfirmationEntry { mut runtime, site } = entry;
        let opened = crate::desktop_local_bootstrap::open_restored_generation(
            &mut runtime,
            site,
            self.postgres,
            store,
            &postgres_service,
            &vault_service,
            None,
        )
        .await;
        let OpenedRestoredGeneration {
            data_plane,
            vault,
            pending,
        } = match opened {
            Ok(opened) => opened,
            Err((failure, sidecar, sql)) => {
                let _ =
                    close_reconfirmation_runtime(&mut runtime, sidecar, sql, request.convergence)
                        .await;
                return Err(match failure {
                    RestoredOpenFailure::Sidecar(_) => DesktopRestoreError::IoFailure,
                    RestoredOpenFailure::DataPlane(_) => DesktopRestoreError::DatabaseUnknown,
                    RestoredOpenFailure::Vault(_) => DesktopRestoreError::KeyStoreUnknown,
                    RestoredOpenFailure::Control(error) => {
                        DesktopRestoreError::from_control(&error)
                    }
                    RestoredOpenFailure::Gate(_) | RestoredOpenFailure::Authority => {
                        DesktopRestoreError::EntryInvalid
                    }
                });
            }
        };
        let confirmed = async {
            // Admitted before the native owner allocates anything: the request
            // with its owner and the confirmed clocks, at their exact sizes.
            let native_bytes = (std::mem::size_of::<OriginalLocalConfirmationRequest<N>>()
                + std::mem::size_of::<ConfirmedLocalOwner>()) as u64;
            let admission = runtime
                .admit_restored_local_subject_before(&pending, native_bytes, request.effect)
                .map_err(reconfirmation)?;
            request
                .native
                .confirm_once(request.effect, request.convergence)
                .await?;
            let owner = request.native.take_confirmation()?;
            let now = (std::time::Instant::now(), std::time::SystemTime::now());
            if request.cancel.is_cancelled() || owner.at > now.0 || owner.wall > now.1 {
                return Err(DesktopRestoreError::OwnerLost);
            }
            if now.0 >= request.effect {
                return Err(DesktopRestoreError::EffectExpired);
            }
            admission
                .confirm_before(data_plane.pool(), vault.audit_key(), request.sql)
                .await
                .map_err(reconfirmation)
        }
        .await;
        drop(vault);
        let closed = match data_plane.shutdown().await {
            Ok((exit, observations)) => {
                close_reconfirmation_runtime(
                    &mut runtime,
                    Ok(exit),
                    SqlDriverOutcome::Observed(observations),
                    request.convergence,
                )
                .await
            }
            Err((_, sidecar, sql)) => {
                let _ =
                    close_reconfirmation_runtime(&mut runtime, sidecar, sql, request.convergence)
                        .await;
                Err(DesktopRestoreError::ClosureUnproven)
            }
        };
        // A committed receipt stays durable; a close that is not proven is
        // still reported after it.
        let fact = confirmed?;
        closed?;
        Ok(fact)
    }
}

/// Close the reconfirming runtime with its actual owner results; nothing past
/// the data plane ever started.
async fn close_reconfirmation_runtime(
    runtime: &mut openmybot_infra::recovery_control::RecoveryRuntimeOwner,
    sidecar: Result<crate::postgres_sidecar::SidecarExit, crate::postgres_sidecar::SidecarOutcome>,
    sql: crate::desktop_local_bootstrap::SqlDriverOutcome,
    deadline: std::time::Instant,
) -> Result<(), DesktopRestoreError> {
    use openmybot_infra::recovery_control::{
        PassiveObjectKind, RuntimeCloseFact, RuntimeCloseResources, RuntimeOwner,
    };
    let mut facts: Vec<_> = [
        RuntimeOwner::ApplicationAssembly,
        RuntimeOwner::DesktopAgentRelay,
        RuntimeOwner::DesktopAgent,
    ]
    .into_iter()
    .map(|owner| RuntimeCloseFact::PassiveRetirement {
        object: PassiveObjectKind::NeverStarted(owner),
    })
    .collect();
    facts.extend(crate::desktop_local_bootstrap::sidecar_close_fact(sidecar));
    facts.extend(crate::desktop_local_bootstrap::sql_driver_close_fact(sql, deadline).await);
    runtime
        .close_before(RuntimeCloseResources::new(facts), deadline)
        .await
        .map(|_| ())
        .map_err(|_| DesktopRestoreError::ClosureUnproven)
}

struct VerifiedTenantTemplate {
    source: String,
    contents: [String; 5],
}

impl VerifiedTenantTemplate {
    fn new(
        source: PathBuf,
        mut files: BTreeMap<String, Vec<u8>>,
    ) -> Result<Self, DesktopReleaseError> {
        let mut contents = Vec::with_capacity(5);
        for filename in TENANT_PACKAGE_FILENAMES {
            contents.push(
                String::from_utf8(files.remove(filename).ok_or(DesktopReleaseError::Tenant)?)
                    .map_err(|_| DesktopReleaseError::Tenant)?,
            );
        }
        if contents[0] != INSTANCE_BRAND_TEMPLATE
            || contents[1..].iter().any(|text| text.contains("${"))
        {
            return Err(DesktopReleaseError::Tenant);
        }
        // Validate the template as text, without inventing a runtime actor or installation tenant.
        // The placeholder is never used for authority and is replaced before synchronization.
        validate_tenant_package(TenantPackageFiles {
            brand: contents[0].clone(),
            agents: contents[1].clone(),
            channels: contents[2].clone(),
            model: contents[3].clone(),
            knowledge: contents[4].clone(),
        })
        .map_err(|_| DesktopReleaseError::Tenant)?;
        Ok(Self {
            source: source
                .to_str()
                .ok_or(DesktopReleaseError::Tenant)?
                .to_owned(),
            contents: contents
                .try_into()
                .map_err(|_| DesktopReleaseError::Tenant)?,
        })
    }

    fn bind(mut self, tenant: &str) -> Result<LoadedTenantPackage, TenantPackageError> {
        // The only value comes from the installation authority. JSON string encoding is also a
        // valid YAML quoted scalar, and prevents changing the shape of the brand document.
        let quoted =
            serde_json::to_string(tenant).map_err(|_| TenantPackageError::LoadedMetadataInvalid)?;
        self.contents[0] = format!("tenant:\n  id: {quoted}\n  product_name: Wrok Bot\n");
        let mut hash = Sha256::new();
        for (index, content) in self.contents.iter().enumerate() {
            if index > 0 {
                hash.update(b"\n");
            }
            hash.update(content.as_bytes());
        }
        let [brand, agents, channels, model, knowledge] = self.contents;
        let package = validate_tenant_package(TenantPackageFiles {
            brand,
            agents,
            channels,
            model,
            knowledge,
        })?;
        if package.tenant_id != tenant || package.product_name != PRODUCT_NAME {
            return Err(TenantPackageError::LoadedMetadataInvalid);
        }
        LoadedTenantPackage::new(package, self.source, format!("{:x}", hash.finalize()))
    }
}

#[derive(Default)]
pub(crate) struct DeferredCurrentUserKeychain {
    store: OnceLock<Result<MacOsKeychainSecretStore, OsSecretStoreError>>,
}

impl DeferredCurrentUserKeychain {
    fn store(&self) -> Result<&MacOsKeychainSecretStore, OsSecretStoreError> {
        self.store
            .get_or_init(MacOsKeychainSecretStore::current_user_default)
            .as_ref()
            .map_err(|error| *error)
    }
}

impl OsSecretStore for DeferredCurrentUserKeychain {
    fn read(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<SecretBytes>, OsSecretStoreError> {
        self.store()?.read(service, account)
    }
    fn read_bounded(
        &self,
        service: &str,
        account: &str,
        max_bytes: usize,
    ) -> Result<Option<SecretBytes>, OsSecretStoreError> {
        self.store()?.read_bounded(service, account, max_bytes)
    }
    fn write(&self, service: &str, account: &str, secret: &[u8]) -> Result<(), OsSecretStoreError> {
        self.store()?.write(service, account, secret)
    }
}

/// Reject context changes before registration, app-data resolution, or native window construction.
pub fn validate_product_context(
    context: &tauri::Context<tauri::Wry>,
) -> Result<(), DesktopReleaseError> {
    let mut approved: tauri::Config = serde_json::from_str(include_str!("../tauri.conf.json"))
        .map_err(|_| DesktopReleaseError::Context)?;
    // Locked tauri-utils Config::to_tokens intentionally omits the editor-only $schema field.
    approved.schema = None;
    if context.config() != &approved
        || context.package_info().name != PRODUCT_NAME
        || context.package_info().version.to_string() != env!("CARGO_PKG_VERSION")
    {
        return Err(DesktopReleaseError::Context);
    }
    Ok(())
}

pub(crate) fn decode_digest(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut digest = [0_u8; 32];
    for (index, output) in digest.iter_mut().enumerate() {
        *output = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(digest)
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

fn require_directory(path: &Path) -> Result<(), DesktopReleaseError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| DesktopReleaseError::Resource)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(DesktopReleaseError::Resource);
    }
    Ok(())
}

fn read_file(path: &Path, limit: u64) -> Result<Vec<u8>, DesktopReleaseError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| DesktopReleaseError::Resource)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(DesktopReleaseError::Resource);
    }
    let file: File = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
        .map_err(|_| DesktopReleaseError::Resource)?;
    let before = file.metadata().map_err(|_| DesktopReleaseError::Resource)?;
    if !before.is_file() || before.nlink() != 1 || before.len() > limit {
        return Err(DesktopReleaseError::Resource);
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| DesktopReleaseError::Resource)?;
    if bytes.len() as u64 != before.len() || bytes.len() as u64 > limit {
        return Err(DesktopReleaseError::Resource);
    }
    Ok(bytes)
}

fn verify_tree(
    root: &Path,
    tree: &ResourceTree,
    limit: impl Fn(&str) -> u64,
) -> Result<BTreeMap<String, Vec<u8>>, DesktopReleaseError> {
    let root = root.join(&tree.root);
    require_directory(&root)?;
    let inventory = tree.inventory(&limit)?;
    let mut pending = vec![root.clone()];
    let mut actual = BTreeMap::new();
    let mut visited = 0_usize;
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(directory).map_err(|_| DesktopReleaseError::Resource)? {
            visited += 1;
            if visited > TREE_MAX_ENTRIES {
                return Err(DesktopReleaseError::Resource);
            }
            let path = entry.map_err(|_| DesktopReleaseError::Resource)?.path();
            let metadata =
                fs::symlink_metadata(&path).map_err(|_| DesktopReleaseError::Resource)?;
            let relative = path
                .strip_prefix(&root)
                .ok()
                .and_then(Path::to_str)
                .ok_or(DesktopReleaseError::Resource)?;
            if !valid_relative_path(relative) || metadata.file_type().is_symlink() {
                return Err(DesktopReleaseError::Resource);
            }
            if metadata.is_dir() {
                // Empty or undeclared directory trees are not part of the closed inventory.
                if !inventory
                    .keys()
                    .any(|file| file.starts_with(&format!("{relative}/")))
                {
                    return Err(DesktopReleaseError::Resource);
                }
                pending.push(path);
            } else {
                let expected = inventory
                    .get(relative)
                    .ok_or(DesktopReleaseError::Resource)?;
                let bytes = read_file(&path, limit(relative))?;
                if bytes.len() as u64 != expected.bytes
                    || <[u8; 32]>::from(Sha256::digest(&bytes))
                        != decode_digest(&expected.sha256).ok_or(DesktopReleaseError::Manifest)?
                {
                    return Err(DesktopReleaseError::Resource);
                }
                actual.insert(relative.to_owned(), bytes);
            }
        }
    }
    if actual.len() != inventory.len() {
        return Err(DesktopReleaseError::Resource);
    }
    Ok(actual)
}

#[cfg(test)]
pub(crate) fn verified_ui_snapshot_for_test(root: &Path, inventory: &[u8]) -> VerifiedUiAssets {
    let tree: ResourceTree = serde_json::from_slice(inventory).unwrap();
    assert_eq!(tree.root, root.file_name().unwrap().to_str().unwrap());
    let files = verify_tree(root.parent().unwrap(), &tree, static_asset_max_bytes).unwrap();
    VerifiedUiAssets::from_verified_release(files).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};

    const VALID_INDEX: &str = "<!doctype html><html lang=\"en\"><head><script type=\"module\" src=\"/openmybot-bootstrap.mjs\"></script></head><body></body></html>";
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct TempRoot(PathBuf);
    impl TempRoot {
        fn new() -> Self {
            let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
                "wrok-bot-release-unit-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            Self(root)
        }
    }
    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn tenant_texts() -> [&'static str; 5] {
        [
            INSTANCE_BRAND_TEMPLATE,
            include_str!("../../../examples/wrok-bot/agents.yaml"),
            include_str!("../../../examples/wrok-bot/channels.yaml"),
            include_str!("../../../examples/wrok-bot/model.yaml"),
            include_str!("../../../examples/wrok-bot/knowledge.yaml"),
        ]
    }
    fn file(path: &str, bytes: &[u8]) -> Value {
        json!({"path":path, "bytes":bytes.len(), "sha256":format!("{:x}", Sha256::digest(bytes))})
    }
    fn fixture() -> Value {
        json!({
            "schema":"wrok-bot-desktop-release", "schema_version":1,
            "product_name":PRODUCT_NAME, "bundle_identifier":BUNDLE_IDENTIFIER,
            "scheme":PROTOCOL_SCHEME, "window_label":MAIN_WINDOW,
            "core_version":env!("CARGO_PKG_VERSION"), "release_epoch":ENGINE_RELEASE_EPOCH,
            "platform":"macos", "arch":std::env::consts::ARCH,
            "ui":{"root":"ui","files":[file("index.html",VALID_INDEX.as_bytes()),file("openmybot-bootstrap.mjs",b"export {};")]},
            "tenant":{"root":"tenant","files":TENANT_PACKAGE_FILENAMES.into_iter().zip(tenant_texts()).map(|(path, text)| file(path,text.as_bytes())).collect::<Vec<_>>()},
            // A parser fixture only. There are no executable PG bytes, and the product verifier
            // must reject it. It is never used as a native signing identity or startup fallback.
            "postgres":{"root":"postgres","manifest_sha256":"a".repeat(64),"signing_identity":"unit-parser-only","key_store_service":POSTGRES_KEY_STORE_SERVICE},
            "vault_key_store_service":VAULT_KEY_STORE_SERVICE,
            "provider":{"base_url":"https://api.example.invalid/v1/","egress_allow_cidrs":[]},
            "agent_budgets":{"stall_timeout_ms":30000,"run_deadline_ms":300000,"max_output_tokens":4096}
        })
    }
    fn parse(value: &Value) -> Result<ReleaseManifest, DesktopReleaseError> {
        ReleaseManifest::parse(&serde_json::to_vec(value).unwrap())
    }
    fn write_fixture(root: &Path, manifest: &Value) -> TrustedDesktopReleaseDigest {
        fs::create_dir(root.join("ui")).unwrap();
        fs::create_dir(root.join("tenant")).unwrap();
        fs::write(root.join("ui/index.html"), VALID_INDEX.as_bytes()).unwrap();
        fs::write(root.join("ui/openmybot-bootstrap.mjs"), b"export {};").unwrap();
        for (filename, text) in TENANT_PACKAGE_FILENAMES.into_iter().zip(tenant_texts()) {
            fs::write(root.join("tenant").join(filename), text).unwrap();
        }
        let bytes = serde_json::to_vec(manifest).unwrap();
        fs::write(root.join(RELEASE_MANIFEST_FILE), &bytes).unwrap();
        // Tests deliberately create their own fixture trust anchor; the product binary only
        // accepts its compile-time reviewed value and has no such self-hash fallback.
        TrustedDesktopReleaseDigest(Sha256::digest(bytes).into())
    }

    #[test]
    fn manifest_requires_exact_product_platform_epoch_and_no_unknown_fields() {
        assert!(parse(&fixture()).is_ok());
        for key in [
            "product_name",
            "bundle_identifier",
            "scheme",
            "window_label",
            "core_version",
            "platform",
            "arch",
            "vault_key_store_service",
        ] {
            let mut value = fixture();
            value[key] = json!("wrong");
            assert!(parse(&value).is_err(), "{key}");
        }
        for key in ["schema_version", "release_epoch"] {
            let mut value = fixture();
            value[key] = json!(0);
            assert!(parse(&value).is_err());
        }
        for pointer in [
            "",
            "/provider",
            "/agent_budgets",
            "/postgres",
            "/ui",
            "/ui/files/0",
        ] {
            let mut value = fixture();
            value
                .pointer_mut(pointer)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("secret".into(), json!("never-echo-me"));
            let error = parse(&value).err().unwrap();
            assert!(!format!("{error:?} {error}").contains("never-echo-me"));
        }
    }

    #[test]
    fn manifest_rejects_path_aliases_duplicate_inventory_and_bad_hashes() {
        for path in [
            "../index.html",
            "/index.html",
            "a//b",
            "a/./b",
            "a\\b",
            "a/../../b",
            "a\0b",
        ] {
            assert!(!valid_relative_path(path));
        }
        for path in ["../ui", "UI", "/ui"] {
            let mut value = fixture();
            value["ui"]["root"] = json!(path);
            assert!(parse(&value).is_err());
        }
        let mut value = fixture();
        let mut duplicate = value["ui"]["files"][0].clone();
        duplicate["path"] = json!("INDEX.html");
        value["ui"]["files"].as_array_mut().unwrap().push(duplicate);
        assert!(parse(&value).is_err());
        for digest in ["A".repeat(64), "0".repeat(63), "g".repeat(64)] {
            let mut value = fixture();
            value["ui"]["files"][0]["sha256"] = json!(digest);
            assert!(parse(&value).is_err());
        }
        let mut value = fixture();
        value["ui"]["files"][0]["bytes"] = json!(static_asset_max_bytes("index.html") + 1);
        assert!(parse(&value).is_err());
        assert!(ReleaseManifest::parse(&vec![b' '; MANIFEST_MAX_BYTES as usize + 1]).is_err());
    }

    #[test]
    fn provider_and_budget_validation_reuses_existing_closed_inputs() {
        for endpoint in [
            "http://example.invalid/",
            "https://u:p@example.invalid/",
            "https://example.invalid/?secret=x",
            "https://example.invalid/#x",
        ] {
            let mut value = fixture();
            value["provider"]["base_url"] = json!(endpoint);
            assert!(parse(&value).is_err());
        }
        let mut value = fixture();
        value["provider"]["egress_allow_cidrs"] = json!(["not-a-cidr"]);
        assert!(parse(&value).is_err());
        for key in ["stall_timeout_ms", "run_deadline_ms", "max_output_tokens"] {
            let mut value = fixture();
            value["agent_budgets"][key] = json!(0);
            assert!(parse(&value).is_err());
        }
    }

    // One closed v2 request whose destinations name real directories under `parent`.
    fn capture_request(parent: &Path, outer: &[u8]) -> Value {
        use std::os::unix::fs::MetadataExt as _;
        let destination = |leaf: &str| {
            let path = parent.join(leaf);
            fs::create_dir(&path).unwrap();
            let metadata = fs::metadata(&path).unwrap();
            json!({"absolute_path":path, "device":metadata.dev(), "inode":metadata.ino(), "uid":metadata.uid()})
        };
        let profile: Value = serde_json::from_str(
            crate::tauri_background::capture::control::tests::ORDINARY_STARTUP_HISTORY_PROFILE_JSON,
        )
        .unwrap();
        json!({
            "request_id":"1".repeat(64), "trigger":"once_on_normal_ready_exit", "profile":profile,
            "maintenance_outer_sha256":format!("{:x}", Sha256::digest(outer)),
            "maintenance_root":"maintenance",
            "output_root":destination("output"), "independent_key_medium":destination("key")
        })
    }

    #[test]
    fn normal_capture_field_follows_the_release_schema_version() {
        let destinations = TempRoot::new();
        let request = capture_request(&destinations.0, b"outer");
        // v1 keeps the original manifest: the field stays absent.
        assert!(parse(&fixture()).is_ok());
        for field in [Value::Null, request.clone()] {
            let mut v1 = fixture();
            v1["normal_capture"] = field;
            assert!(parse(&v1).is_err());
        }
        // v2 always carries the field: null, or exactly one closed request.
        let mut v2 = fixture();
        v2["schema_version"] = json!(2);
        assert!(parse(&v2).is_err());
        v2["normal_capture"] = Value::Null;
        assert!(parse(&v2).is_ok());
        v2["normal_capture"] = request.clone();
        assert!(parse(&v2).is_ok());
        for key in request.as_object().unwrap().keys() {
            let mut missing = v2.clone();
            missing["normal_capture"]
                .as_object_mut()
                .unwrap()
                .remove(key);
            assert!(parse(&missing).is_err(), "{key}");
        }
        let mut unknown = v2.clone();
        unknown["normal_capture"]["unreviewed"] = json!(true);
        assert!(parse(&unknown).is_err());
        // A repeated key is refused instead of resolving to either copy.
        let text = String::from_utf8(serde_json::to_vec(&v2).unwrap()).unwrap();
        for (key, first) in [
            ("\"normal_capture\":", "null"),
            ("\"trigger\":", "\"once_on_normal_ready_exit\""),
        ] {
            let repeated = text.replacen(key, &format!("{key}{first},{key}"), 1);
            assert_ne!(repeated, text);
            assert!(
                ReleaseManifest::parse(repeated.as_bytes()).is_err(),
                "{key}"
            );
        }
        // Each wrong binding inside the one request is refused at parse.
        let output = request["output_root"]["absolute_path"].clone();
        for (pointer, wrong) in [
            ("/normal_capture/request_id", json!("A".repeat(64))),
            ("/normal_capture/trigger", json!("every_exit")),
            (
                "/normal_capture/maintenance_outer_sha256",
                json!("0".repeat(63)),
            ),
            (
                "/normal_capture/maintenance_root",
                json!("postgres/maintenance"),
            ),
            ("/normal_capture/maintenance_root", json!("../maintenance")),
            ("/normal_capture/output_root/device", json!(0)),
            (
                "/normal_capture/independent_key_medium/absolute_path",
                output,
            ),
            ("/normal_capture/profile/drivers/maxLiveProxies", json!(0)),
        ] {
            let mut value = v2.clone();
            *value.pointer_mut(pointer).unwrap() = wrong;
            assert!(parse(&value).is_err(), "{pointer}");
        }
    }

    #[test]
    fn capture_request_refused_at_outer_or_maintenance_pin_writes_no_destination() {
        let root = TempRoot::new();
        let destinations = TempRoot::new();
        let outer = b"{\"unit\":\"maintenance outer\"}";
        let mut manifest = fixture();
        manifest["schema_version"] = json!(2);
        manifest["normal_capture"] = capture_request(&destinations.0, outer);
        let expected = write_fixture(&root.0, &manifest);
        let maintenance = root.0.join("maintenance");
        fs::create_dir(&maintenance).unwrap();
        let outer_path = maintenance.join("wrokbot-pg-maintenance-release.json");
        // A wrong outer binding stops before the maintenance bundle is read.
        fs::write(&outer_path, b"tampered").unwrap();
        assert_eq!(
            VerifiedDesktopRelease::open(&root.0, expected).err(),
            Some(DesktopReleaseError::Digest)
        );
        // The matching outer reaches the compiled maintenance pin, which unit builds lack.
        fs::write(&outer_path, outer).unwrap();
        assert_eq!(
            VerifiedDesktopRelease::open(&root.0, expected).err(),
            Some(DesktopReleaseError::Postgres)
        );
        for leaf in ["output", "key"] {
            assert_eq!(fs::read_dir(destinations.0.join(leaf)).unwrap().count(), 0);
        }
        assert_eq!(fs::read_dir(&destinations.0).unwrap().count(), 2);
        assert_eq!(fs::read_dir(&root.0).unwrap().count(), 4);
        assert_eq!(fs::read_dir(&maintenance).unwrap().count(), 1);
    }

    #[test]
    fn build_trust_is_required_and_digest_precedes_json_or_postgres() {
        assert_eq!(
            TrustedDesktopReleaseDigest::from_reviewed_build(None).err(),
            Some(DesktopReleaseError::Trust)
        );
        assert_eq!(
            TrustedDesktopReleaseDigest::from_reviewed_build(Some("bad")).err(),
            Some(DesktopReleaseError::Trust)
        );
        let root = TempRoot::new();
        fs::write(root.0.join(RELEASE_MANIFEST_FILE), b"not JSON").unwrap();
        assert_eq!(
            VerifiedDesktopRelease::open(&root.0, TrustedDesktopReleaseDigest([0; 32])).err(),
            Some(DesktopReleaseError::Digest)
        );
    }

    #[test]
    fn full_preflight_refuses_missing_trusted_postgres_without_touching_os_store() {
        let root = TempRoot::new();
        let expected = write_fixture(&root.0, &fixture());
        assert_eq!(
            VerifiedDesktopRelease::open(&root.0, expected).err(),
            Some(DesktopReleaseError::Postgres)
        );
        assert!(!root.0.join("postgres").exists());
        assert_eq!(fs::read_dir(&root.0).unwrap().count(), 3);
        assert!(DeferredCurrentUserKeychain::default().store.get().is_none());
    }

    #[test]
    fn resource_tamper_extra_missing_and_empty_subtree_are_rejected() {
        for case in 0..4 {
            let root = TempRoot::new();
            let expected = write_fixture(&root.0, &fixture());
            match case {
                0 => fs::write(root.0.join("ui/index.html"), "tampered").unwrap(),
                1 => fs::write(root.0.join("ui/unreviewed.js"), "unexpected").unwrap(),
                2 => fs::remove_file(root.0.join("ui/index.html")).unwrap(),
                _ => fs::create_dir(root.0.join("ui/undeclared")).unwrap(),
            }
            assert_eq!(
                VerifiedDesktopRelease::open(&root.0, expected).err(),
                Some(DesktopReleaseError::Resource)
            );
        }
    }

    #[test]
    fn symlinks_and_hardlinks_cannot_be_release_resources() {
        let root = TempRoot::new();
        let expected = write_fixture(&root.0, &fixture());
        let original = root.0.join("ui/index.html");
        let target = root.0.join("original.html");
        fs::rename(&original, &target).unwrap();
        symlink(&target, &original).unwrap();
        assert_eq!(
            VerifiedDesktopRelease::open(&root.0, expected).err(),
            Some(DesktopReleaseError::Resource)
        );
        fs::remove_file(&original).unwrap();
        fs::hard_link(&target, &original).unwrap();
        assert_eq!(
            VerifiedDesktopRelease::open(&root.0, expected).err(),
            Some(DesktopReleaseError::Resource)
        );
        fs::remove_file(&original).unwrap();
        fs::rename(&target, &original).unwrap();
        fs::rename(root.0.join("ui"), root.0.join("ui-original")).unwrap();
        symlink(root.0.join("ui-original"), root.0.join("ui")).unwrap();
        assert_eq!(
            VerifiedDesktopRelease::open(&root.0, expected).err(),
            Some(DesktopReleaseError::Resource)
        );
    }

    fn template() -> VerifiedTenantTemplate {
        VerifiedTenantTemplate::new(
            PathBuf::from("/reviewed/tenant"),
            TENANT_PACKAGE_FILENAMES
                .into_iter()
                .zip(tenant_texts())
                .map(|(name, text)| (name.to_owned(), text.as_bytes().to_vec()))
                .collect(),
        )
        .unwrap()
    }

    #[test]
    fn tenant_binding_recomputes_checksum_and_never_reuses_template_tenant() {
        let first = template().bind("desktop-local-unit-first").unwrap();
        let other = template().bind("desktop-local-unit-second").unwrap();
        assert_eq!(first.package.tenant_id, "desktop-local-unit-first");
        assert_eq!(other.package.tenant_id, "desktop-local-unit-second");
        assert_ne!(first.checksum, other.checksum);
        let mut expected = Sha256::new();
        for (index, text) in tenant_texts().into_iter().enumerate() {
            if index > 0 {
                expected.update(b"\n");
            }
            if index == 0 {
                expected.update(
                    b"tenant:\n  id: \"desktop-local-unit-first\"\n  product_name: Wrok Bot\n",
                );
            } else {
                expected.update(text.as_bytes());
            }
        }
        assert_eq!(first.checksum, format!("{:x}", expected.finalize()));
    }

    #[test]
    fn template_rejects_fixed_tenant_or_parent_environment_expansion() {
        for (index, replacement) in [
            (0, "tenant:\n  id: fixed\n  product_name: Wrok Bot\n"),
            (3, "${PARENT_API_KEY}"),
        ] {
            let mut files: BTreeMap<_, _> = TENANT_PACKAGE_FILENAMES
                .into_iter()
                .zip(tenant_texts())
                .map(|(name, text)| (name.to_owned(), text.as_bytes().to_vec()))
                .collect();
            files.insert(
                TENANT_PACKAGE_FILENAMES[index].into(),
                replacement.as_bytes().to_vec(),
            );
            assert!(VerifiedTenantTemplate::new(PathBuf::from("/reviewed/tenant"), files).is_err());
        }
    }

    #[test]
    fn product_acl_is_exactly_three_local_commands_and_no_precreated_windows() {
        let config: Value = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        assert_eq!(config["productName"], PRODUCT_NAME);
        assert_eq!(config["identifier"], BUNDLE_IDENTIFIER);
        assert_eq!(config["app"]["windows"], json!([]));
        assert_eq!(config["app"]["withGlobalTauri"], false);
        assert!(config.pointer("/build/devUrl").is_none());
        assert_eq!(
            config["app"]["security"]["capabilities"],
            json!(["desktop-main"])
        );
        let capability: Value =
            serde_json::from_str(include_str!("../capabilities/desktop-main.json")).unwrap();
        assert_eq!(capability["local"], true);
        assert_eq!(capability["windows"], json!(["main"]));
        assert!(capability.get("remote").is_none());
        assert_eq!(
            capability["permissions"],
            json!([
                "allow-openmybot-structured-events-open",
                "allow-openmybot-structured-events-close",
                "allow-wrok-bot-window-chrome"
            ])
        );
    }

    fn recovery_control_fixture() -> Value {
        let host = serde_json::to_value(TrustedHostRecoveryLimits {
            max_request_bytes: 65_536,
            max_activation_bytes: 262_144,
            max_journal_frame_bytes: 65_536,
            max_journal_bytes: 1 << 20,
            max_journal_records: 128,
            max_runtime_record_bytes: 65_536,
            max_registered_runtimes: 16,
            max_retained_operations: 16,
            max_root_entries: 64,
            max_temp_entries: 16,
            max_evidence_refs: 32,
            max_runtime_resource_facts: 32,
            max_id_bytes: 128,
            max_component_bytes: 255,
            max_relative_path_bytes: 4096,
            max_path_depth: 64,
            max_open_files: 64,
            max_metadata_bytes: 1 << 24,
            admission_ns: 30_000_000_000,
        })
        .unwrap();
        json!({
            "version": 1,
            "hostLimits": host,
            "ordinaryStartupBounds": {
                "effectNs": 60_000_000_000_u64,
                "convergenceNs": 10_000_000_000_u64
            }
        })
    }

    fn account_bridge_fixture(bin_bytes: &[u8]) -> Value {
        json!({
            "root": "account-bridge",
            "plugin_version": "7.2.71-wrok.1",
            "protocol": "wrokbot-account-bridge/1",
            "executable": "wrok-account-bridge",
            "vendor_hosts": [
                {"host": "api.openai.com", "port": 443},
                {"host": "api.anthropic.com", "port": 443}
            ],
            "files": [file("wrok-account-bridge", bin_bytes)]
        })
    }

    fn v4_fixture(bin_bytes: &[u8]) -> Value {
        let mut value = fixture();
        value["schema_version"] = json!(4);
        value["normal_capture"] = Value::Null;
        value["recovery_control"] = recovery_control_fixture();
        value["account_bridge"] = account_bridge_fixture(bin_bytes);
        value
    }

    #[test]
    fn account_bridge_segment_requires_schema_v4_and_rejects_unknown_fields() {
        let bin = b"#!/bin/sh\nexit 0\n";
        let v4 = v4_fixture(bin);
        assert!(parse(&v4).is_ok());

        // v1..=v3 must omit `account_bridge` (and reject explicit `null` or segment object).
        for version in 1..=3 {
            let mut m = fixture();
            m["schema_version"] = json!(version);
            if version >= 2 {
                m["normal_capture"] = Value::Null;
            }
            if version >= 3 {
                m["recovery_control"] = recovery_control_fixture();
            }
            assert!(parse(&m).is_ok(), "v{version} baseline");
            for bad in [Value::Null, account_bridge_fixture(bin)] {
                let mut with_bridge = m.clone();
                with_bridge["account_bridge"] = bad;
                assert_eq!(
                    parse(&with_bridge).err(),
                    Some(DesktopReleaseError::Manifest),
                    "v{version} must refuse account_bridge"
                );
            }
        }

        // v4 must include `normal_capture`, `recovery_control`, and a non-null `account_bridge`.
        for omitted in ["normal_capture", "recovery_control", "account_bridge"] {
            let mut missing = v4.clone();
            missing.as_object_mut().unwrap().remove(omitted);
            assert_eq!(
                parse(&missing).err(),
                Some(DesktopReleaseError::Manifest),
                "v4 missing {omitted}"
            );
        }
        let mut null_bridge = v4.clone();
        null_bridge["account_bridge"] = Value::Null;
        assert_eq!(
            parse(&null_bridge).err(),
            Some(DesktopReleaseError::Manifest)
        );

        for pointer in [
            "/account_bridge",
            "/account_bridge/vendor_hosts/0",
            "/account_bridge/files/0",
        ] {
            let mut unknown = v4.clone();
            unknown
                .pointer_mut(pointer)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("extra".into(), json!(1));
            assert_eq!(
                parse(&unknown).err(),
                Some(DesktopReleaseError::Manifest),
                "{pointer}"
            );
        }

        for (pointer, bad) in [
            ("/account_bridge/root", json!("other-bridge")),
            (
                "/account_bridge/protocol",
                json!("wrokbot-account-bridge/2"),
            ),
            ("/account_bridge/plugin_version", json!("7.2.71")),
            ("/account_bridge/plugin_version", json!("7.2.71-wrok.0")),
            ("/account_bridge/executable", json!("missing-binary")),
            ("/account_bridge/vendor_hosts", json!([])),
            ("/account_bridge/vendor_hosts/0/host", json!("*.openai.com")),
            ("/account_bridge/vendor_hosts/0/host", json!("127.0.0.1")),
            ("/account_bridge/vendor_hosts/0/port", json!(8443)),
            (
                "/account_bridge/vendor_hosts/1/host",
                json!("api.openai.com"),
            ),
        ] {
            let mut mutated = v4.clone();
            *mutated.pointer_mut(pointer).unwrap() = bad;
            assert_eq!(
                parse(&mutated).err(),
                Some(DesktopReleaseError::Manifest),
                "{pointer}"
            );
        }
    }

    #[test]
    fn account_bridge_streaming_digest_links_and_extra_files_are_checked_at_open() {
        use std::os::unix::fs::PermissionsExt as _;

        let bin = b"#!/bin/sh\nexit 0\n";
        let manifest = v4_fixture(bin);
        let setup = |root: &Path| -> TrustedDesktopReleaseDigest {
            let expected = write_fixture(root, &manifest);
            let dir = root.join("account-bridge");
            fs::create_dir(&dir).unwrap();
            let exe = dir.join("wrok-account-bridge");
            fs::write(&exe, bin).unwrap();
            fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
            expected
        };

        // Valid `account-bridge/` passes its streaming digest verification and reaches PG check.
        let ok_root = TempRoot::new();
        let ok_digest = setup(&ok_root.0);
        assert_eq!(
            VerifiedDesktopRelease::open(&ok_root.0, ok_digest).err(),
            Some(DesktopReleaseError::Postgres)
        );

        // 1-byte flip, non-executable mode, extra file, empty directory, symlink, and hardlink
        // each fail immediately with `DesktopReleaseError::Resource`.
        for case in 0..6 {
            let root = TempRoot::new();
            let expected = setup(&root.0);
            let exe = root.0.join("account-bridge/wrok-account-bridge");
            match case {
                0 => {
                    let mut flipped = bin.to_vec();
                    flipped[0] ^= 0x01;
                    fs::write(&exe, flipped).unwrap();
                }
                1 => {
                    fs::set_permissions(&exe, fs::Permissions::from_mode(0o644)).unwrap();
                }
                2 => {
                    fs::write(root.0.join("account-bridge/extra.bin"), b"x").unwrap();
                }
                3 => {
                    fs::create_dir(root.0.join("account-bridge/empty")).unwrap();
                }
                4 => {
                    let outside = root.0.join("outside-exe");
                    fs::rename(&exe, &outside).unwrap();
                    symlink(&outside, &exe).unwrap();
                }
                _ => {
                    let outside = root.0.join("outside-hard");
                    fs::hard_link(&exe, &outside).unwrap();
                }
            }
            assert_eq!(
                VerifiedDesktopRelease::open(&root.0, expected).err(),
                Some(DesktopReleaseError::Resource),
                "case {case}"
            );
        }
    }
}
