//! `cargo xtask release root`: assemble one Desktop release resource root and its outer digest.
//!
//! Emits the launcher's closed schema 3 when `--account-bridge-*` inputs are omitted, or closed
//! schema 4 (`spec revision R486`) when `--account-bridge-record` and `--account-bridge-dir` are
//! both provided. Inputs are loaded and checked against the launcher's inventory bounds (spec
//! revision R485 / R486) before anything is written. The launcher's own `--check-release` remains
//! the authority on the result; `--check-with` runs it against the new root and records the outcome.
//!
//! Output layout under `--out` (which must not exist yet):
//! - `resources/`: the release root (`--resource-root`, or `Contents/Resources` in the app);
//! - `release-root-record.json`: outer digest, launcher build environment and optional check.
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use walkdir::WalkDir;

use crate::checked_input;

// Fixed product values of `crates/openmybot-desktop/src/desktop_release.rs`.
const PRODUCT_NAME: &str = "Wrok Bot";
const BUNDLE_IDENTIFIER: &str = "com.acosmi.wrokbot";
const PROTOCOL_SCHEME: &str = "wrokbot";
const MAIN_WINDOW: &str = "main";
const POSTGRES_KEY_STORE_SERVICE: &str = "com.acosmi.wrokbot.postgresql";
const VAULT_KEY_STORE_SERVICE: &str = "com.acosmi.wrokbot.vault";
const RELEASE_MANIFEST_FILE: &str = "wrok-bot-release.json";
const MAINTENANCE_OUTER_FILE: &str = "wrokbot-pg-maintenance-release.json";
const POSTGRES_MANIFEST_FILE: &str = "manifest.json";
const RECORD_FILE: &str = "release-root-record.json";

// Launcher inventory bounds for the outer manifest and the UI, tenant, and account-bridge trees.
const MANIFEST_MAX_BYTES: u64 = 1024 * 1024;
const TENANT_FILE_MAX_BYTES: u64 = 1024 * 1024;
const TREE_MAX_BYTES: u64 = 256 * 1024 * 1024;
const TREE_MAX_ENTRIES: usize = 8192;
const PATH_MAX_BYTES: usize = 512;
const ACCOUNT_BRIDGE_ROOT: &str = "account-bridge";
const ACCOUNT_BRIDGE_PROTOCOL: &str = "wrokbot-account-bridge/1";
const ACCOUNT_BRIDGE_VENDOR_PORT: u16 = 443;
const ACCOUNT_BRIDGE_MAX_VENDOR_HOSTS: usize = 256;
const ACCOUNT_BRIDGE_MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
const ACCOUNT_BRIDGE_MAX_ENTRIES: usize = 8192;

const OPTIONS: [&str; 13] = [
    "mode",
    "ui",
    "tenant",
    "postgres",
    "maintenance",
    "account-bridge-record",
    "account-bridge-dir",
    "provider",
    "agent-budgets",
    "recovery-control",
    "normal-capture",
    "out",
    "check-with",
];

#[derive(Serialize)]
struct Manifest {
    schema: &'static str,
    schema_version: u32,
    product_name: &'static str,
    bundle_identifier: &'static str,
    scheme: &'static str,
    window_label: &'static str,
    core_version: &'static str,
    release_epoch: u64,
    platform: &'static str,
    arch: &'static str,
    ui: ResourceTree,
    tenant: ResourceTree,
    postgres: PostgresResource,
    vault_key_store_service: &'static str,
    provider: ProviderInput,
    agent_budgets: AgentBudgets,
    normal_capture: Option<CaptureRequest>,
    recovery_control: RecoveryControl,
    #[serde(skip_serializing_if = "Option::is_none")]
    account_bridge: Option<AccountBridgeManifestSegment>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountBridgeSignedRecordFile {
    schema: String,
    schema_version: u32,
    plugin_version: String,
    protocol: String,
    protocol_fixture_sha256: String,
    sbom_sha256: String,
    source_commit: String,
    source_tree: String,
    build_recipe: String,
    platform: String,
    arch: String,
    executable: String,
    vendor_hosts: Vec<AccountBridgeVendorHost>,
    files: Vec<AccountBridgePairedFile>,
    manifest_segment: AccountBridgeManifestSegment,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountBridgePairedFile {
    path: String,
    #[allow(dead_code)]
    pre_sign_bytes: u64,
    pre_sign_sha256: String,
    post_sign_bytes: u64,
    post_sign_sha256: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AccountBridgeManifestSegment {
    root: String,
    plugin_version: String,
    protocol: String,
    executable: String,
    vendor_hosts: Vec<AccountBridgeVendorHost>,
    files: Vec<ResourceFile>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AccountBridgeVendorHost {
    host: String,
    port: u16,
}

#[derive(Serialize)]
struct ResourceTree {
    root: &'static str,
    files: Vec<ResourceFile>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ResourceFile {
    path: String,
    bytes: u64,
    sha256: String,
}

#[derive(Serialize)]
struct PostgresResource {
    root: &'static str,
    manifest_sha256: String,
    signing_identity: String,
    key_store_service: &'static str,
}

#[derive(Deserialize, Serialize)]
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

/// Top-level keys are closed here; nested values pass through to the launcher's typed check.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RecoveryControl {
    version: u32,
    host_limits: Value,
    ordinary_startup_bounds: Value,
}

/// Passed through unchanged. It binds destinations by device, inode and uid of this machine.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CaptureRequest {
    request_id: Value,
    trigger: Value,
    profile: Value,
    maintenance_outer_sha256: Value,
    maintenance_root: Value,
    output_root: Value,
    independent_key_medium: Value,
}

/// The recorded signer of a PostgreSQL bundle; `-` marks an ad-hoc signature.
#[derive(Deserialize)]
struct BundleIdentity {
    signing_identity: String,
}

#[derive(Serialize)]
struct Record {
    mode: &'static str,
    release_root: PathBuf,
    manifest_sha256: String,
    launcher_build_env: BTreeMap<&'static str, String>,
    normal_capture: &'static str,
    check_release: Option<CheckRelease>,
}

#[derive(Serialize)]
struct CheckRelease {
    launcher: PathBuf,
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Loaded tree: relative path to (bytes, executable).
type Tree = BTreeMap<String, (Vec<u8>, bool)>;

pub(super) fn run(workspace: &Path, args: &[String]) -> Result<()> {
    let mut options = BTreeMap::new();
    for pair in args.chunks(2) {
        let [key, value] = pair else {
            bail!("release_root_option_value_required: {}", pair[0]);
        };
        let name = key
            .strip_prefix("--")
            .filter(|name| OPTIONS.contains(name))
            .ok_or_else(|| anyhow!("release_root_option_unknown: {key}"))?;
        if value.is_empty() || options.insert(name, PathBuf::from(value)).is_some() {
            bail!("release_root_option_duplicate_or_empty: {key}");
        }
    }
    let option = |name: &str| {
        options
            .get(name)
            .ok_or_else(|| anyhow!("release_root_option_missing: --{name}"))
    };
    let json_input = |name: &str| -> Result<Option<Vec<u8>>> {
        options
            .get(name)
            .map(|path| {
                checked_input::read_argument(path, MANIFEST_MAX_BYTES)
                    .map_err(|error| anyhow!("release_root_input_unreadable: --{name}: {error:?}"))
            })
            .transpose()
    };
    fn parse<T: for<'de> Deserialize<'de>>(name: &str, bytes: &[u8]) -> Result<T> {
        checked_input::json(bytes).with_context(|| format!("release_root_json_invalid: --{name}"))
    }

    // Everything is loaded and checked before the first write.
    let release = match option("mode")?.to_str() {
        Some("release") => true,
        Some("development") => false,
        _ => bail!("release_root_mode_invalid: expected development or release"),
    };
    let ui = load_tree(option("ui")?, Some(ui_file_limit))?;
    let tenant = load_tree(option("tenant")?, Some(|_: &str| TENANT_FILE_MAX_BYTES))?;
    let postgres = load_tree(option("postgres")?, None)?;
    let maintenance = options
        .get("maintenance")
        .map(|path| load_tree(path, None))
        .transpose()?;
    // The launcher build pins the maintenance bundle by the digest of this outer file.
    let maintenance_outer = maintenance
        .as_ref()
        .map(|tree| {
            tree.get(MAINTENANCE_OUTER_FILE)
                .map(|(bytes, _)| sha256(bytes))
                .context("release_root_maintenance_outer_missing")
        })
        .transpose()?;
    let required = |name: &str| -> Result<Vec<u8>> {
        json_input(name)?.ok_or_else(|| anyhow!("release_root_option_missing: --{name}"))
    };
    let provider: ProviderInput = parse("provider", &required("provider")?)?;
    let agent_budgets: AgentBudgets = parse("agent-budgets", &required("agent-budgets")?)?;
    // A release declares both run budgets; without them the SDK gateway is not assembled.
    if release
        && (agent_budgets.stall_timeout_ms.is_none() || agent_budgets.run_deadline_ms.is_none())
    {
        bail!(
            "release_root_agent_budgets_refused: release mode requires stall_timeout_ms and run_deadline_ms"
        );
    }
    let recovery_control: RecoveryControl =
        parse("recovery-control", &required("recovery-control")?)?;
    let account_bridge = match (
        options.get("account-bridge-record"),
        options.get("account-bridge-dir"),
    ) {
        (None, None) => None,
        (Some(_), None) | (None, Some(_)) => {
            bail!(
                "release_root_account_bridge_pair_required: --account-bridge-record and --account-bridge-dir must be supplied together"
            );
        }
        (Some(record_path), Some(dir_path)) => {
            let record_bytes = checked_input::read_argument(record_path, MANIFEST_MAX_BYTES)
                .map_err(|error| {
                    anyhow!("release_root_input_unreadable: --account-bridge-record: {error:?}")
                })?;
            let signed: AccountBridgeSignedRecordFile =
                parse("account-bridge-record", &record_bytes)?;
            let segment = validate_account_bridge_signed_record(&signed)?;
            let declared_paths: BTreeSet<&str> =
                segment.files.iter().map(|f| f.path.as_str()).collect();
            let tree = load_account_bridge_tree(dir_path, &declared_paths)?;
            if tree.len() != segment.files.len() {
                bail!("release_root_account_bridge_inventory_mismatch");
            }
            for declared in &segment.files {
                let Some((bytes, executable)) = tree.get(&declared.path) else {
                    bail!(
                        "release_root_account_bridge_file_missing: {}",
                        declared.path
                    );
                };
                if bytes.len() as u64 != declared.bytes || sha256(bytes) != declared.sha256 {
                    bail!(
                        "release_root_account_bridge_digest_mismatch: {}",
                        declared.path
                    );
                }
                if declared.path == segment.executable && !*executable {
                    bail!(
                        "release_root_account_bridge_executable_mode_missing: {}",
                        declared.path
                    );
                }
            }
            Some((segment, tree))
        }
    };
    let normal_capture: Option<CaptureRequest> = json_input("normal-capture")?
        .map(|bytes| parse("normal-capture", &bytes))
        .transpose()?;
    let out = option("out")?;
    let launcher = options.get("check-with");

    let (postgres_manifest, _) = postgres
        .get(POSTGRES_MANIFEST_FILE)
        .context("release_root_postgres_manifest_missing")?;
    let signing_identity = serde_json::from_slice::<BundleIdentity>(postgres_manifest)
        .context("release_root_postgres_manifest_invalid")?
        .signing_identity;
    // An ad-hoc signed bundle may serve a development root only, never a release root.
    if release && signing_identity == "-" {
        bail!("release_root_ad_hoc_signature_refused: release mode requires a signing identity");
    }
    let engine = fs::read_to_string(workspace.join("crates/openmybot-contracts/src/engine.rs"))
        .context("release_root_epoch_source_unreadable")?;
    let release_epoch =
        regex::Regex::new(r"(?m)^pub const ENGINE_RELEASE_EPOCH: u64 = ([0-9]+);$")?
            .captures(&engine)
            .context("release_root_epoch_missing")?[1]
            .parse()?;
    let host_bound = normal_capture.is_some();
    let schema_version = if account_bridge.is_some() { 4 } else { 3 };
    let manifest = Manifest {
        schema: "wrok-bot-desktop-release",
        schema_version,
        product_name: PRODUCT_NAME,
        bundle_identifier: BUNDLE_IDENTIFIER,
        scheme: PROTOCOL_SCHEME,
        window_label: MAIN_WINDOW,
        // The launcher compares this with its own package version; both use the workspace version.
        core_version: env!("CARGO_PKG_VERSION"),
        release_epoch,
        platform: "macos",
        arch: std::env::consts::ARCH,
        ui: ResourceTree {
            root: "ui",
            files: inventory(&ui),
        },
        tenant: ResourceTree {
            root: "tenant",
            files: inventory(&tenant),
        },
        postgres: PostgresResource {
            root: "postgres",
            manifest_sha256: sha256(postgres_manifest),
            signing_identity,
            key_store_service: POSTGRES_KEY_STORE_SERVICE,
        },
        vault_key_store_service: VAULT_KEY_STORE_SERVICE,
        provider,
        agent_budgets,
        normal_capture,
        recovery_control,
        account_bridge: account_bridge.as_ref().map(|(segment, _)| segment.clone()),
    };
    let mut manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    manifest_bytes.push(b'\n');
    if manifest_bytes.len() as u64 > MANIFEST_MAX_BYTES {
        bail!("release_root_manifest_too_large");
    }

    fs::create_dir(out).with_context(|| {
        format!(
            "release_root_out_not_created (it must not exist): {}",
            out.display()
        )
    })?;
    let resources = out.join("resources");
    let mut trees = vec![("ui", &ui), ("tenant", &tenant), ("postgres", &postgres)];
    if let Some(maintenance) = &maintenance {
        trees.push(("maintenance", maintenance));
    }
    if let Some((_, bridge_tree)) = &account_bridge {
        trees.push(("account-bridge", bridge_tree));
    }
    for (name, tree) in trees {
        for (relative, (bytes, executable)) in tree {
            let path = resources.join(name).join(relative);
            fs::create_dir_all(path.parent().context("release_root_path_invalid")?)?;
            fs::write(&path, bytes)?;
            // Programs keep 0755 and everything else is 0644, as the maintenance bundle requires.
            let mode = if *executable { 0o755 } else { 0o644 };
            fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
        }
    }
    let manifest_path = resources.join(RELEASE_MANIFEST_FILE);
    fs::write(&manifest_path, &manifest_bytes)?;
    fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o644))?;
    for entry in WalkDir::new(out) {
        let entry = entry?;
        if entry.file_type().is_dir() {
            fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o755))?;
        }
    }

    // The launcher requires the canonical absolute root.
    let release_root = fs::canonicalize(&resources)?;
    let manifest_sha256 = sha256(&manifest_bytes);
    let mut launcher_build_env =
        BTreeMap::from([("WROK_BOT_DESKTOP_RELEASE_SHA256", manifest_sha256.clone())]);
    if let Some(outer) = maintenance_outer {
        launcher_build_env.insert("WROK_BOT_PG_MAINTENANCE_BUNDLE_SHA256", outer);
    }
    let check_release = launcher
        .map(|launcher| -> Result<CheckRelease> {
            let output = Command::new(launcher)
                .arg("--resource-root")
                .arg(&release_root)
                .arg("--check-release")
                .output()
                .with_context(|| {
                    format!("release_root_check_not_started: {}", launcher.display())
                })?;
            Ok(CheckRelease {
                launcher: launcher.clone(),
                exit_code: output.status.code(),
                stdout: String::from_utf8_lossy(&output.stdout).trim().to_owned(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            })
        })
        .transpose()?;
    let check_failed = check_release
        .as_ref()
        .is_some_and(|check| check.exit_code != Some(0));
    let record = Record {
        mode: if release { "release" } else { "development" },
        release_root,
        manifest_sha256,
        launcher_build_env,
        normal_capture: if host_bound {
            "host_bound: binds this machine's output and key destinations by device, inode and uid; use this root only on this machine"
        } else {
            "null"
        },
        check_release,
    };
    let mut record_bytes = serde_json::to_vec_pretty(&record)?;
    record_bytes.push(b'\n');
    let record_path = out.join(RECORD_FILE);
    fs::write(&record_path, &record_bytes)?;
    fs::set_permissions(&record_path, fs::Permissions::from_mode(0o644))?;

    println!("release_root={}", record.release_root.display());
    println!("manifest_sha256={}", record.manifest_sha256);
    println!("record={}", record_path.display());
    if host_bound {
        eprintln!(
            "warning: normal_capture is host-bound; use this release root only on this machine"
        );
    }
    if let Some(check) = &record.check_release {
        println!(
            "check_release exit={:?} stdout={} stderr={}",
            check.exit_code, check.stdout, check.stderr
        );
    }
    if check_failed {
        bail!("release_root_check_failed");
    }
    Ok(())
}

fn ui_file_limit(relative: &str) -> u64 {
    if relative == "index.html" {
        1024 * 1024
    } else if Path::new(relative)
        .extension()
        .and_then(|value| value.to_str())
        == Some("wasm")
    {
        16 * 1024 * 1024
    } else {
        8 * 1024 * 1024
    }
}

/// Loads one input tree of plain directories and regular files. `limit` selects the launcher's
/// inventory bounds (UI and tenant); the PostgreSQL trees are verified by their own manifests.
fn load_tree(source: &Path, limit: Option<fn(&str) -> u64>) -> Result<Tree> {
    if !fs::symlink_metadata(source)
        .with_context(|| format!("release_root_input_missing: {}", source.display()))?
        .is_dir()
    {
        bail!("release_root_input_not_directory: {}", source.display());
    }
    let mut files = Vec::new();
    let mut names = BTreeSet::new();
    let (mut entries, mut total) = (0_usize, 0_u64);
    for entry in WalkDir::new(source).min_depth(1) {
        let entry = entry?;
        let metadata = entry.metadata()?;
        let relative = entry
            .path()
            .strip_prefix(source)?
            .to_str()
            .context("release_root_path_not_utf8")?
            .to_owned();
        if metadata.mode() & 0o7000 != 0 {
            bail!("release_root_input_mode_invalid: {relative}");
        }
        if !metadata.is_dir() && !metadata.is_file() {
            bail!("release_root_input_not_regular: {relative}");
        }
        entries += 1;
        if let Some(limit) = limit {
            if !valid_relative_path(&relative)
                || !names.insert(relative.to_ascii_lowercase())
                || (metadata.is_file() && metadata.len() > limit(&relative))
            {
                bail!("release_root_inventory_invalid: {relative}");
            }
            total += metadata.len();
        }
        if metadata.is_file() {
            files.push((relative, metadata.mode() & 0o111 != 0));
        }
    }
    if limit.is_some() && (files.is_empty() || entries > TREE_MAX_ENTRIES || total > TREE_MAX_BYTES)
    {
        bail!("release_root_inventory_limit: {}", source.display());
    }
    files
        .into_iter()
        .map(|(relative, executable)| {
            use rustix::fs::{Mode, OFlags};
            use std::io::Read as _;
            let path = source.join(&relative);
            let fd = rustix::fs::open(
                &path,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .with_context(|| format!("open account-bridge file {relative}"))?;
            let file = fs::File::from(fd);
            let meta = file.metadata()?;
            if !meta.is_file() || meta.nlink() != 1 {
                bail!("release_root_input_not_regular: {relative}");
            }
            if meta.len() > ACCOUNT_BRIDGE_MAX_TOTAL_BYTES {
                bail!("release_root_account_bridge_bytes_exceeded");
            }
            let mut bytes = Vec::with_capacity(meta.len() as usize);
            file.take(meta.len().saturating_add(1))
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 != meta.len() {
                bail!("release_root_account_bridge_file_changed: {relative}");
            }
            Ok((relative, (bytes, executable)))
        })
        .collect()
}

/// The launcher's relative path rule for the UI and tenant inventories.
fn valid_relative_path(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= PATH_MAX_BYTES
        && value.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
}

fn valid_lower_hex(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_plugin_version(value: &str) -> bool {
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

fn valid_exact_vendor_host(host: &str) -> bool {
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

fn valid_build_recipe(recipe: &str, source_commit: &str) -> bool {
    !recipe.is_empty()
        && recipe.len() <= 512
        && !recipe.starts_with('/')
        && !recipe.contains('\\')
        && !recipe.contains("..")
        && recipe.contains(source_commit)
        && !recipe.contains("://")
        && recipe.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

fn validate_account_bridge_signed_record(
    signed: &AccountBridgeSignedRecordFile,
) -> Result<AccountBridgeManifestSegment> {
    let seg = &signed.manifest_segment;
    if signed.schema != "wrokbot-account-bridge-signed-record"
        || signed.schema_version != 1
        || signed.platform != "macos"
        || signed.arch != std::env::consts::ARCH
        || signed.protocol != ACCOUNT_BRIDGE_PROTOCOL
        || !valid_plugin_version(&signed.plugin_version)
        || !valid_lower_hex(&signed.protocol_fixture_sha256, 64)
        || !valid_lower_hex(&signed.sbom_sha256, 64)
        || !valid_lower_hex(&signed.source_commit, 40)
        || !valid_lower_hex(&signed.source_tree, 40)
        || !valid_build_recipe(&signed.build_recipe, &signed.source_commit)
        || !valid_relative_path(&signed.executable)
        || seg.root != ACCOUNT_BRIDGE_ROOT
        || seg.plugin_version != signed.plugin_version
        || seg.protocol != signed.protocol
        || seg.executable != signed.executable
        || seg.vendor_hosts != signed.vendor_hosts
        || seg.vendor_hosts.is_empty()
        || seg.vendor_hosts.len() > ACCOUNT_BRIDGE_MAX_VENDOR_HOSTS
        || seg.files.is_empty()
        || seg.files.len() > ACCOUNT_BRIDGE_MAX_ENTRIES
        || signed.files.len() != seg.files.len()
    {
        bail!("release_root_account_bridge_record_invalid");
    }
    let mut seen_hosts = BTreeSet::new();
    for entry in &seg.vendor_hosts {
        if entry.port != ACCOUNT_BRIDGE_VENDOR_PORT
            || !valid_exact_vendor_host(&entry.host)
            || !seen_hosts.insert(entry.host.as_str())
        {
            bail!("release_root_account_bridge_vendor_hosts_invalid");
        }
    }
    let mut lower_names = BTreeSet::new();
    let mut total_bytes = 0_u64;
    let mut found_executable = false;
    for (paired, declared) in signed.files.iter().zip(seg.files.iter()) {
        if !valid_relative_path(&declared.path)
            || !valid_lower_hex(&declared.sha256, 64)
            || !lower_names.insert(declared.path.to_ascii_lowercase())
            || paired.path != declared.path
            || !valid_lower_hex(&paired.pre_sign_sha256, 64)
            || paired.post_sign_bytes != declared.bytes
            || paired.post_sign_sha256 != declared.sha256
        {
            bail!("release_root_account_bridge_inventory_invalid");
        }
        total_bytes = total_bytes
            .checked_add(declared.bytes)
            .ok_or_else(|| anyhow!("release_root_account_bridge_bytes_overflow"))?;
        if total_bytes > ACCOUNT_BRIDGE_MAX_TOTAL_BYTES {
            bail!("release_root_account_bridge_bytes_exceeded");
        }
        if declared.path == seg.executable {
            found_executable = true;
        }
    }
    if !found_executable {
        bail!("release_root_account_bridge_executable_missing");
    }
    Ok(seg.clone())
}

fn load_account_bridge_tree(source: &Path, declared_paths: &BTreeSet<&str>) -> Result<Tree> {
    let root_meta = fs::symlink_metadata(source)
        .with_context(|| format!("release_root_input_missing: {}", source.display()))?;
    if !root_meta.is_dir() || root_meta.file_type().is_symlink() {
        bail!("release_root_input_not_directory: {}", source.display());
    }
    let mut files = Vec::new();
    let mut lower_names = BTreeSet::new();
    let mut entries = 0_usize;
    let mut total_bytes = 0_u64;
    for entry in WalkDir::new(source).follow_links(false).min_depth(1) {
        let entry = entry?;
        entries += 1;
        if entries > ACCOUNT_BRIDGE_MAX_ENTRIES {
            bail!("release_root_account_bridge_inventory_limit");
        }
        let metadata = fs::symlink_metadata(entry.path())?;
        if metadata.file_type().is_symlink() || (!metadata.is_dir() && !metadata.is_file()) {
            bail!("release_root_input_not_regular: {}", entry.path().display());
        }
        if metadata.mode() & 0o7000 != 0 {
            bail!(
                "release_root_input_mode_invalid: {}",
                entry.path().display()
            );
        }
        let relative = entry
            .path()
            .strip_prefix(source)?
            .to_str()
            .context("release_root_path_not_utf8")?
            .to_owned();
        if !valid_relative_path(&relative) {
            bail!("release_root_account_bridge_path_invalid: {relative}");
        }
        if metadata.is_dir() {
            let prefix = format!("{relative}/");
            if !declared_paths.iter().any(|path| path.starts_with(&prefix)) {
                bail!("release_root_account_bridge_undeclared_directory: {relative}");
            }
        } else {
            if !lower_names.insert(relative.to_ascii_lowercase())
                || !declared_paths.contains(relative.as_str())
            {
                bail!("release_root_account_bridge_inventory_mismatch: {relative}");
            }
            total_bytes = total_bytes
                .checked_add(metadata.len())
                .ok_or_else(|| anyhow!("release_root_account_bridge_bytes_overflow"))?;
            if total_bytes > ACCOUNT_BRIDGE_MAX_TOTAL_BYTES {
                bail!("release_root_account_bridge_bytes_exceeded");
            }
            files.push((relative, metadata.mode() & 0o111 != 0));
        }
    }
    files
        .into_iter()
        .map(|(relative, executable)| {
            use rustix::fs::{Mode, OFlags};
            use std::io::Read as _;
            let path = source.join(&relative);
            let fd = rustix::fs::open(
                &path,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .with_context(|| format!("open account-bridge file {relative}"))?;
            let file = fs::File::from(fd);
            let meta = file.metadata()?;
            if !meta.is_file() || meta.nlink() != 1 {
                bail!("release_root_input_not_regular: {relative}");
            }
            if meta.len() > ACCOUNT_BRIDGE_MAX_TOTAL_BYTES {
                bail!("release_root_account_bridge_bytes_exceeded");
            }
            let mut bytes = Vec::with_capacity(meta.len() as usize);
            file.take(meta.len().saturating_add(1))
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 != meta.len() {
                bail!("release_root_account_bridge_file_changed: {relative}");
            }
            Ok((relative, (bytes, executable)))
        })
        .collect()
}

fn inventory(tree: &Tree) -> Vec<ResourceFile> {
    tree.iter()
        .map(|(path, (bytes, _))| ResourceFile {
            path: path.clone(),
            bytes: bytes.len() as u64,
            sha256: sha256(bytes),
        })
        .collect()
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir().canonicalize().unwrap().join(format!(
                "xtask-release-root-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn write(&self, relative: &str, bytes: &[u8]) -> PathBuf {
            let path = self.0.join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, bytes).unwrap();
            path
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn workspace() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    /// A shape-only input set. The launcher would reject its PostgreSQL bundle; these tests cover
    /// the builder, and the launcher's `--check-release` is exercised against real trees.
    fn inputs(temp: &Temp) -> Vec<String> {
        temp.write("in/ui/index.html", b"<!doctype html>");
        temp.write("in/ui/openmybot-bootstrap.mjs", b"export {};");
        temp.write("in/ui/fonts/a.woff2", b"font");
        for name in [
            "brand.yaml",
            "agents.yaml",
            "channels.yaml",
            "model.yaml",
            "knowledge.yaml",
        ] {
            temp.write(&format!("in/tenant/{name}"), name.as_bytes());
        }
        temp.write(
            "in/postgres/manifest.json",
            br#"{"schema":"openbot-postgres-sidecar-bundle","signing_identity":"unit"}"#,
        );
        let program = temp.write("in/postgres/bin/postgres", b"program");
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
        temp.write("in/maintenance/wrokbot-pg-maintenance-release.json", b"{}");
        temp.write(
            "in/provider.json",
            br#"{"base_url":"https://api.example.invalid/v1/","egress_allow_cidrs":[]}"#,
        );
        temp.write(
            "in/budgets.json",
            br#"{"stall_timeout_ms":30000,"run_deadline_ms":300000,"max_output_tokens":4096}"#,
        );
        temp.write(
            "in/recovery.json",
            br#"{"version":1,"hostLimits":{"maxRequestBytes":65536},"ordinaryStartupBounds":{"effectNs":1,"convergenceNs":1}}"#,
        );
        let input = |name: &str| temp.0.join("in").join(name).display().to_string();
        [
            ("--ui", input("ui")),
            ("--tenant", input("tenant")),
            ("--postgres", input("postgres")),
            ("--maintenance", input("maintenance")),
            ("--provider", input("provider.json")),
            ("--agent-budgets", input("budgets.json")),
            ("--recovery-control", input("recovery.json")),
            ("--mode", "release".to_owned()),
        ]
        .into_iter()
        .flat_map(|(key, value)| [key.to_owned(), value])
        .collect()
    }

    fn build(args: &[String], out: &Path) -> Result<()> {
        let mut args = args.to_vec();
        args.extend(["--out".to_owned(), out.display().to_string()]);
        run(&workspace(), &args)
    }

    fn rejected(args: &[String], temp: &Temp, code: &str) {
        let out = temp.0.join("out-rejected");
        let error = format!("{:#}", build(args, &out).unwrap_err());
        assert!(error.contains(code), "{error}");
        assert!(!out.exists(), "{code}: nothing may be written");
    }

    #[test]
    fn root_is_deterministic_closed_and_normalized() {
        let temp = Temp::new();
        let args = inputs(&temp);
        build(&args, &temp.0.join("a")).unwrap();
        build(&args, &temp.0.join("b")).unwrap();
        let manifest_a = fs::read(temp.0.join("a/resources").join(RELEASE_MANIFEST_FILE)).unwrap();
        let manifest_b = fs::read(temp.0.join("b/resources").join(RELEASE_MANIFEST_FILE)).unwrap();
        assert_eq!(manifest_a, manifest_b);
        let record: Value =
            serde_json::from_slice(&fs::read(temp.0.join("a").join(RECORD_FILE)).unwrap()).unwrap();
        assert_eq!(record["manifest_sha256"], sha256(&manifest_a));
        assert_eq!(
            record["launcher_build_env"]["WROK_BOT_DESKTOP_RELEASE_SHA256"],
            sha256(&manifest_a)
        );
        assert_eq!(
            record["launcher_build_env"]["WROK_BOT_PG_MAINTENANCE_BUNDLE_SHA256"],
            sha256(b"{}")
        );
        assert_eq!(record["normal_capture"], "null");

        let manifest: Value = serde_json::from_slice(&manifest_a).unwrap();
        let keys: Vec<_> = manifest.as_object().unwrap().keys().cloned().collect();
        let mut expected = vec![
            "schema",
            "schema_version",
            "product_name",
            "bundle_identifier",
            "scheme",
            "window_label",
            "core_version",
            "release_epoch",
            "platform",
            "arch",
            "ui",
            "tenant",
            "postgres",
            "vault_key_store_service",
            "provider",
            "agent_budgets",
            "normal_capture",
            "recovery_control",
        ];
        expected.sort_unstable();
        let mut keys = keys;
        keys.sort_unstable();
        assert_eq!(keys, expected);
        assert_eq!(manifest["schema_version"], 3);
        let engine =
            fs::read_to_string(workspace().join("crates/openmybot-contracts/src/engine.rs"))
                .unwrap();
        let epoch = manifest["release_epoch"].as_u64().unwrap();
        assert!(engine.contains(&format!(
            "\npub const ENGINE_RELEASE_EPOCH: u64 = {epoch};\n"
        )));
        assert_eq!(manifest["normal_capture"], Value::Null);
        assert_eq!(manifest["postgres"]["signing_identity"], "unit");
        let ui_paths: Vec<_> = manifest["ui"]["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|file| file["path"].as_str().unwrap())
            .collect();
        assert_eq!(
            ui_paths,
            ["fonts/a.woff2", "index.html", "openmybot-bootstrap.mjs"]
        );

        let mode = |relative: &str| {
            fs::metadata(temp.0.join("a").join(relative))
                .unwrap()
                .mode()
                & 0o7777
        };
        assert_eq!(mode("resources"), 0o755);
        assert_eq!(mode("resources/ui/fonts"), 0o755);
        assert_eq!(mode("resources/ui/index.html"), 0o644);
        assert_eq!(mode("resources/postgres/bin/postgres"), 0o755);
        assert_eq!(mode("resources/maintenance"), 0o755);
        assert_eq!(mode(&format!("resources/{RELEASE_MANIFEST_FILE}")), 0o644);
    }

    #[test]
    fn capture_request_passes_through_and_marks_the_root_host_bound() {
        let temp = Temp::new();
        let mut args = inputs(&temp);
        let request = br#"{"request_id":"r","trigger":"t","profile":{"native":{"z":1,"a":2}},"maintenance_outer_sha256":"m","maintenance_root":"maintenance","output_root":{"absolute_path":"/o","device":1,"inode":2,"uid":3},"independent_key_medium":{"absolute_path":"/k","device":1,"inode":4,"uid":3}}"#;
        let path = temp.write("in/capture.json", request);
        args.extend(["--normal-capture".to_owned(), path.display().to_string()]);
        build(&args, &temp.0.join("a")).unwrap();
        let manifest: Value = serde_json::from_slice(
            &fs::read(temp.0.join("a/resources").join(RELEASE_MANIFEST_FILE)).unwrap(),
        )
        .unwrap();
        let request: Value = serde_json::from_slice(request).unwrap();
        assert_eq!(manifest["normal_capture"], request);
        let record: Value =
            serde_json::from_slice(&fs::read(temp.0.join("a").join(RECORD_FILE)).unwrap()).unwrap();
        assert!(
            record["normal_capture"]
                .as_str()
                .unwrap()
                .starts_with("host_bound")
        );
    }

    #[test]
    fn release_mode_refuses_ad_hoc_bundles_and_development_mode_records_itself() {
        let temp = Temp::new();
        let args = inputs(&temp);
        let mode = |args: &[String], mode: &str| {
            let mut args = args.to_vec();
            let index = args.iter().position(|arg| arg == "--mode").unwrap();
            args[index + 1] = mode.to_owned();
            args
        };
        rejected(&mode(&args, "staging"), &temp, "release_root_mode_invalid");
        let without_mode: Vec<_> = args
            .chunks(2)
            .filter(|pair| pair[0] != "--mode")
            .flatten()
            .cloned()
            .collect();
        rejected(&without_mode, &temp, "release_root_option_missing: --mode");
        temp.write("in/postgres/manifest.json", br#"{"signing_identity":"-"}"#);
        rejected(&args, &temp, "release_root_ad_hoc_signature_refused");
        build(&mode(&args, "development"), &temp.0.join("dev")).unwrap();
        let record: Value =
            serde_json::from_slice(&fs::read(temp.0.join("dev").join(RECORD_FILE)).unwrap())
                .unwrap();
        assert_eq!(record["mode"], "development");
    }

    #[test]
    fn release_mode_requires_both_run_budgets() {
        let temp = Temp::new();
        let args = inputs(&temp);
        for budgets in [
            &br#"{"stall_timeout_ms":30000,"max_output_tokens":4096}"#[..],
            br#"{"run_deadline_ms":300000,"max_output_tokens":4096}"#,
        ] {
            temp.write("in/budgets.json", budgets);
            rejected(&args, &temp, "release_root_agent_budgets_refused");
        }
        temp.write("in/budgets.json", br#"{"max_output_tokens":4096}"#);
        let mut development = args.clone();
        let index = development.iter().position(|arg| arg == "--mode").unwrap();
        development[index + 1] = "development".to_owned();
        build(&development, &temp.0.join("dev")).unwrap();
        let manifest: Value = serde_json::from_slice(
            &fs::read(temp.0.join("dev/resources").join(RELEASE_MANIFEST_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(manifest["agent_budgets"]["stall_timeout_ms"], Value::Null);
        assert_eq!(manifest["agent_budgets"]["run_deadline_ms"], Value::Null);
    }

    #[test]
    fn invalid_inputs_are_refused_before_any_write() {
        let temp = Temp::new();
        let args = inputs(&temp);
        let replace = |key: &str, value: &Path| {
            let mut args = args.clone();
            let index = args.iter().position(|arg| arg == key).unwrap();
            args[index + 1] = value.display().to_string();
            args
        };

        rejected(
            &replace("--ui", &temp.0.join("missing")),
            &temp,
            "release_root_input_missing",
        );
        let without_tenant: Vec<_> = args
            .chunks(2)
            .filter(|pair| pair[0] != "--tenant")
            .flatten()
            .cloned()
            .collect();
        rejected(
            &without_tenant,
            &temp,
            "release_root_option_missing: --tenant",
        );
        let mut unknown = args.clone();
        unknown.extend(["--signing".to_owned(), "x".to_owned()]);
        rejected(&unknown, &temp, "release_root_option_unknown");

        for (key, file, body) in [
            (
                "--provider",
                "p.json",
                &br#"{"base_url":"https://a.invalid/","egress_allow_cidrs":[],"x":1}"#[..],
            ),
            (
                "--agent-budgets",
                "b.json",
                br#"{"stall_timeout_ms":1,"run_deadline_ms":1,"max_output_tokens":1,"x":1}"#,
            ),
            (
                "--recovery-control",
                "r.json",
                br#"{"version":1,"hostLimits":{},"ordinaryStartupBounds":{},"x":1}"#,
            ),
            ("--normal-capture", "c.json", br#"{"request_id":"r","x":1}"#),
            (
                "--provider",
                "d.json",
                br#"{"base_url":"a","base_url":"b","egress_allow_cidrs":[]}"#,
            ),
        ] {
            let path = temp.write(&format!("in/{file}"), body);
            let mut bad = args.clone();
            if key == "--normal-capture" {
                bad.extend([key.to_owned(), path.display().to_string()]);
            } else {
                bad = replace(key, &path);
            }
            rejected(&bad, &temp, &format!("release_root_json_invalid: {key}"));
        }

        let ui = |name: &str| {
            let root = temp.0.join(name);
            fs::create_dir_all(&root).unwrap();
            fs::write(root.join("index.html"), b"x").unwrap();
            root
        };
        let large = ui("ui-large");
        fs::File::create(large.join("app.js"))
            .unwrap()
            .set_len(8 * 1024 * 1024 + 1)
            .unwrap();
        rejected(
            &replace("--ui", &large),
            &temp,
            "release_root_inventory_invalid: app.js",
        );
        let total = ui("ui-total");
        for index in 0..17 {
            fs::File::create(total.join(format!("{index}.wasm")))
                .unwrap()
                .set_len(16 * 1024 * 1024)
                .unwrap();
        }
        rejected(
            &replace("--ui", &total),
            &temp,
            "release_root_inventory_limit",
        );
        let many = ui("ui-many");
        for index in 0..TREE_MAX_ENTRIES {
            fs::write(many.join(format!("{index}.js")), b"").unwrap();
        }
        rejected(
            &replace("--ui", &many),
            &temp,
            "release_root_inventory_limit",
        );
        let long = ui("ui-long");
        let deep = long.join("a".repeat(200)).join("b".repeat(200));
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("c".repeat(120)), b"x").unwrap();
        rejected(
            &replace("--ui", &long),
            &temp,
            "release_root_inventory_invalid",
        );
        let name = ui("ui-name");
        fs::write(name.join("a b.js"), b"x").unwrap();
        rejected(
            &replace("--ui", &name),
            &temp,
            "release_root_inventory_invalid: a b.js",
        );
        let tenant = temp.0.join("tenant-large");
        fs::create_dir(&tenant).unwrap();
        fs::File::create(tenant.join("brand.yaml"))
            .unwrap()
            .set_len(TENANT_FILE_MAX_BYTES + 1)
            .unwrap();
        rejected(
            &replace("--tenant", &tenant),
            &temp,
            "release_root_inventory_invalid: brand.yaml",
        );

        let maintenance = temp.0.join("maintenance-without-outer");
        fs::create_dir(&maintenance).unwrap();
        fs::write(maintenance.join("other.json"), b"{}").unwrap();
        rejected(
            &replace("--maintenance", &maintenance),
            &temp,
            "release_root_maintenance_outer_missing",
        );

        let setuid = temp.0.join("pg-setuid");
        fs::create_dir(&setuid).unwrap();
        fs::write(setuid.join("manifest.json"), b"{}").unwrap();
        fs::write(setuid.join("postgres"), b"x").unwrap();
        fs::set_permissions(setuid.join("postgres"), fs::Permissions::from_mode(0o4755)).unwrap();
        rejected(
            &replace("--postgres", &setuid),
            &temp,
            "release_root_input_mode_invalid: postgres",
        );
        let linked = ui("ui-link");
        std::os::unix::fs::symlink("/etc/hosts", linked.join("hosts.js")).unwrap();
        rejected(
            &replace("--ui", &linked),
            &temp,
            "release_root_input_not_regular: hosts.js",
        );

        let existing = temp.0.join("existing");
        fs::create_dir(&existing).unwrap();
        let error = format!("{:#}", build(&args, &existing).unwrap_err());
        assert!(error.contains("release_root_out_not_created"), "{error}");
        assert_eq!(fs::read_dir(&existing).unwrap().count(), 0);
    }

    #[test]
    fn account_bridge_inputs_produce_schema_4_and_reject_mismatches() {
        let temp = Temp::new();
        let base_args = inputs(&temp);
        let bin_bytes = b"#!/bin/sh\necho bridge\n";
        let bin_sha = sha256(bin_bytes);
        let bin_path = temp.write("in/account-bridge/bin/wrokbot-account-bridge", bin_bytes);
        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).unwrap();
        let bridge_dir = temp.0.join("in/account-bridge");
        let commit = "1111111111111111111111111111111111111111";
        let tree = "2222222222222222222222222222222222222222";
        let fixture_sha = "3333333333333333333333333333333333333333333333333333333333333333";
        let sbom_sha = "4444444444444444444444444444444444444444444444444444444444444444";
        let make_record = |overrides: &dyn Fn(&mut Value)| -> PathBuf {
            let mut val = serde_json::json!({
                "schema": "wrokbot-account-bridge-signed-record",
                "schema_version": 1,
                "plugin_version": "7.2.71-wrok.1",
                "protocol": "wrokbot-account-bridge/1",
                "protocol_fixture_sha256": fixture_sha,
                "sbom_sha256": sbom_sha,
                "source_commit": commit,
                "source_tree": tree,
                "build_recipe": format!("scripts/build-macos-wrok.sh --commit {commit}"),
                "platform": "macos",
                "arch": std::env::consts::ARCH,
                "executable": "bin/wrokbot-account-bridge",
                "vendor_hosts": [{ "host": "api.anthropic.com", "port": 443 }],
                "files": [{
                    "path": "bin/wrokbot-account-bridge",
                    "pre_sign_bytes": bin_bytes.len() as u64,
                    "pre_sign_sha256": bin_sha,
                    "post_sign_bytes": bin_bytes.len() as u64,
                    "post_sign_sha256": bin_sha,
                }],
                "manifest_segment": {
                    "root": "account-bridge",
                    "plugin_version": "7.2.71-wrok.1",
                    "protocol": "wrokbot-account-bridge/1",
                    "executable": "bin/wrokbot-account-bridge",
                    "vendor_hosts": [{ "host": "api.anthropic.com", "port": 443 }],
                    "files": [{
                        "path": "bin/wrokbot-account-bridge",
                        "bytes": bin_bytes.len() as u64,
                        "sha256": bin_sha,
                    }]
                }
            });
            overrides(&mut val);
            let name = format!(
                "in/account-bridge-signed-{}.json",
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            temp.write(&name, &serde_json::to_vec_pretty(&val).unwrap())
        };

        let record_path = make_record(&|_| {});

        // Schema 3 unchanged when account bridge inputs are omitted.
        let out_v3 = temp.0.join("out-v3");
        build(&base_args, &out_v3).unwrap();
        let manifest_v3: Value = serde_json::from_slice(
            &fs::read(out_v3.join("resources").join(RELEASE_MANIFEST_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(manifest_v3["schema_version"], 3);
        assert!(manifest_v3.get("account_bridge").is_none());

        // Missing pair must fail closed with zero output written.
        let mut only_record = base_args.clone();
        only_record.extend([
            "--account-bridge-record".to_owned(),
            record_path.display().to_string(),
        ]);
        let out_pair = temp.0.join("out-pair");
        let err = format!("{:#}", build(&only_record, &out_pair).unwrap_err());
        assert!(
            err.contains("release_root_account_bridge_pair_required"),
            "{err}"
        );
        assert!(!out_pair.exists());

        let mut only_dir = base_args.clone();
        only_dir.extend([
            "--account-bridge-dir".to_owned(),
            bridge_dir.display().to_string(),
        ]);
        let out_pair_dir = temp.0.join("out-pair-dir");
        let err = format!("{:#}", build(&only_dir, &out_pair_dir).unwrap_err());
        assert!(
            err.contains("release_root_account_bridge_pair_required"),
            "{err}"
        );
        assert!(!out_pair_dir.exists());

        // Valid pair emits schema_version 4 with copied executable and manifest segment.
        let run_with = |rec: &Path, dir: &Path, label: &str| {
            let mut args = base_args.clone();
            args.extend([
                "--account-bridge-record".to_owned(),
                rec.display().to_string(),
                "--account-bridge-dir".to_owned(),
                dir.display().to_string(),
            ]);
            let out = temp.0.join(label);
            let res = build(&args, &out);
            (res, out)
        };

        let (res, out_ok) = run_with(&record_path, &bridge_dir, "out-v4");
        res.unwrap();
        let manifest: Value = serde_json::from_slice(
            &fs::read(out_ok.join("resources").join(RELEASE_MANIFEST_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(manifest["schema_version"], 4);
        assert_eq!(
            manifest["account_bridge"]["plugin_version"],
            "7.2.71-wrok.1"
        );
        let copied = out_ok.join("resources/account-bridge/bin/wrokbot-account-bridge");
        assert_eq!(fs::read(&copied).unwrap(), bin_bytes);
        assert_eq!(fs::metadata(&copied).unwrap().mode() & 0o777, 0o755);

        // P0 #1: Duplicate path smuggling attempt must fail closed.
        let dup_dir = temp.0.join("in/account-bridge-dup");
        fs::create_dir_all(dup_dir.join("bin")).unwrap();
        fs::write(dup_dir.join("bin/wrokbot-account-bridge"), bin_bytes).unwrap();
        fs::set_permissions(
            dup_dir.join("bin/wrokbot-account-bridge"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        fs::write(dup_dir.join("bin/smuggled"), b"evil").unwrap();
        let dup_rec = make_record(&|v| {
            let f = v["files"][0].clone();
            v["files"].as_array_mut().unwrap().push(f);
            let mf = v["manifest_segment"]["files"][0].clone();
            v["manifest_segment"]["files"]
                .as_array_mut()
                .unwrap()
                .push(mf);
        });
        let (res, out) = run_with(&dup_rec, &dup_dir, "out-dup");
        assert!(format!("{:#}", res.unwrap_err()).contains("inventory_invalid"));
        assert!(!out.exists());

        // P0 #2: Executable missing from files must fail closed.
        let missing_exec = make_record(&|v| {
            v["executable"] = serde_json::json!("bin/not-in-files");
            v["manifest_segment"]["executable"] = serde_json::json!("bin/not-in-files");
        });
        let (res, out) = run_with(&missing_exec, &bridge_dir, "out-missing-exec");
        assert!(format!("{:#}", res.unwrap_err()).contains("executable_missing"));
        assert!(!out.exists());

        // P1 #4: Invalid vendor_hosts (non-443 port, wildcard, IP, duplicate) must fail closed.
        for (label, hosts) in [
            (
                "out-port",
                serde_json::json!([{ "host": "api.anthropic.com", "port": 8443 }]),
            ),
            (
                "out-wild",
                serde_json::json!([{ "host": "*.anthropic.com", "port": 443 }]),
            ),
            (
                "out-ip",
                serde_json::json!([{ "host": "127.0.0.1", "port": 443 }]),
            ),
            (
                "out-dup-host",
                serde_json::json!([
                    { "host": "api.anthropic.com", "port": 443 },
                    { "host": "api.anthropic.com", "port": 443 }
                ]),
            ),
        ] {
            let rec = make_record(&|v| {
                v["vendor_hosts"] = hosts.clone();
                v["manifest_segment"]["vendor_hosts"] = hosts.clone();
            });
            let (res, out) = run_with(&rec, &bridge_dir, label);
            assert!(
                format!("{:#}", res.unwrap_err()).contains("vendor_hosts_invalid"),
                "{label}"
            );
            assert!(!out.exists());
        }

        // P1 #5: Invalid plugin_version must fail closed.
        for (label, bad_ver) in [
            ("out-ver-empty", ""),
            ("out-ver-no-wrok", "7.2.71"),
            ("out-ver-zero", "7.2.71-wrok.0"),
        ] {
            let rec = make_record(&|v| {
                v["plugin_version"] = serde_json::json!(bad_ver);
                v["manifest_segment"]["plugin_version"] = serde_json::json!(bad_ver);
            });
            let (res, out) = run_with(&rec, &bridge_dir, label);
            assert!(
                format!("{:#}", res.unwrap_err()).contains("record_invalid"),
                "{label}"
            );
            assert!(!out.exists());
        }

        // P1 #6: Wrong arch, top-level vs manifest_segment mismatch, or unknown field must fail closed.
        let wrong_arch = make_record(&|v| {
            v["arch"] = serde_json::json!(if std::env::consts::ARCH == "aarch64" {
                "x86_64"
            } else {
                "aarch64"
            });
        });
        let (res, out) = run_with(&wrong_arch, &bridge_dir, "out-arch");
        assert!(format!("{:#}", res.unwrap_err()).contains("record_invalid"));
        assert!(!out.exists());

        let mismatch_seg = make_record(&|v| {
            v["manifest_segment"]["plugin_version"] = serde_json::json!("7.2.71-wrok.2");
        });
        let (res, out) = run_with(&mismatch_seg, &bridge_dir, "out-seg-mismatch");
        assert!(format!("{:#}", res.unwrap_err()).contains("record_invalid"));
        assert!(!out.exists());

        let unknown_field = make_record(&|v| {
            v["extra_field"] = serde_json::json!(true);
        });
        let (res, out) = run_with(&unknown_field, &bridge_dir, "out-unknown");
        assert!(res.is_err());
        assert!(!out.exists());

        // P2 #9: Undeclared empty subdirectory must fail closed.
        let subdir_dir = temp.0.join("in/account-bridge-empty-subdir");
        fs::create_dir_all(subdir_dir.join("bin")).unwrap();
        fs::create_dir_all(subdir_dir.join("empty")).unwrap();
        fs::write(subdir_dir.join("bin/wrokbot-account-bridge"), bin_bytes).unwrap();
        fs::set_permissions(
            subdir_dir.join("bin/wrokbot-account-bridge"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let (res, out) = run_with(&record_path, &subdir_dir, "out-empty-subdir");
        assert!(format!("{:#}", res.unwrap_err()).contains("undeclared_directory"));
        assert!(!out.exists());

        // Tampered file on disk must fail closed.
        fs::write(&bin_path, b"#!/bin/sh\necho tampered\n").unwrap();
        let (res, out) = run_with(&record_path, &bridge_dir, "out-tamper");
        assert!(
            format!("{:#}", res.unwrap_err())
                .contains("release_root_account_bridge_digest_mismatch")
        );
        assert!(!out.exists());
    }

    #[test]
    fn fixed_values_match_the_launcher_source() {
        let source =
            fs::read_to_string(workspace().join("crates/openmybot-desktop/src/desktop_release.rs"))
                .unwrap();
        for line in [
            format!("pub const PRODUCT_NAME: &str = \"{PRODUCT_NAME}\";"),
            format!("pub const BUNDLE_IDENTIFIER: &str = \"{BUNDLE_IDENTIFIER}\";"),
            format!("pub const PROTOCOL_SCHEME: &str = \"{PROTOCOL_SCHEME}\";"),
            format!("pub const MAIN_WINDOW: &str = \"{MAIN_WINDOW}\";"),
            format!(
                "pub const POSTGRES_KEY_STORE_SERVICE: &str = \"{POSTGRES_KEY_STORE_SERVICE}\";"
            ),
            format!("pub const VAULT_KEY_STORE_SERVICE: &str = \"{VAULT_KEY_STORE_SERVICE}\";"),
            format!("pub const RELEASE_MANIFEST_FILE: &str = \"{RELEASE_MANIFEST_FILE}\";"),
            "const MANIFEST_MAX_BYTES: u64 = 1024 * 1024;".to_owned(),
            "const TENANT_FILE_MAX_BYTES: u64 = 1024 * 1024;".to_owned(),
            "const TREE_MAX_BYTES: u64 = 256 * 1024 * 1024;".to_owned(),
            format!("const TREE_MAX_ENTRIES: usize = {TREE_MAX_ENTRIES};"),
            format!("value.len() <= {PATH_MAX_BYTES}"),
        ] {
            assert!(source.contains(&line), "{line}");
        }
        let bridge_source = fs::read_to_string(
            workspace().join("crates/openmybot-desktop/src/account_bridge_supervisor.rs"),
        )
        .unwrap();
        for line in [
            format!("pub const ACCOUNT_BRIDGE_ROOT: &str = \"{ACCOUNT_BRIDGE_ROOT}\";"),
            format!("pub const ACCOUNT_BRIDGE_VENDOR_PORT: u16 = {ACCOUNT_BRIDGE_VENDOR_PORT};"),
            "const ACCOUNT_BRIDGE_MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;".to_owned(),
            format!("const ACCOUNT_BRIDGE_MAX_ENTRIES: usize = {ACCOUNT_BRIDGE_MAX_ENTRIES};"),
        ] {
            assert!(bridge_source.contains(&line), "{line}");
        }
    }
}
