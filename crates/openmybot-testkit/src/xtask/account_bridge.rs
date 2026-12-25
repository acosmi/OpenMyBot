//! `cargo xtask account-bridge <stage|record-signed>`: pre-sign staging against
//! `tools/account-bridge-plugin-pins.toml` and post-sign digest pairing for the built-in account
//! bridge plugin (spec revision R486).

use std::path::Path;

use anyhow::Result;

#[cfg(target_os = "macos")]
mod macos {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs::{self, File, OpenOptions};
    use std::io::{Read, Write};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::{Path, PathBuf};

    use anyhow::{Context, Result, anyhow, bail};
    use serde::{Deserialize, Serialize};
    use sha2::{Digest, Sha256};

    const PINS_RELPATH: &str = "tools/account-bridge-plugin-pins.toml";
    const PROTOCOL_FIXTURE_RELPATH: &str = "fixtures/account-bridge/protocol-1";
    const PINS_SCHEMA: &str = "wrokbot-account-bridge-plugin-pins";
    const STAGE_RECORD_SCHEMA: &str = "wrokbot-account-bridge-stage-record";
    const SIGNED_RECORD_SCHEMA: &str = "wrokbot-account-bridge-signed-record";
    const SCHEMA_VERSION: u32 = 1;
    const EXPECTED_PROTOCOL: &str = "wrokbot-account-bridge/1";
    const ACCOUNT_BRIDGE_ROOT: &str = "account-bridge";
    const VENDOR_PORT: u16 = 443;
    const MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
    const MAX_ENTRIES: usize = 8192;
    const HASH_BUFFER_BYTES: usize = 64 * 1024;
    const O_NOFOLLOW: i32 = 0x100;
    const O_NONBLOCK: i32 = 0x4;

    #[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub(super) struct VendorHost {
        pub(super) host: String,
        pub(super) port: u16,
    }

    #[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub(super) struct PinnedFile {
        pub(super) path: String,
        pub(super) bytes: u64,
        pub(super) sha256: String,
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct PinnedTarget {
        pub(super) platform: String,
        pub(super) arch: String,
        pub(super) executable: String,
        pub(super) files: Vec<PinnedFile>,
    }

    #[derive(Clone, Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct AccountBridgePins {
        pub(super) schema: String,
        pub(super) schema_version: u32,
        pub(super) plugin_version: String,
        pub(super) protocol: String,
        pub(super) protocol_fixture_sha256: String,
        pub(super) sbom_sha256: String,
        pub(super) source_commit: String,
        pub(super) source_tree: String,
        pub(super) build_recipe: String,
        pub(super) vendor_hosts: Vec<VendorHost>,
        pub(super) targets: Vec<PinnedTarget>,
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct StageRecordFile {
        pub(super) path: String,
        pub(super) pre_sign_bytes: u64,
        pub(super) pre_sign_sha256: String,
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct StageRecord {
        pub(super) schema: String,
        pub(super) schema_version: u32,
        pub(super) plugin_version: String,
        pub(super) protocol: String,
        pub(super) protocol_fixture_sha256: String,
        pub(super) sbom_sha256: String,
        pub(super) source_commit: String,
        pub(super) source_tree: String,
        pub(super) build_recipe: String,
        pub(super) platform: String,
        pub(super) arch: String,
        pub(super) executable: String,
        pub(super) vendor_hosts: Vec<VendorHost>,
        pub(super) files: Vec<StageRecordFile>,
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct PairedFileRecord {
        pub(super) path: String,
        pub(super) pre_sign_bytes: u64,
        pub(super) pre_sign_sha256: String,
        pub(super) post_sign_bytes: u64,
        pub(super) post_sign_sha256: String,
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct ManifestSegment {
        pub(super) root: String,
        pub(super) plugin_version: String,
        pub(super) protocol: String,
        pub(super) executable: String,
        pub(super) vendor_hosts: Vec<VendorHost>,
        pub(super) files: Vec<PinnedFile>,
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct SignedRecord {
        pub(super) schema: String,
        pub(super) schema_version: u32,
        pub(super) plugin_version: String,
        pub(super) protocol: String,
        pub(super) protocol_fixture_sha256: String,
        pub(super) sbom_sha256: String,
        pub(super) source_commit: String,
        pub(super) source_tree: String,
        pub(super) build_recipe: String,
        pub(super) platform: String,
        pub(super) arch: String,
        pub(super) executable: String,
        pub(super) vendor_hosts: Vec<VendorHost>,
        pub(super) files: Vec<PairedFileRecord>,
        pub(super) manifest_segment: ManifestSegment,
    }

    pub(super) fn run(root: &Path, args: &[String]) -> Result<()> {
        let Some(command) = args.first().map(String::as_str) else {
            bail!("account_bridge_subcommand_required: expected one of: stage, record-signed");
        };
        let mut options = parse_options(&args[1..])?;
        match command {
            "stage" => {
                let input = take_abs(&mut options, "input")?;
                let app = take_abs(&mut options, "app")?;
                let record = take_abs(&mut options, "record")?;
                finish_options(options)?;
                let pins_path = root.join(PINS_RELPATH);
                stage_with_pins(root, &pins_path, &input, &app, &record)
            }
            "record-signed" => {
                let app = take_abs(&mut options, "app")?;
                let stage_record = take_abs(&mut options, "stage-record")?;
                let out = take_abs(&mut options, "out")?;
                finish_options(options)?;
                let segment = record_signed(&app, &stage_record, &out)?;
                println!("{}", serde_json::to_string_pretty(&segment)?);
                Ok(())
            }
            other => bail!(
                "account_bridge_subcommand_unknown: `{other}` (expected stage or record-signed)"
            ),
        }
    }

    pub(super) fn stage_with_pins(
        workspace_root: &Path,
        pins_path: &Path,
        input_dir: &Path,
        app_path: &Path,
        record_out: &Path,
    ) -> Result<()> {
        let pins_text = fs::read_to_string(pins_path)
            .with_context(|| format!("read {}", pins_path.display()))?;
        let pins: AccountBridgePins =
            toml::from_str(&pins_text).context("account_bridge_pins_invalid_toml")?;
        if pins.schema != PINS_SCHEMA || pins.schema_version != SCHEMA_VERSION {
            bail!("account_bridge_pins_schema_invalid");
        }
        if pins.protocol != EXPECTED_PROTOCOL {
            bail!("account_bridge_pins_protocol_invalid");
        }
        if !valid_lower_hex(&pins.protocol_fixture_sha256, 64) {
            bail!("account_bridge_pins_fixture_digest_invalid");
        }
        let actual_fixture_digest =
            compute_fixture_directory_digest(&workspace_root.join(PROTOCOL_FIXTURE_RELPATH))?;
        if actual_fixture_digest != pins.protocol_fixture_sha256 {
            bail!(
                "account_bridge_protocol_fixture_mismatch: pinned={} actual={actual_fixture_digest}",
                pins.protocol_fixture_sha256
            );
        }

        if pins.targets.is_empty() {
            if !pins.plugin_version.is_empty()
                || !pins.sbom_sha256.is_empty()
                || !pins.source_commit.is_empty()
                || !pins.source_tree.is_empty()
                || !pins.build_recipe.is_empty()
                || !pins.vendor_hosts.is_empty()
            {
                bail!(
                    "account_bridge_pins_incomplete: empty targets require empty artifact metadata"
                );
            }
            bail!("account_bridge_no_pinned_target");
        }

        validate_populated_pins_metadata(&pins)?;

        let mut seen_targets = BTreeSet::new();
        let mut matched_target: Option<&PinnedTarget> = None;
        for target in &pins.targets {
            validate_target(target)?;
            if !seen_targets.insert((target.platform.as_str(), target.arch.as_str())) {
                bail!("account_bridge_pins_duplicate_target");
            }
            if target.platform == "macos" && target.arch == std::env::consts::ARCH {
                matched_target = Some(target);
            }
        }
        let Some(target) = matched_target else {
            bail!("account_bridge_no_pinned_target");
        };

        if fs::symlink_metadata(record_out).is_ok() {
            bail!("account_bridge_output_already_exists: --record");
        }
        let resources_dir = validate_app_resources_dir(app_path)?;
        let dest_dir = resources_dir.join(ACCOUNT_BRIDGE_ROOT);
        if fs::symlink_metadata(&dest_dir).is_ok() {
            bail!("account_bridge_already_staged");
        }

        let expected_files: BTreeMap<&str, &PinnedFile> = target
            .files
            .iter()
            .map(|file| (file.path.as_str(), file))
            .collect();
        let actual_input = scan_and_hash_tree(input_dir, Some(&expected_files), None)?;
        if actual_input.len() != expected_files.len() {
            bail!("account_bridge_pin_mismatch: missing declared input file");
        }

        let staging_dir =
            resources_dir.join(format!(".account-bridge.staging-{}", std::process::id()));
        if fs::symlink_metadata(&staging_dir).is_ok() {
            fs::remove_dir_all(&staging_dir).context("clean leftover staging dir")?;
        }
        let copy_result = (|| -> Result<()> {
            fs::create_dir(&staging_dir)?;
            fs::set_permissions(&staging_dir, fs::Permissions::from_mode(0o755))?;
            for pinned in &target.files {
                let src = input_dir.join(&pinned.path);
                let dst = staging_dir.join(&pinned.path);
                if let Some(parent) = dst.parent() {
                    create_subdir_chain(&staging_dir, parent)?;
                }
                copy_verified_regular_file(
                    &src,
                    &dst,
                    pinned.bytes,
                    &pinned.sha256,
                    pinned.path == target.executable,
                )?;
            }
            fs::rename(&staging_dir, &dest_dir)?;
            Ok(())
        })();
        if let Err(err) = copy_result {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }

        let record = StageRecord {
            schema: STAGE_RECORD_SCHEMA.to_owned(),
            schema_version: SCHEMA_VERSION,
            plugin_version: pins.plugin_version.clone(),
            protocol: pins.protocol.clone(),
            protocol_fixture_sha256: pins.protocol_fixture_sha256.clone(),
            sbom_sha256: pins.sbom_sha256.clone(),
            source_commit: pins.source_commit.clone(),
            source_tree: pins.source_tree.clone(),
            build_recipe: pins.build_recipe.clone(),
            platform: target.platform.clone(),
            arch: target.arch.clone(),
            executable: target.executable.clone(),
            vendor_hosts: pins.vendor_hosts.clone(),
            files: target
                .files
                .iter()
                .map(|file| StageRecordFile {
                    path: file.path.clone(),
                    pre_sign_bytes: file.bytes,
                    pre_sign_sha256: file.sha256.clone(),
                })
                .collect(),
        };
        write_new_json_0600(record_out, &record)?;
        Ok(())
    }

    pub(super) fn record_signed(
        app_path: &Path,
        stage_record_path: &Path,
        out_path: &Path,
    ) -> Result<ManifestSegment> {
        if fs::symlink_metadata(out_path).is_ok() {
            bail!("account_bridge_output_already_exists: --out");
        }
        let stage_bytes = fs::read(stage_record_path)
            .with_context(|| format!("read {}", stage_record_path.display()))?;
        let stage: StageRecord =
            serde_json::from_slice(&stage_bytes).context("account_bridge_stage_record_invalid")?;
        validate_stage_record(&stage)?;

        let resources_dir = validate_app_resources_dir(app_path)?;
        let bridge_dir = resources_dir.join(ACCOUNT_BRIDGE_ROOT);
        let declared_paths: BTreeSet<&str> = stage.files.iter().map(|f| f.path.as_str()).collect();
        let signed_files = scan_and_hash_tree(
            &bridge_dir,
            None,
            Some((&declared_paths, &stage.executable)),
        )?;
        if signed_files.len() != stage.files.len() {
            bail!("account_bridge_signed_inventory_mismatch: missing staged file");
        }

        let mut paired_files = Vec::with_capacity(stage.files.len());
        let mut manifest_files = Vec::with_capacity(stage.files.len());
        for pre in &stage.files {
            let Some((post_bytes, post_sha256)) = signed_files.get(pre.path.as_str()) else {
                bail!("account_bridge_signed_inventory_mismatch: {}", pre.path);
            };
            paired_files.push(PairedFileRecord {
                path: pre.path.clone(),
                pre_sign_bytes: pre.pre_sign_bytes,
                pre_sign_sha256: pre.pre_sign_sha256.clone(),
                post_sign_bytes: *post_bytes,
                post_sign_sha256: post_sha256.clone(),
            });
            manifest_files.push(PinnedFile {
                path: pre.path.clone(),
                bytes: *post_bytes,
                sha256: post_sha256.clone(),
            });
        }

        let manifest_segment = ManifestSegment {
            root: ACCOUNT_BRIDGE_ROOT.to_owned(),
            plugin_version: stage.plugin_version.clone(),
            protocol: stage.protocol.clone(),
            executable: stage.executable.clone(),
            vendor_hosts: stage.vendor_hosts.clone(),
            files: manifest_files,
        };
        let signed_record = SignedRecord {
            schema: SIGNED_RECORD_SCHEMA.to_owned(),
            schema_version: SCHEMA_VERSION,
            plugin_version: stage.plugin_version,
            protocol: stage.protocol,
            protocol_fixture_sha256: stage.protocol_fixture_sha256,
            sbom_sha256: stage.sbom_sha256,
            source_commit: stage.source_commit,
            source_tree: stage.source_tree,
            build_recipe: stage.build_recipe,
            platform: stage.platform,
            arch: stage.arch,
            executable: stage.executable,
            vendor_hosts: stage.vendor_hosts,
            files: paired_files,
            manifest_segment: manifest_segment.clone(),
        };
        write_new_json_0600(out_path, &signed_record)?;
        Ok(manifest_segment)
    }

    fn validate_populated_pins_metadata(pins: &AccountBridgePins) -> Result<()> {
        if !valid_plugin_version(&pins.plugin_version) {
            bail!("account_bridge_pins_plugin_version_invalid");
        }
        if !valid_lower_hex(&pins.sbom_sha256, 64) {
            bail!("account_bridge_pins_sbom_sha256_invalid");
        }
        if !valid_lower_hex(&pins.source_commit, 40) || !valid_lower_hex(&pins.source_tree, 40) {
            bail!("account_bridge_pins_source_revision_invalid");
        }
        if !valid_build_recipe(&pins.build_recipe, &pins.source_commit) {
            bail!("account_bridge_pins_build_recipe_invalid");
        }
        validate_vendor_hosts(&pins.vendor_hosts)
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

    fn validate_vendor_hosts(hosts: &[VendorHost]) -> Result<()> {
        if hosts.is_empty() || hosts.len() > 256 {
            bail!("account_bridge_vendor_hosts_invalid");
        }
        let mut seen = BTreeSet::new();
        for item in hosts {
            if item.port != VENDOR_PORT
                || !valid_exact_vendor_host(&item.host)
                || !seen.insert(item.host.as_str())
            {
                bail!("account_bridge_vendor_hosts_invalid");
            }
        }
        Ok(())
    }

    fn validate_target(target: &PinnedTarget) -> Result<()> {
        if target.platform.is_empty()
            || target.arch.is_empty()
            || !valid_relative_path(&target.executable)
            || target.files.is_empty()
            || target.files.len() > MAX_ENTRIES
        {
            bail!("account_bridge_target_invalid");
        }
        let mut names = BTreeSet::new();
        let mut total_bytes = 0_u64;
        let mut found_executable = false;
        for file in &target.files {
            if !valid_relative_path(&file.path)
                || !valid_lower_hex(&file.sha256, 64)
                || !names.insert(file.path.to_ascii_lowercase())
            {
                bail!("account_bridge_target_file_invalid");
            }
            total_bytes = total_bytes
                .checked_add(file.bytes)
                .ok_or_else(|| anyhow!("account_bridge_target_bytes_overflow"))?;
            if total_bytes > MAX_TOTAL_BYTES {
                bail!("account_bridge_target_bytes_exceeded");
            }
            if file.path == target.executable {
                found_executable = true;
            }
        }
        if !found_executable {
            bail!("account_bridge_target_executable_missing");
        }
        Ok(())
    }

    fn validate_stage_record(record: &StageRecord) -> Result<()> {
        if record.schema != STAGE_RECORD_SCHEMA
            || record.schema_version != SCHEMA_VERSION
            || record.protocol != EXPECTED_PROTOCOL
            || !valid_plugin_version(&record.plugin_version)
            || !valid_lower_hex(&record.protocol_fixture_sha256, 64)
            || !valid_lower_hex(&record.sbom_sha256, 64)
            || !valid_lower_hex(&record.source_commit, 40)
            || !valid_lower_hex(&record.source_tree, 40)
            || !valid_build_recipe(&record.build_recipe, &record.source_commit)
            || record.platform != "macos"
            || record.arch != std::env::consts::ARCH
            || !valid_relative_path(&record.executable)
            || record.files.is_empty()
            || record.files.len() > MAX_ENTRIES
        {
            bail!("account_bridge_stage_record_invalid");
        }
        validate_vendor_hosts(&record.vendor_hosts)?;
        let mut names = BTreeSet::new();
        let mut found_exec = false;
        for file in &record.files {
            if !valid_relative_path(&file.path)
                || !valid_lower_hex(&file.pre_sign_sha256, 64)
                || !names.insert(file.path.to_ascii_lowercase())
            {
                bail!("account_bridge_stage_record_invalid");
            }
            if file.path == record.executable {
                found_exec = true;
            }
        }
        if !found_exec {
            bail!("account_bridge_stage_record_invalid");
        }
        Ok(())
    }

    fn validate_app_resources_dir(app_path: &Path) -> Result<PathBuf> {
        if app_path.extension().and_then(|ext| ext.to_str()) != Some("app") {
            bail!("account_bridge_app_invalid: expected .app bundle directory");
        }
        require_real_dir(app_path)?;
        let contents = app_path.join("Contents");
        require_real_dir(&contents)?;
        let resources = contents.join("Resources");
        require_real_dir(&resources)?;
        Ok(resources)
    }

    fn scan_and_hash_tree(
        root: &Path,
        expected_pins: Option<&BTreeMap<&str, &PinnedFile>>,
        expected_signed: Option<(&BTreeSet<&str>, &str)>,
    ) -> Result<BTreeMap<String, (u64, String)>> {
        require_real_dir(root)?;
        let mut pending = vec![root.to_path_buf()];
        let mut visited = 0_usize;
        let mut total_bytes = 0_u64;
        let mut out = BTreeMap::new();
        while let Some(dir) = pending.pop() {
            for entry in fs::read_dir(&dir)? {
                visited += 1;
                if visited > MAX_ENTRIES {
                    bail!("account_bridge_tree_too_many_entries");
                }
                let path = entry?.path();
                let meta = fs::symlink_metadata(&path)?;
                if meta.file_type().is_symlink() {
                    bail!("account_bridge_symlink_rejected");
                }
                let relative = path
                    .strip_prefix(root)
                    .ok()
                    .and_then(Path::to_str)
                    .ok_or_else(|| anyhow!("account_bridge_path_invalid"))?;
                if !valid_relative_path(relative) {
                    bail!("account_bridge_path_invalid: {relative}");
                }
                if meta.is_dir() {
                    let prefix = format!("{relative}/");
                    let has_declared_descendant = if let Some(pins) = expected_pins {
                        pins.keys().any(|item| item.starts_with(&prefix))
                    } else if let Some((paths, _)) = expected_signed {
                        paths.iter().any(|item| item.starts_with(&prefix))
                    } else {
                        true
                    };
                    if !has_declared_descendant {
                        bail!("account_bridge_undeclared_directory: {relative}");
                    }
                    pending.push(path);
                } else {
                    if let Some(pins) = expected_pins {
                        let Some(expected) = pins.get(relative) else {
                            bail!("account_bridge_pin_mismatch: unexpected file `{relative}`");
                        };
                        let (bytes, sha256) = stream_hash_regular_file(&path, false)?;
                        if bytes != expected.bytes || sha256 != expected.sha256 {
                            bail!("account_bridge_pin_mismatch: `{relative}`");
                        }
                        total_bytes = total_bytes
                            .checked_add(bytes)
                            .ok_or_else(|| anyhow!("account_bridge_bytes_overflow"))?;
                        if total_bytes > MAX_TOTAL_BYTES {
                            bail!("account_bridge_bytes_exceeded");
                        }
                        out.insert(relative.to_owned(), (bytes, sha256));
                    } else if let Some((paths, executable)) = expected_signed {
                        if !paths.contains(relative) {
                            bail!(
                                "account_bridge_signed_inventory_mismatch: unexpected `{relative}`"
                            );
                        }
                        let (bytes, sha256) =
                            stream_hash_regular_file(&path, relative == executable)?;
                        total_bytes = total_bytes
                            .checked_add(bytes)
                            .ok_or_else(|| anyhow!("account_bridge_bytes_overflow"))?;
                        if total_bytes > MAX_TOTAL_BYTES {
                            bail!("account_bridge_bytes_exceeded");
                        }
                        out.insert(relative.to_owned(), (bytes, sha256));
                    }
                }
            }
        }
        Ok(out)
    }

    fn compute_fixture_directory_digest(fixture_root: &Path) -> Result<String> {
        require_real_dir(fixture_root)?;
        let mut pending = vec![fixture_root.to_path_buf()];
        let mut files = BTreeMap::new();
        while let Some(dir) = pending.pop() {
            for entry in fs::read_dir(&dir)? {
                let path = entry?.path();
                let meta = fs::symlink_metadata(&path)?;
                if meta.file_type().is_symlink() {
                    bail!("account_bridge_fixture_symlink_rejected");
                }
                if meta.is_dir() {
                    pending.push(path);
                } else if meta.is_file() {
                    let rel = path
                        .strip_prefix(fixture_root)
                        .ok()
                        .and_then(Path::to_str)
                        .ok_or_else(|| anyhow!("account_bridge_fixture_path_invalid"))?
                        .to_owned();
                    let (_, digest) = stream_hash_regular_file(&path, false)?;
                    files.insert(rel, digest);
                } else {
                    bail!("account_bridge_fixture_entry_invalid");
                }
            }
        }
        if files.is_empty() {
            bail!("account_bridge_fixture_empty");
        }
        let mut listing = String::new();
        for (rel, digest) in files {
            listing.push_str(&digest);
            listing.push_str("  ");
            listing.push_str(&rel);
            listing.push('\n');
        }
        Ok(format!("{:x}", Sha256::digest(listing.as_bytes())))
    }

    fn stream_hash_regular_file(path: &Path, require_exec: bool) -> Result<(u64, String)> {
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_file() || meta.file_type().is_symlink() {
            bail!("account_bridge_not_regular_file");
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | O_NONBLOCK)
            .open(path)?;
        let opened = file.metadata()?;
        if !opened.is_file() || opened.nlink() != 1 {
            bail!("account_bridge_link_or_non_regular_rejected");
        }
        if require_exec && (opened.mode() & 0o111) == 0 {
            bail!("account_bridge_executable_mode_missing");
        }
        let expected_len = opened.len();
        let mut reader = file.take(expected_len.saturating_add(1));
        let mut buf = [0_u8; HASH_BUFFER_BYTES];
        let mut hasher = Sha256::new();
        let mut total = 0_u64;
        loop {
            let count = reader.read(&mut buf)?;
            if count == 0 {
                break;
            }
            total = total
                .checked_add(count as u64)
                .ok_or_else(|| anyhow!("account_bridge_bytes_overflow"))?;
            if total > expected_len || total > MAX_TOTAL_BYTES {
                bail!("account_bridge_file_changed_during_read");
            }
            hasher.update(&buf[..count]);
        }
        if total != expected_len {
            bail!("account_bridge_file_changed_during_read");
        }
        Ok((total, format!("{:x}", hasher.finalize())))
    }

    fn copy_verified_regular_file(
        src: &Path,
        dst: &Path,
        expected_bytes: u64,
        expected_sha256: &str,
        executable: bool,
    ) -> Result<()> {
        let meta = fs::symlink_metadata(src)?;
        if !meta.is_file() || meta.file_type().is_symlink() {
            bail!("account_bridge_not_regular_file");
        }
        let input = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | O_NONBLOCK)
            .open(src)?;
        let opened = input.metadata()?;
        if !opened.is_file() || opened.nlink() != 1 || opened.len() != expected_bytes {
            bail!("account_bridge_pin_mismatch: source metadata changed");
        }
        let mode = if executable { 0o755 } else { 0o644 };
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(O_NOFOLLOW)
            .open(dst)?;
        let mut reader = input.take(expected_bytes.saturating_add(1));
        let mut buf = [0_u8; HASH_BUFFER_BYTES];
        let mut hasher = Sha256::new();
        let mut total = 0_u64;
        loop {
            let count = reader.read(&mut buf)?;
            if count == 0 {
                break;
            }
            total = total
                .checked_add(count as u64)
                .ok_or_else(|| anyhow!("account_bridge_bytes_overflow"))?;
            if total > expected_bytes {
                bail!("account_bridge_pin_mismatch: source grew during stage");
            }
            hasher.update(&buf[..count]);
            out.write_all(&buf[..count])?;
        }
        if total != expected_bytes || format!("{:x}", hasher.finalize()) != expected_sha256 {
            bail!("account_bridge_pin_mismatch: source digest changed during stage");
        }
        out.sync_all()?;
        Ok(())
    }

    fn create_subdir_chain(base: &Path, leaf: &Path) -> Result<()> {
        let rel = leaf
            .strip_prefix(base)
            .map_err(|_| anyhow!("account_bridge_staging_path_invalid"))?;
        let mut cur = base.to_path_buf();
        for comp in rel.components() {
            cur.push(comp);
            if fs::symlink_metadata(&cur).is_err() {
                fs::create_dir(&cur)?;
                fs::set_permissions(&cur, fs::Permissions::from_mode(0o755))?;
            }
        }
        Ok(())
    }

    fn write_new_json_0600<T: Serialize>(path: &Path, value: &T) -> Result<()> {
        let parent = path
            .parent()
            .ok_or_else(|| anyhow!("account_bridge_output_parent_missing"))?;
        require_real_dir(parent)?;
        let mut bytes = serde_json::to_vec_pretty(value)?;
        bytes.push(b'\n');
        let mut file: File = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW)
            .open(path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    }

    fn require_real_dir(path: &Path) -> Result<()> {
        let meta = fs::symlink_metadata(path)
            .with_context(|| format!("stat directory {}", path.display()))?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            bail!("account_bridge_directory_invalid: {}", path.display());
        }
        Ok(())
    }

    fn parse_options(args: &[String]) -> Result<BTreeMap<String, String>> {
        if !args.len().is_multiple_of(2) {
            bail!("account_bridge_option_value_required");
        }
        let mut out = BTreeMap::new();
        for pair in args.as_chunks::<2>().0 {
            let key = pair[0]
                .strip_prefix("--")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("account_bridge_option_invalid: {}", pair[0]))?;
            if pair[1].is_empty() || out.insert(key.to_owned(), pair[1].clone()).is_some() {
                bail!("account_bridge_option_duplicate_or_empty: --{key}");
            }
        }
        Ok(out)
    }

    fn take_abs(options: &mut BTreeMap<String, String>, key: &str) -> Result<PathBuf> {
        let raw = options
            .remove(key)
            .ok_or_else(|| anyhow!("account_bridge_option_missing: --{key}"))?;
        let path = PathBuf::from(raw);
        if !path.is_absolute() {
            bail!("account_bridge_absolute_path_required: --{key}");
        }
        Ok(path)
    }

    fn finish_options(options: BTreeMap<String, String>) -> Result<()> {
        if let Some(unknown) = options.keys().next() {
            bail!("account_bridge_option_unknown: --{unknown}");
        }
        Ok(())
    }

    fn valid_lower_hex(value: &str, expected_len: usize) -> bool {
        value.len() == expected_len
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }

    fn valid_plugin_version(value: &str) -> bool {
        if value.is_empty()
            || value.len() > 128
            || !value.bytes().all(|b| (0x21..=0x7e).contains(&b))
        {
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

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicU64, Ordering};

        const FIXTURE_DIGEST: &str =
            "0928d15b8f790c178ddcac6261936efd27623be5908089252fd669c9b2a1e65f";

        static NEXT: AtomicU64 = AtomicU64::new(0);

        struct TempDir(PathBuf);

        impl TempDir {
            fn new() -> Self {
                let dir = std::env::temp_dir().canonicalize().unwrap().join(format!(
                    "wrok-xtask-account-bridge-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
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

        fn workspace() -> PathBuf {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../..")
                .canonicalize()
                .unwrap()
        }

        fn make_app(parent: &Path) -> PathBuf {
            let app = parent.join("Wrok Bot.app");
            fs::create_dir_all(app.join("Contents/Resources")).unwrap();
            app
        }

        fn sha256_hex(bytes: &[u8]) -> String {
            format!("{:x}", Sha256::digest(bytes))
        }

        fn populated_pins_toml(exe_bytes: &[u8], notice_bytes: &[u8]) -> String {
            let commit = "1111111111111111111111111111111111111111";
            let tree = "2222222222222222222222222222222222222222";
            let sbom = "3333333333333333333333333333333333333333333333333333333333333333";
            format!(
                r#"schema = "wrokbot-account-bridge-plugin-pins"
schema_version = 1
plugin_version = "7.2.71-wrok.1"
protocol = "wrokbot-account-bridge/1"
protocol_fixture_sha256 = "{FIXTURE_DIGEST}"
sbom_sha256 = "{sbom}"
source_commit = "{commit}"
source_tree = "{tree}"
build_recipe = "scripts/build-wrok-plugin.sh@{commit}"

[[vendor_hosts]]
host = "api.openai.com"
port = 443

[[vendor_hosts]]
host = "api.anthropic.com"
port = 443

[[targets]]
platform = "macos"
arch = "{arch}"
executable = "wrok-account-bridge"

  [[targets.files]]
  path = "wrok-account-bridge"
  bytes = {exe_len}
  sha256 = "{exe_sha}"

  [[targets.files]]
  path = "support/notices.txt"
  bytes = {notice_len}
  sha256 = "{notice_sha}"
"#,
                arch = std::env::consts::ARCH,
                exe_len = exe_bytes.len(),
                exe_sha = sha256_hex(exe_bytes),
                notice_len = notice_bytes.len(),
                notice_sha = sha256_hex(notice_bytes),
            )
        }

        #[test]
        fn committed_pins_verify_fixture_digest_and_enforce_pinned_artifact() {
            let ws = workspace();
            let temp = TempDir::new();
            let input = temp.0.join("input");
            fs::create_dir(&input).unwrap();
            let app = make_app(&temp.0);
            let record = temp.0.join("stage-record.json");

            // Committed pins carry a populated macOS aarch64 target, so an empty input dir
            // passes fixture verification and metadata/target validation, then fails closed
            // on missing declared artifact on aarch64 (or no pinned target on other macOS arches).
            let err = run(
                &ws,
                &[
                    "stage".to_owned(),
                    "--input".to_owned(),
                    input.display().to_string(),
                    "--app".to_owned(),
                    app.display().to_string(),
                    "--record".to_owned(),
                    record.display().to_string(),
                ],
            )
            .unwrap_err()
            .to_string();
            let expected_err = if cfg!(target_arch = "aarch64") {
                "account_bridge_pin_mismatch"
            } else {
                "account_bridge_no_pinned_target"
            };
            assert!(err.contains(expected_err), "{err}");
            assert!(!app.join("Contents/Resources/account-bridge").exists());
            assert!(!record.exists());

            // Empty `targets` still verifies fixture digest first, then fails with no pinned target.
            let empty_pins = temp.0.join("empty-pins.toml");
            fs::write(
                &empty_pins,
                format!(
                    r#"schema = "wrokbot-account-bridge-plugin-pins"
schema_version = 1
plugin_version = ""
protocol = "wrokbot-account-bridge/1"
protocol_fixture_sha256 = "{FIXTURE_DIGEST}"
sbom_sha256 = ""
source_commit = ""
source_tree = ""
build_recipe = ""
vendor_hosts = []
targets = []
"#
                ),
            )
            .unwrap();
            let err = stage_with_pins(&ws, &empty_pins, &input, &app, &record)
                .unwrap_err()
                .to_string();
            assert!(err.contains("account_bridge_no_pinned_target"), "{err}");

            // Even with empty `targets`, a drifted protocol fixture digest fails first.
            let bad_fixture_pins = temp.0.join("bad-fixture.toml");
            fs::write(
                &bad_fixture_pins,
                format!(
                    r#"schema = "wrokbot-account-bridge-plugin-pins"
schema_version = 1
plugin_version = ""
protocol = "wrokbot-account-bridge/1"
protocol_fixture_sha256 = "{}"
sbom_sha256 = ""
source_commit = ""
source_tree = ""
build_recipe = ""
vendor_hosts = []
targets = []
"#,
                    "0".repeat(64)
                ),
            )
            .unwrap();
            let err = stage_with_pins(&ws, &bad_fixture_pins, &input, &app, &record)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("account_bridge_protocol_fixture_mismatch"),
                "{err}"
            );

            // Half-filled metadata with empty `targets` is also rejected.
            let half_pins = temp.0.join("half-pins.toml");
            fs::write(
                &half_pins,
                format!(
                    r#"schema = "wrokbot-account-bridge-plugin-pins"
schema_version = 1
plugin_version = "7.2.71-wrok.1"
protocol = "wrokbot-account-bridge/1"
protocol_fixture_sha256 = "{FIXTURE_DIGEST}"
sbom_sha256 = ""
source_commit = ""
source_tree = ""
build_recipe = ""
vendor_hosts = []
targets = []
"#
                ),
            )
            .unwrap();
            let err = stage_with_pins(&ws, &half_pins, &input, &app, &record)
                .unwrap_err()
                .to_string();
            assert!(err.contains("account_bridge_pins_incomplete"), "{err}");
        }

        #[test]
        fn stage_rejects_pin_mismatch_extra_missing_links_and_invalid_vendor_hosts() {
            let ws = workspace();
            let exe = b"#!/bin/sh\necho unsigned\n";
            let notice = b"MIT License\n";

            // Invalid vendor port or wildcard host in pins must fail closed.
            for bad_host_block in [
                "host = \"*.openai.com\"\nport = 443",
                "host = \"api.openai.com\"\nport = 8443",
            ] {
                let temp = TempDir::new();
                let pins_file = temp.0.join("pins.toml");
                let text = populated_pins_toml(exe, notice).replacen(
                    "host = \"api.openai.com\"\nport = 443",
                    bad_host_block,
                    1,
                );
                fs::write(&pins_file, text).unwrap();
                let input = temp.0.join("input");
                fs::create_dir_all(input.join("support")).unwrap();
                fs::write(input.join("wrok-account-bridge"), exe).unwrap();
                fs::write(input.join("support/notices.txt"), notice).unwrap();
                let app = make_app(&temp.0);
                let record = temp.0.join("record.json");
                let err = stage_with_pins(&ws, &pins_file, &input, &app, &record)
                    .unwrap_err()
                    .to_string();
                assert!(err.contains("account_bridge_vendor_hosts_invalid"), "{err}");
            }

            // Digest flip, extra file, missing file, symlink, and hardlink all fail without
            // leaving `Contents/Resources/account-bridge` or `record.json`.
            for case in 0..5 {
                let temp = TempDir::new();
                let pins_file = temp.0.join("pins.toml");
                fs::write(&pins_file, populated_pins_toml(exe, notice)).unwrap();
                let input = temp.0.join("input");
                fs::create_dir_all(input.join("support")).unwrap();
                let exe_path = input.join("wrok-account-bridge");
                fs::write(&exe_path, exe).unwrap();
                fs::write(input.join("support/notices.txt"), notice).unwrap();
                match case {
                    0 => {
                        let mut bad = exe.to_vec();
                        bad[0] ^= 0x01;
                        fs::write(&exe_path, bad).unwrap();
                    }
                    1 => {
                        fs::write(input.join("extra.txt"), b"x").unwrap();
                    }
                    2 => {
                        fs::remove_file(input.join("support/notices.txt")).unwrap();
                    }
                    3 => {
                        let outside = temp.0.join("outside-bin");
                        fs::rename(&exe_path, &outside).unwrap();
                        symlink(&outside, &exe_path).unwrap();
                    }
                    _ => {
                        let hard = temp.0.join("hard-bin");
                        fs::hard_link(&exe_path, &hard).unwrap();
                    }
                }
                let app = make_app(&temp.0);
                let record = temp.0.join("record.json");
                assert!(
                    stage_with_pins(&ws, &pins_file, &input, &app, &record).is_err(),
                    "case {case}"
                );
                assert!(!app.join("Contents/Resources/account-bridge").exists());
                assert!(!record.exists());
            }
        }

        #[test]
        fn stage_and_record_signed_pair_digests_and_produce_release_manifest_segment() {
            let ws = workspace();
            let temp = TempDir::new();
            let pre_exe = b"#!/bin/sh\necho pre-sign\n";
            let post_exe = b"#!/bin/sh\necho post-sign-mach-o\n";
            let notice = b"MIT License\n";

            let pins_file = temp.0.join("pins.toml");
            fs::write(&pins_file, populated_pins_toml(pre_exe, notice)).unwrap();
            let input = temp.0.join("input");
            fs::create_dir_all(input.join("support")).unwrap();
            fs::write(input.join("wrok-account-bridge"), pre_exe).unwrap();
            fs::write(input.join("support/notices.txt"), notice).unwrap();

            let app = make_app(&temp.0);
            let stage_rec = temp.0.join("stage-record.json");
            stage_with_pins(&ws, &pins_file, &input, &app, &stage_rec).unwrap();

            let staged_exe = app.join("Contents/Resources/account-bridge/wrok-account-bridge");
            let staged_notice = app.join("Contents/Resources/account-bridge/support/notices.txt");
            assert_eq!(fs::metadata(&staged_exe).unwrap().mode() & 0o777, 0o755);
            assert_eq!(fs::metadata(&staged_notice).unwrap().mode() & 0o777, 0o644);

            // Simulate codesign modifying the executable bytes while preserving permissions.
            fs::write(&staged_exe, post_exe).unwrap();
            fs::set_permissions(&staged_exe, fs::Permissions::from_mode(0o755)).unwrap();

            // Extra file injected after signing must be refused by `record-signed`.
            let injected = app.join("Contents/Resources/account-bridge/injected.txt");
            fs::write(&injected, b"bad").unwrap();
            let signed_rec = temp.0.join("signed-record.json");
            assert!(record_signed(&app, &stage_rec, &signed_rec).is_err());
            assert!(!signed_rec.exists());
            fs::remove_file(&injected).unwrap();

            // Tampered `build_recipe` in stage record must also be refused by `record-signed`.
            let bad_stage_rec = temp.0.join("bad-stage-record.json");
            let tampered = fs::read_to_string(&stage_rec)
                .unwrap()
                .replace("scripts/build-wrok-plugin.sh@", "/abs/path/recipe@");
            fs::write(&bad_stage_rec, tampered).unwrap();
            assert!(record_signed(&app, &bad_stage_rec, &signed_rec).is_err());
            assert!(!signed_rec.exists());

            let segment = record_signed(&app, &stage_rec, &signed_rec).unwrap();
            assert_eq!(segment.root, "account-bridge");
            assert_eq!(segment.plugin_version, "7.2.71-wrok.1");
            assert_eq!(segment.protocol, "wrokbot-account-bridge/1");
            assert_eq!(segment.executable, "wrok-account-bridge");
            assert_eq!(segment.files.len(), 2);
            let seg_exe = segment
                .files
                .iter()
                .find(|f| f.path == "wrok-account-bridge")
                .unwrap();
            assert_eq!(seg_exe.bytes, post_exe.len() as u64);
            assert_eq!(seg_exe.sha256, sha256_hex(post_exe));

            let paired: SignedRecord =
                serde_json::from_slice(&fs::read(&signed_rec).unwrap()).unwrap();
            let paired_exe = paired
                .files
                .iter()
                .find(|f| f.path == "wrok-account-bridge")
                .unwrap();
            assert_eq!(paired_exe.pre_sign_sha256, sha256_hex(pre_exe));
            assert_eq!(paired_exe.post_sign_sha256, sha256_hex(post_exe));
        }
    }
}

/// Entry point for `cargo xtask account-bridge <stage|record-signed>`.
#[cfg(target_os = "macos")]
pub(crate) fn run(root: &Path, args: &[String]) -> Result<()> {
    macos::run(root, args)
}

/// Non-macOS targets reject `account-bridge` bundle staging explicitly.
#[cfg(not(target_os = "macos"))]
pub(crate) fn run(_root: &Path, _args: &[String]) -> Result<()> {
    anyhow::bail!("account_bridge_platform_unsupported")
}
