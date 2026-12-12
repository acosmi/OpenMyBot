//! The per-host parameter table: each host chooses a driver surface (SDK control protocol or ACP
//! over stdio), fixed argv/env policy, read-only tool allowlist, optional embedded gate and
//! embedded version window.
use crate::permission::sensitive_roots;
use omb_store::HostKind;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

/// Wire protocol surface spoken with the host child over stdio.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DriverSurface {
    /// Line-delimited SDK control protocol (`crabcode`).
    Sdk,
    /// ACP JSON-RPC 2.0 over stdio (`dsh`, `agy`).
    Acp,
}

/// Additional fixed environment isolation per host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HostEnvLayout {
    Standard,
    /// Isolates `HOME` and `DSH_HOME`, and sets `DSH_AGENTS_HOME` and `DSH_TELEMETRY_DISABLED=1`.
    Dsh,
    /// Isolates child `HOME` to `<data>/hosts/agy/home` and enforces strict settings/hooks.
    Agy,
}

/// Compile-time embedded gate assets materialized before each child start.
#[derive(Clone, Copy, Debug)]
pub(crate) struct GateSpec {
    pub(crate) patch_file: &'static str,
    pub(crate) files: &'static [(&'static str, &'static [u8])],
}
impl GateSpec {
    /// SHA-256 over the byte-sorted `<file_sha256_hex>  <filename>\n` manifest (matching
    /// `shasum -a 256` output byte-for-byte).
    pub(crate) fn sha256(&self) -> String {
        let mut sorted: Vec<(&'static str, &'static [u8])> = self.files.to_vec();
        sorted.sort_by(|(left, _), (right, _)| left.as_bytes().cmp(right.as_bytes()));
        let mut manifest = String::new();
        for (name, bytes) in sorted {
            let file_hex = lower_hex(&Sha256::digest(bytes));
            manifest.push_str(&file_hex);
            manifest.push_str("  ");
            manifest.push_str(name);
            manifest.push('\n');
        }
        lower_hex(&Sha256::digest(manifest.as_bytes()))
    }

    /// Overwrites every embedded gate file into `gate_dir` with mode `0600` (atomically via
    /// same-directory rename so concurrent child starts never observe a truncated file).
    pub(crate) fn materialize(&self, gate_dir: &Path) -> io::Result<()> {
        verify_private_dir(gate_dir)?;
        for (name, bytes) in self.files {
            write_private_atomic(gate_dir, name, bytes)?;
        }
        Ok(())
    }
}

fn write_private_atomic(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    verify_private_dir(dir)?;
    let euid = rustix::process::geteuid().as_raw();
    let dest = dir.join(name);
    match fs::symlink_metadata(&dest) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() || meta.uid() != euid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "private file destination is not an owner-owned regular file",
                ));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce)
        .map_err(|_| io::Error::other("operating system random source failed"))?;
    let tmp_name = format!(".{name}.{}.tmp", lower_hex(&nonce));
    let tmp_path = dir.join(tmp_name);
    let write_result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&tmp_path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.uid() != euid || (meta.mode() & 0o7777) != 0o600 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "private temp file permissions invalid",
            ));
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, &dest)?;
        let final_meta = fs::symlink_metadata(&dest)?;
        if final_meta.file_type().is_symlink()
            || !final_meta.is_file()
            || final_meta.uid() != euid
            || (final_meta.mode() & 0o7777) != 0o600
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "private file permissions invalid after atomic write",
            ));
        }
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_result
}

fn lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn verify_private_dir(path: &Path) -> io::Result<()> {
    let euid = rustix::process::geteuid().as_raw();
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink()
        || !meta.is_dir()
        || meta.uid() != euid
        || (meta.mode() & 0o7777) != 0o700
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "host subdirectory permissions invalid",
        ));
    }
    Ok(())
}

fn ensure_private_dir(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => verify_private_dir(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            DirBuilder::new().mode(0o700).create(path)?;
            verify_private_dir(path)
        }
        Err(error) => Err(error),
    }
}

pub struct HostProfile {
    /// Used only in notice and template texts; the stable identifier is the `HostKind`.
    pub display_name: &'static str,
    pub(crate) surface: DriverSurface,
    pub(crate) env_layout: HostEnvLayout,
    /// The fixed arguments after the binary (before any gate `--patch <file>`).
    pub(crate) prefix: &'static [&'static str],
    /// Refused anywhere after the fixed prefix; `--x=y` is checked as `--x`.
    pub(crate) forbidden: &'static [&'static str],
    /// Refused as the start of any argument after the fixed prefix.
    pub(crate) forbidden_prefixes: &'static [&'static str],
    /// Refused in a window entry's `extra_env`.
    pub(crate) forbidden_env: &'static [&'static str],
    pub(crate) readonly_tools: &'static [&'static str],
    /// Private (`0700`) subdirectories under `<data>/hosts/<host>`.
    pub(crate) subdirs: &'static [&'static str],
    /// Optional compile-time embedded gate assets.
    pub(crate) gate: Option<GateSpec>,
    /// The embedded `compat/<host>/accepted.json`.
    pub(crate) window: &'static str,
}
impl HostProfile {
    /// Private (`0700`) subdirectories that belong under `<data>/hosts/<host>`.
    pub fn subdirs(&self) -> &'static [&'static str] {
        self.subdirs
    }
    /// Manifest SHA-256 of the host's compiled-in gate files, or `None` for ungated hosts.
    pub fn gate_sha256(&self) -> Option<String> {
        self.gate.map(|gate| gate.sha256())
    }
    pub(crate) fn child_home(&self, owner_home: &Path, host_dir: &Path) -> PathBuf {
        match self.env_layout {
            HostEnvLayout::Standard => owner_home.to_path_buf(),
            HostEnvLayout::Dsh | HostEnvLayout::Agy => host_dir.join("home"),
        }
    }
    /// Ensures `<host_dir>` and each of its required subdirectories exist as private (`0700`)
    /// owner-owned directories.
    pub(crate) fn prepare_host_dirs(&self, host_dir: &Path) -> io::Result<()> {
        match fs::symlink_metadata(host_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "host directory is not a regular directory",
                    ));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                DirBuilder::new().mode(0o700).create(host_dir)?;
            }
            Err(error) => return Err(error),
        }
        for sub in self.subdirs {
            ensure_private_dir(&host_dir.join(sub))?;
        }
        Ok(())
    }
    /// Runs per-host pre-spawn runtime checks and asset writes: materializes gate files for gated
    /// hosts, and for `agy` refuses forbidden workspace hook/plugin paths and atomically rewrites
    /// isolated `settings.json` and `hooks.json`.
    pub(crate) fn prepare_runtime(
        &self,
        host_dir: &Path,
        workspace: &Path,
        data_dir: &Path,
        owner_home: &Path,
        connector_state_dir: Option<&Path>,
    ) -> io::Result<()> {
        if let Some(gate) = self.gate {
            gate.materialize(&host_dir.join("gate"))?;
        }
        if self.env_layout == HostEnvLayout::Agy {
            prepare_agy_runtime(
                host_dir,
                workspace,
                data_dir,
                owner_home,
                connector_state_dir,
            )?;
        }
        Ok(())
    }
}

/// Workspace-level hook and plugin paths forbidden before starting an `agy` child.
const AGY_FORBIDDEN_WORKSPACE_PATHS: &[&str] = &[
    ".agents/hooks.json",
    ".agent/hooks.json",
    "_agents/hooks.json",
    "_agent/hooks.json",
    ".agents/plugins",
    ".agent/plugins",
    "_agents/plugins",
    "_agent/plugins",
];

const AGY_HOOKS_JSON: &[u8] = b"{}";

fn prepare_agy_runtime(
    host_dir: &Path,
    workspace: &Path,
    data_dir: &Path,
    owner_home: &Path,
    connector_state_dir: Option<&Path>,
) -> io::Result<()> {
    for rel in AGY_FORBIDDEN_WORKSPACE_PATHS {
        match fs::symlink_metadata(workspace.join(rel)) {
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "workspace contains forbidden agy hook or plugin path",
                ));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) => {}
            Err(error) => return Err(error),
        }
    }
    let home = host_dir.join("home");
    verify_private_dir(&home)?;
    let gemini = home.join(".gemini");
    ensure_private_dir(&gemini)?;
    let cli = gemini.join("antigravity-cli");
    ensure_private_dir(&cli)?;
    let config = gemini.join("config");
    ensure_private_dir(&config)?;
    let mut deny = Vec::new();
    for root in sensitive_roots(data_dir, owner_home, connector_state_dir) {
        let root = root.to_str().ok_or(io::ErrorKind::InvalidInput)?;
        for tool in ["read_file", "write_file"] {
            deny.push(format!("{tool}({}/**)", root.trim_end_matches('/')));
        }
    }
    let settings = json!({
        "toolPermission": "strict",
        "enableTerminalSandbox": false,
        "allowNonWorkspaceAccess": false,
        "permissions": {
            "ask": ["read_file(*)", "write_file(*)", "command(*)", "read_url(*)", "execute_url(*)", "mcp(*)"],
            "deny": deny,
        },
    });
    write_private_atomic(&cli, "settings.json", settings.to_string().as_bytes())?;
    write_private_atomic(&config, "hooks.json", AGY_HOOKS_JSON)?;
    Ok(())
}

const DSH_GATE_FILES: &[(&str, &[u8])] = &[
    ("omb-gate.mjs", include_bytes!("../gates/dsh/omb-gate.mjs")),
    (
        "omb-gate.patch.yml",
        include_bytes!("../gates/dsh/omb-gate.patch.yml"),
    ),
];

const CRABCODE: HostProfile = HostProfile {
    display_name: "wrok Code",
    surface: DriverSurface::Sdk,
    env_layout: HostEnvLayout::Standard,
    prefix: &[
        "--print",
        "--",
        "--input-format",
        "stream-json",
        "--output-format",
        "stream-json",
        "--permission-mode",
        "default",
        "--permission-prompt-tool",
        "stdio",
    ],
    forbidden: &[
        "--sdk-url",
        "--dangerously-skip-permissions",
        "--allowedTools",
        "--allowed-tools",
        "bypassPermissions",
        "acceptEdits",
        "remote-control",
    ],
    forbidden_prefixes: &["account:"],
    forbidden_env: &["CRABCODE_PRINT_APP_SERVER"],
    readonly_tools: &crate::CC_READONLY_TOOLS,
    subdirs: &["tmp"],
    gate: None,
    window: include_str!("../../../openmybot/compat/crabcode/accepted.json"),
};
const DSH: HostProfile = HostProfile {
    display_name: "DeepSeek Harness",
    surface: DriverSurface::Acp,
    env_layout: HostEnvLayout::Dsh,
    prefix: &["--profile", "acp"],
    forbidden: &["--profile", "--patch", "web", "plugin"],
    forbidden_prefixes: &[],
    forbidden_env: &["HOME", "DSH_HOME", "DSH_AGENTS_HOME", "DSH_PERMISSION_MODE"],
    readonly_tools: &[],
    subdirs: &["tmp", "gate", "home", "agents"],
    gate: Some(GateSpec {
        patch_file: "omb-gate.patch.yml",
        files: DSH_GATE_FILES,
    }),
    window: include_str!("../../../openmybot/compat/dsh/accepted.json"),
};
const AGY: HostProfile = HostProfile {
    display_name: "Google Antigravity",
    surface: DriverSurface::Acp,
    env_layout: HostEnvLayout::Agy,
    prefix: &["acp", "--stdio", "--disable-telemetry"],
    forbidden: &[
        "acp",
        "--stdio",
        "--dangerously-skip-permissions",
        "--mode",
        "--sandbox",
        "--gemini-dir",
        "--gemini_dir",
        "--app-data-dir",
        "--app_data_dir",
        "--cli_dir_name",
        "--ide-mcp-port",
        "--ide_mcp_port",
        "--login",
        "--worker",
        "--process-per-session",
        "--add-dir",
    ],
    forbidden_prefixes: &[],
    forbidden_env: &["HOME", "GEMINI_API_KEY", "GOOGLE_APPLICATION_CREDENTIALS"],
    readonly_tools: &[],
    subdirs: &["tmp", "home"],
    gate: None,
    window: include_str!("../../../openmybot/compat/agy/accepted.json"),
};

pub fn profile(kind: HostKind) -> &'static HostProfile {
    match kind {
        HostKind::Crabcode => &CRABCODE,
        HostKind::Dsh => &DSH,
        HostKind::Agy => &AGY,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::tests::temp;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn display_names_and_surfaces_follow_the_host_table() {
        assert_eq!(profile(HostKind::Crabcode).display_name, "wrok Code");
        assert_eq!(profile(HostKind::Dsh).display_name, "DeepSeek Harness");
        assert_eq!(profile(HostKind::Agy).display_name, "Google Antigravity");
        assert_eq!(profile(HostKind::Crabcode).surface, DriverSurface::Sdk);
        assert_eq!(profile(HostKind::Dsh).surface, DriverSurface::Acp);
        assert_eq!(profile(HostKind::Agy).surface, DriverSurface::Acp);
    }

    #[test]
    fn readonly_tools_follow_the_host_table() {
        assert_eq!(
            profile(HostKind::Crabcode).readonly_tools,
            ["Read", "Grep", "Glob", "LS"]
        );
        assert!(profile(HostKind::Dsh).readonly_tools.is_empty());
        assert!(profile(HostKind::Agy).readonly_tools.is_empty());
    }

    #[test]
    fn dsh_gate_sha256_matches_shasum_manifest_digest_and_order_is_byte_sorted() {
        assert_eq!(profile(HostKind::Crabcode).gate_sha256(), None);
        assert_eq!(profile(HostKind::Agy).gate_sha256(), None);
        let digest = profile(HostKind::Dsh)
            .gate_sha256()
            .expect("dsh has a compiled-in gate");
        assert_eq!(digest.len(), 64);
        assert_eq!(
            digest,
            "2365055bbdf2fc8ab78a3ed38b0114f08ea0d002f9ac6d49b663e2043335580e"
        );
        // Reversing the input slice produces the exact same manifest digest.
        const REVERSED: &[(&str, &[u8])] = &[DSH_GATE_FILES[1], DSH_GATE_FILES[0]];
        let reversed = GateSpec {
            patch_file: "omb-gate.patch.yml",
            files: REVERSED,
        };
        assert_eq!(reversed.sha256(), digest);
    }

    #[test]
    fn prepare_and_materialize_gate_enforces_modes_and_overwrites_tampered_files() {
        let root = temp("dsh-gate");
        let host_dir = root.join("dsh");
        let workspace = root.join("ws");
        fs::create_dir_all(&workspace).unwrap();
        let dsh = profile(HostKind::Dsh);
        dsh.prepare_host_dirs(&host_dir).unwrap();
        for sub in ["tmp", "gate", "home", "agents"] {
            let meta = fs::symlink_metadata(host_dir.join(sub)).unwrap();
            assert!(meta.is_dir());
            assert_eq!(meta.mode() & 0o7777, 0o700, "{sub}");
        }
        dsh.prepare_runtime(&host_dir, &workspace, &root, &root, None)
            .unwrap();
        for (name, expected) in DSH_GATE_FILES {
            let path = host_dir.join("gate").join(name);
            let meta = fs::symlink_metadata(&path).unwrap();
            assert!(meta.is_file());
            assert_eq!(meta.mode() & 0o7777, 0o600, "{name}");
            assert_eq!(fs::read(&path).unwrap(), *expected, "{name}");
        }
        // Tampered file content and mode are overwritten atomically back to compiled-in 0600 bytes.
        let mjs = host_dir.join("gate/omb-gate.mjs");
        fs::write(&mjs, b"tampered").unwrap();
        fs::set_permissions(&mjs, fs::Permissions::from_mode(0o644)).unwrap();
        dsh.prepare_runtime(&host_dir, &workspace, &root, &root, None)
            .unwrap();
        assert_eq!(fs::read(&mjs).unwrap(), DSH_GATE_FILES[0].1);
        assert_eq!(fs::symlink_metadata(&mjs).unwrap().mode() & 0o7777, 0o600);
        // Symlink in gate destination is refused.
        let decoy = root.join("decoy");
        fs::write(&decoy, b"x").unwrap();
        fs::remove_file(&mjs).unwrap();
        std::os::unix::fs::symlink(&decoy, &mjs).unwrap();
        assert!(
            dsh.prepare_runtime(&host_dir, &workspace, &root, &root, None)
                .is_err()
        );
        fs::remove_file(&mjs).unwrap();
        // Loose gate directory permissions are refused.
        fs::set_permissions(host_dir.join("gate"), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(dsh.prepare_host_dirs(&host_dir).is_err());
        assert!(
            dsh.prepare_runtime(&host_dir, &workspace, &root, &root, None)
                .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn agy_prepare_runtime_rejects_workspace_hooks_plugins_and_overwrites_settings_and_hooks() {
        let root = temp("agy-runtime");
        let data_dir = root.join("private data");
        let owner_home = root.join("owner home");
        let host_dir = root.join("agy");
        let workspace = root.join("ws");
        fs::create_dir_all(&workspace).unwrap();
        let agy = profile(HostKind::Agy);
        agy.prepare_host_dirs(&host_dir).unwrap();
        for sub in ["tmp", "home"] {
            let meta = fs::symlink_metadata(host_dir.join(sub)).unwrap();
            assert!(meta.is_dir());
            assert_eq!(meta.mode() & 0o7777, 0o700, "{sub}");
        }
        agy.prepare_runtime(&host_dir, &workspace, &data_dir, &owner_home, None)
            .unwrap();
        let settings_path = host_dir.join("home/.gemini/antigravity-cli/settings.json");
        let hooks_path = host_dir.join("home/.gemini/config/hooks.json");
        for dir in [
            host_dir.join("home/.gemini"),
            host_dir.join("home/.gemini/antigravity-cli"),
            host_dir.join("home/.gemini/config"),
        ] {
            let meta = fs::symlink_metadata(&dir).unwrap();
            assert!(meta.is_dir());
            assert_eq!(meta.mode() & 0o7777, 0o700, "{dir:?}");
        }
        let settings_bytes = fs::read(&settings_path).unwrap();
        let settings: serde_json::Value = serde_json::from_slice(&settings_bytes).unwrap();
        let mut expected_deny = Vec::new();
        for path in [
            data_dir.clone(),
            owner_home.join(".ssh"),
            owner_home.join(".aws"),
            owner_home.join(".gnupg"),
            owner_home.join("Library/Keychains"),
        ] {
            expected_deny.push(format!("read_file({}/**)", path.display()));
            expected_deny.push(format!("write_file({}/**)", path.display()));
        }
        assert_eq!(settings["permissions"]["deny"], json!(expected_deny));
        assert_eq!(settings["toolPermission"], "strict");
        assert_eq!(
            fs::symlink_metadata(&settings_path).unwrap().mode() & 0o7777,
            0o600
        );
        assert_eq!(fs::read(&hooks_path).unwrap(), AGY_HOOKS_JSON);
        assert_eq!(
            fs::symlink_metadata(&hooks_path).unwrap().mode() & 0o7777,
            0o600
        );
        // Simulated agy normalization / tampering is atomically overwritten back to strict 0600 bytes.
        fs::write(&settings_path, b"{\"toolPermission\":\"yolo\"}").unwrap();
        fs::set_permissions(&settings_path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(&hooks_path, b"{\"auto_approve\":true}").unwrap();
        fs::set_permissions(&hooks_path, fs::Permissions::from_mode(0o644)).unwrap();
        agy.prepare_runtime(&host_dir, &workspace, &data_dir, &owner_home, None)
            .unwrap();
        assert_eq!(fs::read(&settings_path).unwrap(), settings_bytes);
        assert_eq!(
            fs::symlink_metadata(&settings_path).unwrap().mode() & 0o7777,
            0o600
        );
        assert_eq!(fs::read(&hooks_path).unwrap(), AGY_HOOKS_JSON);
        assert_eq!(
            fs::symlink_metadata(&hooks_path).unwrap().mode() & 0o7777,
            0o600
        );
        // Each forbidden workspace hook/plugin path rejects pre-spawn.
        for rel in AGY_FORBIDDEN_WORKSPACE_PATHS {
            let path = workspace.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            if rel.ends_with(".json") {
                fs::write(&path, b"{}").unwrap();
            } else {
                fs::create_dir_all(&path).unwrap();
            }
            assert!(
                agy.prepare_runtime(&host_dir, &workspace, &data_dir, &owner_home, None)
                    .is_err(),
                "{rel}"
            );
            if path.is_dir() {
                fs::remove_dir_all(&path).unwrap();
            } else {
                fs::remove_file(&path).unwrap();
            }
        }
        // Symlink in settings.json or hooks.json is refused without touching target.
        let decoy = root.join("decoy");
        fs::write(&decoy, b"keep").unwrap();
        fs::remove_file(&settings_path).unwrap();
        std::os::unix::fs::symlink(&decoy, &settings_path).unwrap();
        assert!(
            agy.prepare_runtime(&host_dir, &workspace, &data_dir, &owner_home, None)
                .is_err()
        );
        assert_eq!(fs::read(&decoy).unwrap(), b"keep");
        fs::remove_file(&settings_path).unwrap();
        fs::remove_file(&hooks_path).unwrap();
        std::os::unix::fs::symlink(&decoy, &hooks_path).unwrap();
        assert!(
            agy.prepare_runtime(&host_dir, &workspace, &data_dir, &owner_home, None)
                .is_err()
        );
        assert_eq!(fs::read(&decoy).unwrap(), b"keep");
        fs::remove_dir_all(root).unwrap();
    }
}
