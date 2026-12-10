//! The per-host parameter table: each host chooses a driver surface (SDK control protocol or ACP
//! over stdio), fixed argv/env policy, read-only tool allowlist, optional embedded gate and
//! embedded version window.
use omb_store::HostKind;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
};

/// Wire protocol surface spoken with the host child over stdio.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DriverSurface {
    /// Line-delimited SDK control protocol (`crabcode`, `claude`).
    Sdk,
    /// ACP JSON-RPC 2.0 over stdio (`dsh`).
    Acp,
}

/// Additional fixed environment isolation per host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HostEnvLayout {
    Standard,
    /// Sets `DSH_HOME`, `DSH_AGENTS_HOME` and `DSH_TELEMETRY_DISABLED=1`.
    Dsh,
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
        let euid = rustix::process::geteuid().as_raw();
        for (name, bytes) in self.files {
            let dest = gate_dir.join(name);
            match fs::symlink_metadata(&dest) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_file() || meta.uid() != euid {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "gate destination is not an owner-owned regular file",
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
            let tmp_path = gate_dir.join(tmp_name);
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
                        "gate temp file permissions invalid",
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
                        "gate file permissions invalid after materialize",
                    ));
                }
                Ok(())
            })();
            if write_result.is_err() {
                let _ = fs::remove_file(&tmp_path);
            }
            write_result?;
        }
        Ok(())
    }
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
    /// Writes this host's embedded gate files into `<host_dir>/gate/` if the host uses a gate.
    pub(crate) fn materialize_gate(&self, host_dir: &Path) -> io::Result<()> {
        if let Some(gate) = self.gate {
            gate.materialize(&host_dir.join("gate"))?;
        }
        Ok(())
    }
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
const CLAUDE: HostProfile = HostProfile {
    display_name: "Claude Code",
    surface: DriverSurface::Sdk,
    env_layout: HostEnvLayout::Standard,
    prefix: &[
        "--print",
        "--input-format",
        "stream-json",
        "--output-format",
        "stream-json",
        "--verbose",
        "--permission-mode",
        "default",
        "--permission-prompt-tool",
        "stdio",
        "--setting-sources=",
        "--strict-mcp-config",
    ],
    forbidden: &[
        "--permission-mode",
        "--permission-prompt-tool",
        "--permission-prompts",
        "--setting-sources",
        "--settings",
        "--managed-settings",
        "--sdk-url",
        "--dangerously-skip-permissions",
        "--allow-dangerously-skip-permissions",
        "--allowedTools",
        "--allowed-tools",
        "--plugin-dir",
        "--plugin-url",
        "--remote-control",
        "--bg",
        "--background",
        "--cloud",
    ],
    forbidden_prefixes: &[],
    forbidden_env: &[],
    readonly_tools: &["Read", "Grep", "Glob"],
    subdirs: &["tmp"],
    gate: None,
    window: include_str!("../../../openmybot/compat/claude/accepted.json"),
};
const DSH: HostProfile = HostProfile {
    display_name: "DeepSeek Harness",
    surface: DriverSurface::Acp,
    env_layout: HostEnvLayout::Dsh,
    prefix: &["--profile", "acp"],
    forbidden: &["--profile", "--patch", "web", "plugin"],
    forbidden_prefixes: &[],
    forbidden_env: &["DSH_HOME", "DSH_AGENTS_HOME", "DSH_PERMISSION_MODE"],
    readonly_tools: &[],
    subdirs: &["tmp", "gate", "home", "agents"],
    gate: Some(GateSpec {
        patch_file: "omb-gate.patch.yml",
        files: DSH_GATE_FILES,
    }),
    window: include_str!("../../../openmybot/compat/dsh/accepted.json"),
};

pub fn profile(kind: HostKind) -> &'static HostProfile {
    match kind {
        HostKind::Crabcode => &CRABCODE,
        HostKind::Claude => &CLAUDE,
        HostKind::Dsh => &DSH,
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
        assert_eq!(profile(HostKind::Claude).display_name, "Claude Code");
        assert_eq!(profile(HostKind::Dsh).display_name, "DeepSeek Harness");
        assert_eq!(profile(HostKind::Crabcode).surface, DriverSurface::Sdk);
        assert_eq!(profile(HostKind::Claude).surface, DriverSurface::Sdk);
        assert_eq!(profile(HostKind::Dsh).surface, DriverSurface::Acp);
    }

    #[test]
    fn readonly_tools_follow_the_host_table() {
        assert_eq!(
            profile(HostKind::Crabcode).readonly_tools,
            ["Read", "Grep", "Glob", "LS"]
        );
        assert_eq!(
            profile(HostKind::Claude).readonly_tools,
            ["Read", "Grep", "Glob"]
        );
        assert!(profile(HostKind::Dsh).readonly_tools.is_empty());
    }

    #[test]
    fn dsh_gate_sha256_matches_shasum_manifest_digest_and_order_is_byte_sorted() {
        assert_eq!(profile(HostKind::Crabcode).gate_sha256(), None);
        assert_eq!(profile(HostKind::Claude).gate_sha256(), None);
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
        let dsh = profile(HostKind::Dsh);
        dsh.prepare_host_dirs(&host_dir).unwrap();
        for sub in ["tmp", "gate", "home", "agents"] {
            let meta = fs::symlink_metadata(host_dir.join(sub)).unwrap();
            assert!(meta.is_dir());
            assert_eq!(meta.mode() & 0o7777, 0o700, "{sub}");
        }
        dsh.materialize_gate(&host_dir).unwrap();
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
        dsh.materialize_gate(&host_dir).unwrap();
        assert_eq!(fs::read(&mjs).unwrap(), DSH_GATE_FILES[0].1);
        assert_eq!(fs::symlink_metadata(&mjs).unwrap().mode() & 0o7777, 0o600);
        // Symlink in gate destination is refused.
        let decoy = root.join("decoy");
        fs::write(&decoy, b"x").unwrap();
        fs::remove_file(&mjs).unwrap();
        std::os::unix::fs::symlink(&decoy, &mjs).unwrap();
        assert!(dsh.materialize_gate(&host_dir).is_err());
        fs::remove_file(&mjs).unwrap();
        // Loose gate directory permissions are refused.
        fs::set_permissions(host_dir.join("gate"), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(dsh.prepare_host_dirs(&host_dir).is_err());
        assert!(dsh.materialize_gate(&host_dir).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
