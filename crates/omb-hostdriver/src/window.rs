//! The version window: host versions accepted after a recorded real-host recheck.
use crate::{host::profile, process_tree, spawn::SpawnSpec};
use omb_store::{EndReason, HostKind};
use serde_json::{Map, Value};
use std::{collections::BTreeMap, time::Duration};
use tokio::io::AsyncReadExt;

/// One accepted version with the arguments and environment it was verified with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptedVersion {
    pub version: String,
    pub extra_args: Vec<String>,
    pub extra_env: BTreeMap<String, String>,
    /// Required on gated hosts (`dsh`); `None` on ungated hosts.
    pub gate_sha256: Option<String>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum WindowError {
    #[error("window_invalid")]
    Invalid,
}
/// Immutable after parsing.
#[derive(Clone, Debug)]
pub struct VersionWindow(Vec<AcceptedVersion>);

const ENTRY_FIELDS: [&str; 7] = [
    "version",
    "extra_args",
    "extra_env",
    "gates",
    "verified_at",
    "engine_commit",
    "record",
];
const GATED_ENTRY_FIELDS: [&str; 8] = [
    "version",
    "extra_args",
    "extra_env",
    "gates",
    "verified_at",
    "engine_commit",
    "record",
    "gate_sha256",
];
const GATES: [&str; 6] = ["G1", "G2", "G3", "G4", "G5", "G6"];

fn object(value: &Value, fields: &[&str]) -> Result<Map<String, Value>, WindowError> {
    let map = value.as_object().ok_or(WindowError::Invalid)?;
    if map.len() != fields.len() || !fields.iter().all(|field| map.contains_key(*field)) {
        return Err(WindowError::Invalid);
    }
    Ok(map.clone())
}
fn text(value: &Value) -> Result<String, WindowError> {
    value
        .as_str()
        .map(str::to_owned)
        .ok_or(WindowError::Invalid)
}
fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl VersionWindow {
    /// The host's manifest compiled into this binary.
    pub fn embedded(kind: HostKind) -> Self {
        Self::for_host(kind, profile(kind).window).expect("embedded version window parses")
    }
    /// Host-aware parse: requires `"gate_sha256"` (64 lowercase hex) on gated hosts, forbids it
    /// on ungated hosts, and rejects any `extra_env` key listed in the host's forbidden variables.
    pub fn for_host(kind: HostKind, json: &str) -> Result<Self, WindowError> {
        let host = profile(kind);
        let window = Self::parse_with(json, host.gate.is_some())?;
        if window.0.iter().any(|entry| {
            entry
                .extra_env
                .keys()
                .any(|key| host.forbidden_env.contains(&key.as_str()))
        }) {
            return Err(WindowError::Invalid);
        }
        Ok(window)
    }
    /// Closed schema for ungated hosts: unknown fields, a gate other than `pass` or a malformed
    /// commit refuse the whole manifest; `gates`, `verified_at`, `engine_commit` and `record` are
    /// dropped after validation.
    pub fn parse(json: &str) -> Result<Self, WindowError> {
        Self::parse_with(json, false)
    }
    fn parse_with(json: &str, gated: bool) -> Result<Self, WindowError> {
        let root: Value = serde_json::from_str(json).map_err(|_| WindowError::Invalid)?;
        let root = object(&root, &["accepted"])?;
        let fields: &[&str] = if gated {
            &GATED_ENTRY_FIELDS
        } else {
            &ENTRY_FIELDS
        };
        root["accepted"]
            .as_array()
            .ok_or(WindowError::Invalid)?
            .iter()
            .map(|entry| {
                let entry = object(entry, fields)?;
                let gates = object(&entry["gates"], &GATES)?;
                if !gates.values().all(|gate| gate == "pass") {
                    return Err(WindowError::Invalid);
                }
                let commit = text(&entry["engine_commit"])?;
                if !is_lower_hex(&commit, 40) {
                    return Err(WindowError::Invalid);
                }
                let gate_sha256 = if gated {
                    let digest = text(&entry["gate_sha256"])?;
                    if !is_lower_hex(&digest, 64) {
                        return Err(WindowError::Invalid);
                    }
                    Some(digest)
                } else {
                    None
                };
                text(&entry["verified_at"])?;
                text(&entry["record"])?;
                Ok(AcceptedVersion {
                    version: text(&entry["version"])?,
                    extra_args: entry["extra_args"]
                        .as_array()
                        .ok_or(WindowError::Invalid)?
                        .iter()
                        .map(text)
                        .collect::<Result<_, _>>()?,
                    extra_env: entry["extra_env"]
                        .as_object()
                        .ok_or(WindowError::Invalid)?
                        .iter()
                        .map(|(key, value)| Ok((key.clone(), text(value)?)))
                        .collect::<Result<_, _>>()?,
                    gate_sha256,
                })
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }
    /// Exact string match.
    pub fn lookup(&self, version: &str) -> Option<&AcceptedVersion> {
        self.0.iter().find(|accepted| accepted.version == version)
    }
    /// The entry whose arguments and environment a start probes with.
    pub(crate) fn first(&self) -> Option<&AcceptedVersion> {
        self.0.first()
    }
}

/// The first `X.Y.Z` of the first line, with the `-<prerelease>` that immediately follows it.
pub(crate) fn parse_version_line(output: &str) -> Option<String> {
    let line = output.lines().next()?.as_bytes();
    let digits = |from: usize| {
        line[from..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count()
    };
    (0..line.len())
        .filter(|&start| {
            line[start].is_ascii_digit() && (start == 0 || !line[start - 1].is_ascii_digit())
        })
        .find_map(|start| {
            let mut end = start;
            for part in 0..3 {
                if part > 0 {
                    if line.get(end) != Some(&b'.') {
                        return None;
                    }
                    end += 1;
                }
                let count = digits(end);
                if count == 0 {
                    return None;
                }
                end += count;
            }
            if line.get(end) == Some(&b'-') {
                let prerelease = line[end + 1..]
                    .iter()
                    .take_while(|b| b.is_ascii_alphanumeric() || **b == b'.' || **b == b'-')
                    .count();
                if prerelease > 0 {
                    end += 1 + prerelease;
                }
            }
            Some(String::from_utf8_lossy(&line[start..end]).into_owned())
        })
}

/// Runs `<binary> --version` with the run's environment and working directory; the child gets
/// no input. Checks exact version membership and (on gated hosts) exact `gate_sha256` equality
/// with the compiled-in gate manifest digest. Only `VersionRejected` and `SpawnFailed` are
/// returned as errors.
pub(crate) async fn verify<'w>(
    spec: &SpawnSpec<'_>,
    window: &'w VersionWindow,
    timeout: Duration,
) -> Result<&'w AcceptedVersion, EndReason> {
    let mut child = spec
        .command(true)
        .spawn()
        .map_err(|_| EndReason::SpawnFailed)?;
    drop(child.stdin.take());
    let mut stdout = child.stdout.take().ok_or(EndReason::SpawnFailed)?;
    let mut output = Vec::new();
    let finished = tokio::time::timeout(timeout, async {
        let read = (&mut stdout)
            .take(crate::CC_LINE_MAX as u64)
            .read_to_end(&mut output)
            .await;
        (read, child.wait().await)
    })
    .await;
    let version = match finished {
        Ok((Ok(_), Ok(_))) => parse_version_line(&String::from_utf8_lossy(&output)),
        _ => {
            if let Some(pid) = child
                .id()
                .and_then(|id| rustix::process::Pid::from_raw(id as i32))
            {
                let mut groups = std::collections::HashSet::from([pid]);
                let _ = process_tree::collect_descendant_pgids(pid, &mut groups).await;
                for group in groups {
                    let _ =
                        rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
                }
            }
            let _ = child.wait().await;
            None
        }
    };
    let accepted = version
        .and_then(|version| window.lookup(&version))
        .ok_or(EndReason::VersionRejected)?;
    if let Some(expected_gate) = spec.profile.gate_sha256()
        && accepted.gate_sha256.as_deref() != Some(expected_gate.as_str())
    {
        return Err(EndReason::VersionRejected);
    }
    Ok(accepted)
}

#[cfg(test)]
mod tests {
    use super::*;
    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
    const GATE_SHA: &str = "2365055bbdf2fc8ab78a3ed38b0114f08ea0d002f9ac6d49b663e2043335580e";
    fn entry(commit: &str, gate: &str, extra: &str) -> String {
        format!(
            r#"{{"version":"1.1.16","extra_args":["--x"],"extra_env":{{"K":"V"}},"gates":{{"G1":"pass","G2":"pass","G3":"pass","G4":"pass","G5":"{gate}","G6":"pass"}},"verified_at":"2026-10-28T00:00:00Z","engine_commit":"{commit}","record":"compat/crabcode/1.1.16.md"{extra}}}"#
        )
    }
    fn dsh_entry(version: &str, gate_sha: &str, env: &str, extra: &str) -> String {
        format!(
            r#"{{"version":"{version}","extra_args":[],"extra_env":{env},"gates":{{"G1":"pass","G2":"pass","G3":"pass","G4":"pass","G5":"pass","G6":"pass"}},"verified_at":"2026-12-09T00:00:00Z","engine_commit":"{COMMIT}","record":"compat/dsh/{version}.md","gate_sha256":"{gate_sha}"{extra}}}"#
        )
    }
    fn manifest(entry: &str) -> String {
        format!(r#"{{"accepted":[{entry}]}}"#)
    }

    #[test]
    fn parse_accepts_closed_schema() {
        let window = VersionWindow::parse(&manifest(&entry(COMMIT, "pass", ""))).unwrap();
        assert_eq!(
            window.lookup("1.1.16"),
            Some(&AcceptedVersion {
                version: "1.1.16".into(),
                extra_args: vec!["--x".into()],
                extra_env: BTreeMap::from([("K".into(), "V".into())]),
                gate_sha256: None,
            })
        );
        assert!(
            VersionWindow::parse(r#"{"accepted":[]}"#)
                .unwrap()
                .0
                .is_empty()
        );
    }

    #[test]
    fn parse_rejects_unknown_fields_failed_gate_short_commit() {
        let upper = COMMIT.to_uppercase();
        for json in [
            manifest(&entry(COMMIT, "pass", r#","extra":1"#)),
            manifest(&entry(
                COMMIT,
                "pass",
                &format!(r#","gate_sha256":"{GATE_SHA}""#),
            )),
            r#"{"accepted":[],"other":1}"#.to_string(),
            manifest(&entry(COMMIT, "fail", "")),
            manifest(&entry(&COMMIT[..39], "pass", "")),
            manifest(&entry(&format!("{COMMIT}0"), "pass", "")),
            manifest(&entry(&upper, "pass", "")),
            manifest(
                &entry(COMMIT, "pass", "").replace(r#","record":"compat/crabcode/1.1.16.md""#, ""),
            ),
            manifest(
                &entry(COMMIT, "pass", "").replace(r#""G6":"pass""#, r#""G6":"pass","G7":"pass""#),
            ),
            manifest(&entry(COMMIT, "pass", "").replace(r#"["--x"]"#, "[1]")),
            "not json".into(),
        ] {
            assert_eq!(
                VersionWindow::parse(&json).unwrap_err(),
                WindowError::Invalid,
                "{json}"
            );
        }
    }

    #[test]
    fn dsh_window_requires_64_lower_hex_gate_sha256_and_forbids_dsh_env_overrides() {
        let valid = manifest(&dsh_entry("0.2.2-rc.2", GATE_SHA, r#"{"K":"V"}"#, ""));
        let parsed = VersionWindow::for_host(HostKind::Dsh, &valid).unwrap();
        assert_eq!(
            parsed.lookup("0.2.2-rc.2"),
            Some(&AcceptedVersion {
                version: "0.2.2-rc.2".into(),
                extra_args: Vec::new(),
                extra_env: BTreeMap::from([("K".into(), "V".into())]),
                gate_sha256: Some(GATE_SHA.into()),
            })
        );
        // Missing gate_sha256, short/long/uppercase gate_sha256, extra field, forbidden env.
        let upper = GATE_SHA.to_uppercase();
        for invalid in [
            manifest(&entry(COMMIT, "pass", "")),
            manifest(&dsh_entry("0.2.2-rc.2", &GATE_SHA[..63], "{}", "")),
            manifest(&dsh_entry("0.2.2-rc.2", &format!("{GATE_SHA}0"), "{}", "")),
            manifest(&dsh_entry("0.2.2-rc.2", &upper, "{}", "")),
            manifest(&dsh_entry("0.2.2-rc.2", GATE_SHA, "{}", r#","extra":1"#)),
            manifest(&dsh_entry(
                "0.2.2-rc.2",
                GATE_SHA,
                r#"{"DSH_HOME":"/tmp"}"#,
                "",
            )),
            manifest(&dsh_entry(
                "0.2.2-rc.2",
                GATE_SHA,
                r#"{"DSH_AGENTS_HOME":"/tmp"}"#,
                "",
            )),
            manifest(&dsh_entry(
                "0.2.2-rc.2",
                GATE_SHA,
                r#"{"DSH_PERMISSION_MODE":"yolo"}"#,
                "",
            )),
        ] {
            assert_eq!(
                VersionWindow::for_host(HostKind::Dsh, &invalid).unwrap_err(),
                WindowError::Invalid,
                "{invalid}"
            );
        }
        // Ungated hosts reject entries that carry gate_sha256.
        assert_eq!(
            VersionWindow::for_host(HostKind::Crabcode, &valid).unwrap_err(),
            WindowError::Invalid
        );
        assert_eq!(
            VersionWindow::for_host(HostKind::Agy, &valid).unwrap_err(),
            WindowError::Invalid
        );
        // Agy accepts 7-key entries and rejects HOME, GEMINI_API_KEY and GOOGLE_APPLICATION_CREDENTIALS.
        let agy_ok = manifest(&entry(COMMIT, "pass", ""));
        assert!(VersionWindow::for_host(HostKind::Agy, &agy_ok).is_ok());
        for env_key in ["HOME", "GEMINI_API_KEY", "GOOGLE_APPLICATION_CREDENTIALS"] {
            let bad = manifest(
                &entry(COMMIT, "pass", "")
                    .replace(r#"{"K":"V"}"#, &format!(r#"{{"{env_key}":"x"}}"#)),
            );
            assert_eq!(
                VersionWindow::for_host(HostKind::Agy, &bad).unwrap_err(),
                WindowError::Invalid,
                "{env_key}"
            );
        }
    }

    #[test]
    fn version_line_takes_first_xyz_with_prerelease_of_first_line() {
        assert_eq!(
            parse_version_line("crabcode 1.1.16\n").as_deref(),
            Some("1.1.16")
        );
        assert_eq!(
            parse_version_line("1.1.16 (CrabCode)").as_deref(),
            Some("1.1.16")
        );
        assert_eq!(
            parse_version_line("crabcode 1.1 build 7\n").as_deref(),
            None
        );
        assert_eq!(parse_version_line("crabcode\n1.1.16\n"), None);
        assert_eq!(parse_version_line("1.5.28\n").as_deref(), Some("1.5.28"));
        assert_eq!(
            parse_version_line("0.2.2-rc.1\n").as_deref(),
            Some("0.2.2-rc.1")
        );
        assert_eq!(
            parse_version_line("0.2.2-rc.2\n").as_deref(),
            Some("0.2.2-rc.2")
        );
        assert_eq!(
            parse_version_line("codex-cli 0.167.0-alpha.4.1").as_deref(),
            Some("0.167.0-alpha.4.1")
        );
        assert_eq!(
            parse_version_line("host 1.5.2- build").as_deref(),
            Some("1.5.2")
        );
        assert_eq!(parse_version_line(""), None);
    }

    #[test]
    fn lookup_is_exact() {
        let window = VersionWindow::parse(&manifest(&entry(COMMIT, "pass", ""))).unwrap();
        assert!(window.lookup("1.1.16").is_some());
        for version in ["1.1.17", "1.1", "01.1.16", "1.1.16 ", ""] {
            assert!(window.lookup(version).is_none(), "{version}");
        }
        let dsh = VersionWindow::for_host(
            HostKind::Dsh,
            &manifest(&dsh_entry("0.2.2-rc.2", GATE_SHA, "{}", "")),
        )
        .unwrap();
        assert!(dsh.lookup("0.2.2-rc.2").is_some());
        assert!(dsh.lookup("0.2.2").is_none());
        assert!(dsh.lookup("0.2.2-rc.1").is_none());
    }

    #[test]
    fn embedded_manifests_parse_and_dsh_and_agy_are_empty_until_rechecked() {
        for kind in HostKind::ALL {
            let window = VersionWindow::embedded(kind);
            assert!(window.0.iter().all(|accepted| !accepted.version.is_empty()));
        }
        assert!(VersionWindow::embedded(HostKind::Dsh).0.is_empty());
        assert!(VersionWindow::embedded(HostKind::Agy).0.is_empty());
    }

    #[test]
    fn a_window_entry_setting_a_forbidden_variable_is_invalid_for_that_host() {
        let json = manifest(
            &entry(COMMIT, "pass", "")
                .replace(r#"{"K":"V"}"#, r#"{"CRABCODE_PRINT_APP_SERVER":"1"}"#),
        );
        assert_eq!(
            VersionWindow::for_host(HostKind::Crabcode, &json).unwrap_err(),
            WindowError::Invalid
        );
        assert!(VersionWindow::for_host(HostKind::Agy, &json).is_ok());
        let plain = manifest(&entry(COMMIT, "pass", ""));
        assert!(VersionWindow::for_host(HostKind::Crabcode, &plain).is_ok());
    }
}
