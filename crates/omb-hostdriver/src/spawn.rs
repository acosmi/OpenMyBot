//! Child construction: argv, the forbidden-token check, the closed environment and the group.
use crate::host::{DriverSurface, HostEnvLayout, HostProfile};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    path::Path,
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

pub(crate) struct SpawnSpec<'a> {
    pub profile: &'static HostProfile,
    pub binary: &'a Path,
    /// Already the workspace's real path.
    pub cwd: &'a Path,
    pub home: &'a Path,
    /// `<data>/hosts/<host>`.
    pub host_dir: &'a Path,
    pub extra_args: &'a [String],
    pub extra_env: &'a BTreeMap<String, String>,
    pub resume: Option<&'a str>,
}
impl SpawnSpec<'_> {
    fn fixed_prefix(&self) -> Vec<OsString> {
        let mut prefix: Vec<OsString> = self.profile.prefix.iter().map(OsString::from).collect();
        if let Some(gate) = self.profile.gate {
            prefix.push("--patch".into());
            prefix.push(
                self.host_dir
                    .join("gate")
                    .join(gate.patch_file)
                    .into_os_string(),
            );
        }
        prefix
    }
    /// `[binary, host fixed prefix…, (--resume <id> on SDK)?, extra_args…]`; the binary is the
    /// configured absolute path, never searched on `PATH`.
    pub(crate) fn argv(&self) -> Vec<OsString> {
        let mut argv = vec![self.binary.as_os_str().to_owned()];
        argv.extend(self.fixed_prefix());
        if self.profile.surface == DriverSurface::Sdk
            && let Some(id) = self.resume
        {
            argv.push("--resume".into());
            argv.push(id.into());
        }
        argv.extend(self.extra_args.iter().map(OsString::from));
        argv
    }
    /// Any argument after the host fixed prefix that is a forbidden word (`--x=y` checked as
    /// `--x`) or starts with a forbidden prefix, or any `extra_env` key forbidden for the host.
    pub(crate) fn refused(&self) -> bool {
        let profile = self.profile;
        let fixed_len = self.fixed_prefix().len();
        let arg_refused = self.argv()[1 + fixed_len..].iter().any(|argument| {
            let argument = argument.to_string_lossy();
            let word = match argument.split_once('=') {
                Some((flag, _)) if flag.starts_with("--") => flag,
                _ => &argument,
            };
            profile.forbidden.contains(&word)
                || profile
                    .forbidden_prefixes
                    .iter()
                    .any(|prefix| argument.starts_with(prefix))
        });
        let env_refused = self
            .extra_env
            .keys()
            .any(|key| profile.forbidden_env.contains(&key.as_str()));
        arg_refused || env_refused
    }
    /// SHA-256 over the arguments after the binary, joined by NUL.
    pub(crate) fn args_sha256(&self) -> [u8; 32] {
        let argv = self.argv();
        let mut digest = Sha256::new();
        for (index, argument) in argv[1..].iter().enumerate() {
            if index > 0 {
                digest.update([0]);
            }
            digest.update(argument.as_encoded_bytes());
        }
        digest.finalize().into()
    }
    /// The run and the `--version` probe share this construction; only argv differs.
    pub(crate) fn command(&self, version_probe: bool) -> tokio::process::Command {
        let mut command = tokio::process::Command::new(self.binary);
        if version_probe {
            command.arg("--version");
        } else {
            command.args(&self.argv()[1..]);
        }
        let mut path = OsString::from("/usr/bin:/bin:/usr/sbin:/sbin:");
        path.push(self.binary.parent().unwrap_or(Path::new("/")));
        let child_home = self.profile.child_home(self.home, self.host_dir);
        command
            .env_clear()
            .env("PATH", path)
            .env("HOME", child_home)
            .env("LANG", "en_US.UTF-8")
            .env("TERM", "dumb")
            .env("TMPDIR", self.host_dir.join("tmp"))
            .env("OPENMYBOT_HOST_DRIVER_CHILD", "1");
        if self.profile.env_layout == HostEnvLayout::Dsh {
            command
                .env("DSH_HOME", self.host_dir.join("home"))
                .env("DSH_AGENTS_HOME", self.host_dir.join("agents"))
                .env("DSH_TELEMETRY_DISABLED", "1");
        }
        command
            .envs(self.extra_env.iter().filter(|(key, _)| {
                key.as_str() != "HOME" || self.profile.env_layout == HostEnvLayout::Standard
            }))
            .current_dir(self.cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        command
    }
}

/// One reserved place among the driver's live children, released when dropped.
pub(crate) struct Slot(Arc<AtomicUsize>);
impl Slot {
    pub(crate) fn reserve(children: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        children
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |live| {
                (live < max).then_some(live + 1)
            })
            .ok()
            .map(|_| Self(Arc::clone(children)))
    }
}
impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::profile;
    use omb_store::HostKind;
    use std::path::PathBuf;

    struct Owned {
        kind: HostKind,
        binary: PathBuf,
        host_dir: PathBuf,
        extra_args: Vec<String>,
        extra_env: BTreeMap<String, String>,
        resume: Option<String>,
    }
    impl Owned {
        fn new() -> Self {
            Self {
                kind: HostKind::Crabcode,
                binary: PathBuf::from("/opt/crab/bin/crabcode"),
                host_dir: PathBuf::from("/data/hosts/crabcode"),
                extra_args: Vec::new(),
                extra_env: BTreeMap::new(),
                resume: None,
            }
        }
        fn spec(&self) -> SpawnSpec<'_> {
            SpawnSpec {
                profile: profile(self.kind),
                binary: &self.binary,
                cwd: Path::new("/work"),
                home: Path::new("/home/owner"),
                host_dir: &self.host_dir,
                extra_args: &self.extra_args,
                extra_env: &self.extra_env,
                resume: self.resume.as_deref(),
            }
        }
    }
    fn strings(argv: Vec<OsString>) -> Vec<String> {
        argv.into_iter().map(|a| a.into_string().unwrap()).collect()
    }

    #[test]
    fn argv_is_binary_print_double_dash_then_closed_flags_then_resume_then_extra_args() {
        let mut owned = Owned::new();
        owned.extra_args = vec!["--model".into(), "m".into()];
        let base = [
            "/opt/crab/bin/crabcode",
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
        ];
        let mut expected: Vec<&str> = base.to_vec();
        expected.extend(["--model", "m"]);
        assert_eq!(strings(owned.spec().argv()), expected);
        owned.resume = Some("session-1".into());
        let mut expected: Vec<&str> = base.to_vec();
        expected.extend(["--resume", "session-1", "--model", "m"]);
        assert_eq!(strings(owned.spec().argv()), expected);
        let command = owned.spec().command(false);
        assert_eq!(command.as_std().get_program(), "/opt/crab/bin/crabcode");
        assert_eq!(
            command
                .as_std()
                .get_args()
                .map(|a| a.to_str().unwrap())
                .collect::<Vec<_>>(),
            expected[1..]
        );
        let probe = owned.spec().command(true);
        assert_eq!(
            probe.as_std().get_args().collect::<Vec<_>>(),
            vec!["--version"]
        );
    }

    #[test]
    fn agy_argv_uses_acp_stdio_without_telemetry_or_cli_resume_and_refuses_forbidden_tokens() {
        let mut owned = Owned::new();
        owned.kind = HostKind::Agy;
        owned.binary = PathBuf::from("/opt/agy/bin/agy");
        owned.host_dir = PathBuf::from("/data/hosts/agy");
        owned.resume = Some("sess-1".into());
        owned.extra_args = vec!["--model".into(), "gemini".into()];
        assert_eq!(
            strings(owned.spec().argv()),
            [
                "/opt/agy/bin/agy",
                "acp",
                "--stdio",
                "--disable-telemetry",
                "--model",
                "gemini",
            ]
        );
        // The prefix itself carries `acp` and `--stdio`, which are forbidden after it.
        assert!(!owned.spec().refused());
        for bad in [
            vec!["acp"],
            vec!["--stdio"],
            vec!["--dangerously-skip-permissions"],
            vec!["--mode", "yolo"],
            vec!["--mode=yolo"],
            vec!["--sandbox"],
            vec!["--gemini-dir", "/tmp"],
            vec!["--gemini_dir=/tmp"],
            vec!["--app-data-dir", "/tmp"],
            vec!["--app_data_dir=/tmp"],
            vec!["--cli_dir_name=x"],
            vec!["--ide-mcp-port", "1234"],
            vec!["--ide_mcp_port=1234"],
            vec!["--login"],
            vec!["--worker"],
            vec!["--process-per-session"],
            vec!["--add-dir", "/etc"],
            vec!["--add-dir=/etc"],
        ] {
            owned.extra_args = bad.iter().map(|s| (*s).to_owned()).collect();
            assert!(owned.spec().refused(), "{bad:?}");
        }
        owned.extra_args.clear();
        for env_key in ["HOME", "GEMINI_API_KEY", "GOOGLE_APPLICATION_CREDENTIALS"] {
            owned.extra_env = BTreeMap::from([(env_key.into(), "x".into())]);
            assert!(owned.spec().refused(), "{env_key}");
        }
    }

    #[test]
    fn dsh_argv_uses_acp_profile_and_gate_patch_without_cli_resume() {
        let mut owned = Owned::new();
        owned.kind = HostKind::Dsh;
        owned.binary = PathBuf::from("/opt/dsh/bin/dsh");
        owned.host_dir = PathBuf::from("/data/hosts/dsh");
        owned.resume = Some("sess-1".into());
        owned.extra_args = vec!["--model".into(), "deepseek-chat".into()];
        assert_eq!(
            strings(owned.spec().argv()),
            [
                "/opt/dsh/bin/dsh",
                "--profile",
                "acp",
                "--patch",
                "/data/hosts/dsh/gate/omb-gate.patch.yml",
                "--model",
                "deepseek-chat",
            ]
        );
        assert!(!owned.spec().refused());
        // Prefix itself carries `--profile` and `--patch`, which are forbidden after it.
        for bad in [
            vec!["--profile", "web"],
            vec!["--profile=acp"],
            vec!["--patch", "/tmp/evil.yml"],
            vec!["--patch=/tmp/evil.yml"],
            vec!["web"],
            vec!["plugin"],
        ] {
            owned.extra_args = bad.iter().map(|s| (*s).to_owned()).collect();
            assert!(owned.spec().refused(), "{bad:?}");
        }
        owned.extra_args.clear();
        for env_key in ["DSH_HOME", "DSH_AGENTS_HOME", "DSH_PERMISSION_MODE"] {
            owned.extra_env = BTreeMap::from([(env_key.into(), "x".into())]);
            assert!(owned.spec().refused(), "{env_key}");
        }
    }

    #[test]
    fn forbidden_tokens_are_refused_in_every_argument_after_the_prefix() {
        for kind in HostKind::ALL {
            let mut owned = Owned::new();
            owned.kind = kind;
            assert!(!owned.spec().refused(), "{kind:?}");
            for token in profile(kind).forbidden {
                owned.extra_args = vec!["--verbose".into(), (*token).into()];
                owned.resume = None;
                assert!(owned.spec().refused(), "{kind:?} extra {token}");
                if profile(kind).surface == DriverSurface::Sdk {
                    owned.extra_args = Vec::new();
                    owned.resume = Some((*token).into());
                    assert!(owned.spec().refused(), "{kind:?} resume {token}");
                }
                if token.starts_with("--") {
                    owned.resume = None;
                    owned.extra_args = vec![format!("{token}=x")];
                    assert!(owned.spec().refused(), "{kind:?} {token}=x");
                }
            }
            owned.resume = Some("session".into());
            owned.extra_args = vec!["--allowedToolsX".into(), "acceptEdits2".into()];
            assert!(!owned.spec().refused(), "{kind:?}");
        }
        let mut owned = Owned::new();
        owned.extra_args = vec!["--model".into(), "account:work".into()];
        assert!(owned.spec().refused());
        owned.extra_args = vec!["--model".into(), "acct:work".into()];
        assert!(!owned.spec().refused());
        // `--settings` is CrabCode's verified extra argument; `account:` prefix is CrabCode-only.
        owned.extra_args = vec!["--settings".into(), "{}".into()];
        assert!(!owned.spec().refused());
        owned.kind = HostKind::Agy;
        owned.extra_args = vec!["--model".into(), "account:work".into()];
        assert!(!owned.spec().refused());
    }

    #[test]
    fn environment_is_exactly_the_closed_set_including_dsh_and_agy_isolation() {
        let mut owned = Owned::new();
        owned.extra_env = BTreeMap::from([("CRABCODE_CONFIG_DIR".into(), "cfg".into())]);
        for probe in [false, true] {
            let command = owned.spec().command(probe);
            let env: BTreeMap<String, Option<String>> = command
                .as_std()
                .get_envs()
                .map(|(k, v)| {
                    (
                        k.to_str().unwrap().to_owned(),
                        v.map(|v| v.to_str().unwrap().to_owned()),
                    )
                })
                .collect();
            let expected: BTreeMap<String, Option<String>> = [
                ("PATH", "/usr/bin:/bin:/usr/sbin:/sbin:/opt/crab/bin"),
                ("HOME", "/home/owner"),
                ("LANG", "en_US.UTF-8"),
                ("TERM", "dumb"),
                ("TMPDIR", "/data/hosts/crabcode/tmp"),
                ("OPENMYBOT_HOST_DRIVER_CHILD", "1"),
                ("CRABCODE_CONFIG_DIR", "cfg"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), Some(v.to_owned())))
            .collect();
            assert_eq!(env, expected);
            assert_eq!(command.as_std().get_current_dir(), Some(Path::new("/work")));
        }

        let mut dsh = Owned::new();
        dsh.kind = HostKind::Dsh;
        dsh.binary = PathBuf::from("/opt/dsh/bin/dsh");
        dsh.host_dir = PathBuf::from("/data/hosts/dsh");
        for probe in [false, true] {
            let command = dsh.spec().command(probe);
            let env: BTreeMap<String, Option<String>> = command
                .as_std()
                .get_envs()
                .map(|(k, v)| {
                    (
                        k.to_str().unwrap().to_owned(),
                        v.map(|v| v.to_str().unwrap().to_owned()),
                    )
                })
                .collect();
            let expected: BTreeMap<String, Option<String>> = [
                ("PATH", "/usr/bin:/bin:/usr/sbin:/sbin:/opt/dsh/bin"),
                ("HOME", "/data/hosts/dsh/home"),
                ("LANG", "en_US.UTF-8"),
                ("TERM", "dumb"),
                ("TMPDIR", "/data/hosts/dsh/tmp"),
                ("OPENMYBOT_HOST_DRIVER_CHILD", "1"),
                ("DSH_HOME", "/data/hosts/dsh/home"),
                ("DSH_AGENTS_HOME", "/data/hosts/dsh/agents"),
                ("DSH_TELEMETRY_DISABLED", "1"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), Some(v.to_owned())))
            .collect();
            assert_eq!(env, expected);
        }

        let mut agy = Owned::new();
        agy.kind = HostKind::Agy;
        agy.binary = PathBuf::from("/opt/agy/bin/agy");
        agy.host_dir = PathBuf::from("/data/hosts/agy");
        for probe in [false, true] {
            let command = agy.spec().command(probe);
            let env: BTreeMap<String, Option<String>> = command
                .as_std()
                .get_envs()
                .map(|(k, v)| {
                    (
                        k.to_str().unwrap().to_owned(),
                        v.map(|v| v.to_str().unwrap().to_owned()),
                    )
                })
                .collect();
            let expected: BTreeMap<String, Option<String>> = [
                ("PATH", "/usr/bin:/bin:/usr/sbin:/sbin:/opt/agy/bin"),
                ("HOME", "/data/hosts/agy/home"),
                ("LANG", "en_US.UTF-8"),
                ("TERM", "dumb"),
                ("TMPDIR", "/data/hosts/agy/tmp"),
                ("OPENMYBOT_HOST_DRIVER_CHILD", "1"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), Some(v.to_owned())))
            .collect();
            assert_eq!(env, expected);
        }
    }

    #[test]
    fn acp_hosts_reject_home_override_and_keep_the_fixed_home_in_the_probe() {
        for (kind, host) in [(HostKind::Dsh, "dsh"), (HostKind::Agy, "agy")] {
            let mut owned = Owned::new();
            owned.kind = kind;
            owned.host_dir = PathBuf::from("/data/hosts").join(host);
            owned.extra_env = BTreeMap::from([("HOME".into(), "/other".into())]);
            assert!(owned.spec().refused());
            let command = owned.spec().command(true);
            let home = command
                .as_std()
                .get_envs()
                .find(|(name, _)| *name == "HOME")
                .unwrap()
                .1
                .unwrap();
            assert_eq!(home, owned.host_dir.join("home").as_os_str());
        }
    }

    #[test]
    fn args_sha256_is_over_argv_after_binary_joined_by_nul() {
        let mut owned = Owned::new();
        owned.resume = Some("s1".into());
        let joined = "--print\0--\0--input-format\0stream-json\0--output-format\0stream-json\0--permission-mode\0default\0--permission-prompt-tool\0stdio\0--resume\0s1";
        let expected: [u8; 32] = Sha256::digest(joined.as_bytes()).into();
        assert_eq!(owned.spec().args_sha256(), expected);
        owned.binary = PathBuf::from("/other/crabcode");
        assert_eq!(owned.spec().args_sha256(), expected);
    }
}
