//! `cargo xtask soak` — read-only macOS Desktop 24h soak observer (`spec revision R488`).
//!
//! Never injects code, flags, or environment variables into the product under test. Measures
//! deduplicated `ppid`-chain + LaunchServices `com.apple.WebKit.*` helper processes, sums RSS
//! with `t0`-anchored warmup/baseline/final medians, re-reads historical `(pid, start_time)`
//! records on every sample, verifies all three post-exit orphan classes (process, socket,
//! `locks/` profile lock via `File::try_lock`), and writes a single bounded (`<= 64 MiB`) JSONL
//! file to the caller-supplied private path.

#[cfg(test)]
use std::collections::{BTreeMap, BTreeSet, VecDeque};
#[cfg(test)]
use std::fs::{self, OpenOptions};
#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;
#[cfg(test)]
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};

#[cfg(any(target_os = "macos", test))]
use observer::*;

const DEFAULT_SCOPES: u32 = 4;
const DEFAULT_INTERVAL_SECS: u64 = 60;

/// Validated CLI arguments for `cargo xtask soak`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SoakCliArgs {
    pub(crate) main_pid: u32,
    pub(crate) app_data_root: PathBuf,
    pub(crate) engine_dir: PathBuf,
    pub(crate) t0_unix_ms: i64,
    pub(crate) out_path: PathBuf,
    pub(crate) artifact_digest: String,
    pub(crate) scopes: u32,
    pub(crate) interval_secs: u64,
}

/// CLI entrypoint invoked by `cargo xtask soak ...`.
pub(crate) fn run(raw_args: &[String]) -> Result<()> {
    if raw_args.len() == 1 && matches!(raw_args[0].as_str(), "--help" | "-h" | "help") {
        print_soak_usage();
        return Ok(());
    }
    let args = parse_args(raw_args)?;
    #[cfg(target_os = "macos")]
    {
        let mut collector = MacOsSoakCollector::new();
        let verdict = run_soak_with_probe(&args, &mut collector, MAX_OUTPUT_BYTES)?;
        println!(
            "soak: samples={} passed={} orphan_processes={} orphan_sockets={} orphan_profile_locks={} rss_growth_ratio={:?}",
            verdict.sample_count,
            verdict.passed,
            verdict.orphan_processes.len(),
            verdict.orphan_sockets.len(),
            verdict.orphan_profile_locks.len(),
            verdict.rss_growth_ratio,
        );
        if !verdict.passed {
            bail!("soak_verdict_failed");
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = args;
        bail!("soak_platform_unsupported: live sampling is supported on macOS only")
    }
}

fn print_soak_usage() {
    println!(
        "\
Usage:
  cargo xtask soak \\
    --pid <MAIN_PID> \\
    --app-data-root <ABS_PATH> \\
    --engine-dir <ABS_PATH> \\
    --t0-unix-ms <UNIX_MS> \\
    --out <ABS_JSONL_PATH> \\
    --artifact-digest <64_LOWER_HEX> \\
    [--scopes <N=4>] \\
    [--interval-secs <SECS=60>]"
    );
}

/// Parse and strictly validate CLI arguments (rejects unknown/duplicate flags and relative paths).
pub(crate) fn parse_args(raw_args: &[String]) -> Result<SoakCliArgs> {
    let mut main_pid: Option<u32> = None;
    let mut app_data_root: Option<PathBuf> = None;
    let mut engine_dir: Option<PathBuf> = None;
    let mut t0_unix_ms: Option<i64> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut artifact_digest: Option<String> = None;
    let mut scopes: Option<u32> = None;
    let mut interval_secs: Option<u64> = None;

    let mut i = 0;
    while i < raw_args.len() {
        let flag = raw_args[i].as_str();
        let next = raw_args
            .get(i + 1)
            .ok_or_else(|| anyhow!("soak_arg_missing_value: {flag}"))?;
        match flag {
            "--pid" => {
                if main_pid.is_some() {
                    bail!("soak_arg_duplicate: --pid");
                }
                let parsed: u32 = next.parse().context("parse --pid")?;
                if parsed == 0 {
                    bail!("soak_arg_invalid: --pid must be > 0");
                }
                main_pid = Some(parsed);
            }
            "--app-data-root" => {
                if app_data_root.is_some() {
                    bail!("soak_arg_duplicate: --app-data-root");
                }
                let path = PathBuf::from(next);
                if !path.is_absolute() {
                    bail!("soak_arg_invalid: --app-data-root must be absolute");
                }
                app_data_root = Some(path);
            }
            "--engine-dir" => {
                if engine_dir.is_some() {
                    bail!("soak_arg_duplicate: --engine-dir");
                }
                let path = PathBuf::from(next);
                if !path.is_absolute() {
                    bail!("soak_arg_invalid: --engine-dir must be absolute");
                }
                engine_dir = Some(path);
            }
            "--t0-unix-ms" => {
                if t0_unix_ms.is_some() {
                    bail!("soak_arg_duplicate: --t0-unix-ms");
                }
                let parsed: i64 = next.parse().context("parse --t0-unix-ms")?;
                if parsed <= 0 {
                    bail!("soak_arg_invalid: --t0-unix-ms must be > 0");
                }
                t0_unix_ms = Some(parsed);
            }
            "--out" => {
                if out_path.is_some() {
                    bail!("soak_arg_duplicate: --out");
                }
                let path = PathBuf::from(next);
                if !path.is_absolute() {
                    bail!("soak_arg_invalid: --out must be absolute");
                }
                out_path = Some(path);
            }
            "--artifact-digest" => {
                if artifact_digest.is_some() {
                    bail!("soak_arg_duplicate: --artifact-digest");
                }
                if !is_sha256_lower_hex(next) {
                    bail!("soak_arg_invalid: --artifact-digest must be 64 lowercase hex digits");
                }
                artifact_digest = Some(next.clone());
            }
            "--scopes" => {
                if scopes.is_some() {
                    bail!("soak_arg_duplicate: --scopes");
                }
                let parsed: u32 = next.parse().context("parse --scopes")?;
                if parsed == 0 {
                    bail!("soak_arg_invalid: --scopes must be >= 1");
                }
                scopes = Some(parsed);
            }
            "--interval-secs" => {
                if interval_secs.is_some() {
                    bail!("soak_arg_duplicate: --interval-secs");
                }
                let parsed: u64 = next.parse().context("parse --interval-secs")?;
                if parsed == 0 {
                    bail!("soak_arg_invalid: --interval-secs must be >= 1");
                }
                interval_secs = Some(parsed);
            }
            other => bail!("soak_arg_unknown: {other}"),
        }
        i += 2;
    }

    let app_data_root =
        app_data_root.ok_or_else(|| anyhow!("soak_arg_missing: --app-data-root"))?;
    let engine_dir = engine_dir.ok_or_else(|| anyhow!("soak_arg_missing: --engine-dir"))?;
    if app_data_root == engine_dir {
        bail!("soak_arg_invalid: --engine-dir must be distinct from --app-data-root");
    }

    Ok(SoakCliArgs {
        main_pid: main_pid.ok_or_else(|| anyhow!("soak_arg_missing: --pid"))?,
        app_data_root,
        engine_dir,
        t0_unix_ms: t0_unix_ms.ok_or_else(|| anyhow!("soak_arg_missing: --t0-unix-ms"))?,
        out_path: out_path.ok_or_else(|| anyhow!("soak_arg_missing: --out"))?,
        artifact_digest: artifact_digest
            .ok_or_else(|| anyhow!("soak_arg_missing: --artifact-digest"))?,
        scopes: scopes.unwrap_or(DEFAULT_SCOPES),
        interval_secs: interval_secs.unwrap_or(DEFAULT_INTERVAL_SECS),
    })
}

fn is_sha256_lower_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

#[cfg(any(target_os = "macos", test))]
mod observer {
    use std::collections::{BTreeMap, BTreeSet, VecDeque};
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Write};
    use std::path::Path;
    use std::time::Duration;

    use anyhow::{Context, Result, anyhow, bail};
    use serde::Serialize;

    use super::SoakCliArgs;

    /// Maximum measured processes allowed in a single sample (`spec revision R488`).
    pub(crate) const MAX_MEASURED_PROCESSES: usize = 256;
    /// Maximum output JSONL file size in bytes (`64 MiB`, `spec revision R488`).
    pub(crate) const MAX_OUTPUT_BYTES: usize = 64 * 1024 * 1024;
    /// Warmup window length from `t0`: first 30 minutes.
    pub(crate) const WARMUP_MS: i64 = 30 * 60 * 1_000;
    /// End of baseline window from `t0`: 60 minutes (baseline = `[t0 + 30m, t0 + 60m]`).
    pub(crate) const BASELINE_END_MS: i64 = 60 * 60 * 1_000;
    /// Final median window length ending at the last live sample: last 30 minutes.
    pub(crate) const FINAL_WINDOW_MS: i64 = 30 * 60 * 1_000;
    /// Wait duration after main process exit before checking orphans.
    pub(crate) const POST_EXIT_WAIT_SECS: u64 = 10;
    /// Maximum allowed post-warmup RSS growth ratio (`<= 10%`, `spec revision R488`).
    pub(crate) const MAX_RSS_GROWTH_RATIO: f64 = 0.10;
    /// LaunchServices bundle ID prefix for WKWebView helper XPC services.
    pub(crate) const WEBKIT_BUNDLE_PREFIX: &str = "com.apple.WebKit.";
    /// Stable measurement method identifier recorded in the JSONL header.
    pub(crate) const SOAK_METHOD: &str = "r488_read_only_ps_lsof_lsappinfo_v1";

    /// Machine and OS metadata written to line 1 of the JSONL log.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct HostMetadata {
        pub(crate) machine_model: String,
        pub(crate) cpu_count: u32,
        pub(crate) memory_bytes: u64,
        pub(crate) macos_version: String,
        pub(crate) macos_build: String,
    }

    /// One row parsed from `/bin/ps -ww -ax -o pid=,ppid=,rss=,lstart=,comm=`.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) struct PsEntry {
        pub(crate) pid: u32,
        pub(crate) ppid: u32,
        pub(crate) rss_kib: u64,
        pub(crate) start_time: String,
        pub(crate) comm: String,
    }

    /// One application entry parsed from `/usr/bin/lsappinfo list`.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) struct LsAppEntry {
        pub(crate) pid: u32,
        pub(crate) display_name: String,
        pub(crate) bundle_id: Option<String>,
    }

    /// Per-process listening TCP ports and product Unix socket paths parsed from `lsof`.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub(crate) struct ProcessSockets {
        pub(crate) tcp_listen_ports: BTreeSet<u16>,
        pub(crate) unix_socket_paths: BTreeSet<String>,
    }

    /// System-wide active listening TCP ports and bound Unix socket paths after exit.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub(crate) struct SystemSockets {
        pub(crate) tcp_listen_ports: BTreeSet<u16>,
        pub(crate) unix_socket_paths: BTreeSet<String>,
    }

    /// How a process entered the deduplicated measured process set.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
    #[serde(rename_all = "snake_case")]
    pub(crate) enum ProcessOrigin {
        /// Main process or descendant reached via `ppid` chain.
        PpidChain,
        /// WKWebView helper (`com.apple.WebKit.*`) matched by LaunchServices display name.
        WebKitLaunchServices,
    }

    /// Unique process instance identity `(pid, start_time)` to resist PID reuse.
    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub(crate) struct ProcessIdentity {
        pub(crate) pid: u32,
        pub(crate) start_time: String,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct TrackedProcess {
        origin: ProcessOrigin,
        comm: String,
        ever_observed_ppid_one_runtime: bool,
    }

    /// Process record written into each JSONL sample line.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct SampledProcess {
        pub(crate) pid: u32,
        pub(crate) ppid: u32,
        pub(crate) start_time: String,
        pub(crate) comm: String,
        pub(crate) rss_kib: u64,
        pub(crate) origin: ProcessOrigin,
        pub(crate) tcp_listen_ports: Vec<u16>,
        pub(crate) unix_socket_paths: Vec<String>,
    }

    /// Orphan process finding reported in runtime samples or final verdict.
    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct OrphanProcess {
        pub(crate) pid: u32,
        pub(crate) start_time: String,
        pub(crate) comm: String,
        pub(crate) origin: ProcessOrigin,
        pub(crate) current_ppid: u32,
        pub(crate) reason: &'static str,
    }

    /// Orphan socket finding reported in the final verdict.
    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct OrphanSocket {
        pub(crate) kind: &'static str,
        pub(crate) endpoint: String,
    }

    /// Orphan profile lock finding under `<engine_dir>/locks`.
    #[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct OrphanProfileLock {
        pub(crate) file_name: String,
        pub(crate) reason: String,
    }

    #[derive(Clone, Debug, Serialize)]
    #[serde(rename_all = "camelCase")]
    struct SoakHeaderLine {
        kind: &'static str,
        schema_version: u32,
        machine_model: String,
        cpu_count: u32,
        memory_bytes: u64,
        macos_version: String,
        macos_build: String,
        artifact_digest: String,
        scopes: u32,
        t0_unix_ms: i64,
        interval_secs: u64,
        method: &'static str,
        product_display_name: String,
        main_pid: u32,
        main_start_time: String,
    }

    #[derive(Clone, Debug, Serialize)]
    #[serde(rename_all = "camelCase")]
    struct SoakSampleLine {
        kind: &'static str,
        sample_index: u64,
        monotonic_ms: u64,
        wall_unix_ms: i64,
        total_rss_kib: u64,
        total_rss_bytes: u64,
        process_count: usize,
        processes: Vec<SampledProcess>,
        rechecked_history_count: usize,
        runtime_orphan_processes: Vec<OrphanProcess>,
    }

    /// Final verdict line written at the end of the JSONL log.
    #[derive(Clone, Debug, PartialEq, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct SoakVerdictLine {
        pub(crate) kind: &'static str,
        pub(crate) monotonic_ms: u64,
        pub(crate) wall_unix_ms: i64,
        pub(crate) sample_count: u64,
        pub(crate) duration_sufficient: bool,
        pub(crate) warmup_sample_count: usize,
        pub(crate) baseline_sample_count: usize,
        pub(crate) final_sample_count: usize,
        pub(crate) baseline_median_rss_kib: Option<f64>,
        pub(crate) final_median_rss_kib: Option<f64>,
        pub(crate) rss_growth_ratio: Option<f64>,
        pub(crate) max_rss_growth_ratio: f64,
        pub(crate) orphan_processes: Vec<OrphanProcess>,
        pub(crate) orphan_sockets: Vec<OrphanSocket>,
        pub(crate) orphan_profile_locks: Vec<OrphanProfileLock>,
        pub(crate) passed: bool,
    }

    /// Read-only OS sampling boundary abstracted for deterministic fake-table unit tests.
    pub(crate) trait SoakProbe {
        fn host_metadata(&mut self) -> Result<HostMetadata>;
        fn main_display_name(&mut self, main_pid: u32) -> Result<String>;
        fn ps_snapshot(&mut self) -> Result<Vec<PsEntry>>;
        fn lsappinfo_entries(&mut self) -> Result<Vec<LsAppEntry>>;
        fn sockets_for_pids(&mut self, pids: &[u32]) -> Result<BTreeMap<u32, ProcessSockets>>;
        fn active_listening_sockets_systemwide(&mut self) -> Result<SystemSockets>;
        fn probe_profile_locks(&mut self, engine_dir: &Path) -> Result<Vec<OrphanProfileLock>>;
        fn monotonic_ms(&mut self) -> u64;
        fn wall_unix_ms(&mut self) -> i64;
        fn sleep_duration(&mut self, duration: Duration);
    }

    /// Core deterministic soak loop shared between live macOS execution and fake-table unit tests.
    pub(crate) fn run_soak_with_probe<P: SoakProbe>(
        args: &SoakCliArgs,
        probe: &mut P,
        max_output_bytes: usize,
    ) -> Result<SoakVerdictLine> {
        let host = probe.host_metadata()?;
        let product_display_name = probe.main_display_name(args.main_pid)?;
        if product_display_name.is_empty() {
            bail!("soak_display_name_empty: lsappinfo returned an empty display name for main pid");
        }

        let initial_ps = probe.ps_snapshot()?;
        let main_entry = initial_ps
            .iter()
            .find(|entry| entry.pid == args.main_pid)
            .ok_or_else(|| anyhow!("soak_main_pid_not_found: pid={}", args.main_pid))?;
        let main_start_time = main_entry.start_time.clone();

        let mut writer = BoundedJsonlWriter::create_new(&args.out_path, max_output_bytes)?;
        writer.write_line(&SoakHeaderLine {
            kind: "header",
            schema_version: 1,
            machine_model: host.machine_model,
            cpu_count: host.cpu_count,
            memory_bytes: host.memory_bytes,
            macos_version: host.macos_version,
            macos_build: host.macos_build,
            artifact_digest: args.artifact_digest.clone(),
            scopes: args.scopes,
            t0_unix_ms: args.t0_unix_ms,
            interval_secs: args.interval_secs,
            method: SOAK_METHOD,
            product_display_name: product_display_name.clone(),
            main_pid: args.main_pid,
            main_start_time: main_start_time.clone(),
        })?;

        let mut history: BTreeMap<ProcessIdentity, TrackedProcess> = BTreeMap::new();
        let mut recorded_tcp_ports: BTreeSet<u16> = BTreeSet::new();
        let mut recorded_unix_sockets: BTreeSet<String> = BTreeSet::new();
        let mut rss_samples: Vec<(i64, u64)> = Vec::new();
        let mut sample_index: u64 = 0;

        let mut next_ps = Some(initial_ps);
        loop {
            let ps_entries = match next_ps.take() {
                Some(snapshot) => snapshot,
                None => probe.ps_snapshot()?,
            };
            let main_alive = ps_entries
                .iter()
                .any(|e| e.pid == args.main_pid && e.start_time == main_start_time);
            if !main_alive {
                break;
            }

            let lsapp = probe.lsappinfo_entries()?;
            let measured = collect_measured_processes(
                args.main_pid,
                &main_start_time,
                &product_display_name,
                &ps_entries,
                &lsapp,
            )?;
            if measured.len() > MAX_MEASURED_PROCESSES {
                bail!(
                    "soak_process_limit_exceeded: {} > {}",
                    measured.len(),
                    MAX_MEASURED_PROCESSES
                );
            }

            let pids: Vec<u32> = measured.iter().map(|(e, _)| e.pid).collect();
            let sockets_by_pid = probe.sockets_for_pids(&pids)?;

            // Update history ledger (upgrade origin to PpidChain if observed in chain; never downgrade).
            for (entry, origin) in &measured {
                let id = ProcessIdentity {
                    pid: entry.pid,
                    start_time: entry.start_time.clone(),
                };
                history
                    .entry(id)
                    .and_modify(|tracked| {
                        if *origin == ProcessOrigin::PpidChain {
                            tracked.origin = ProcessOrigin::PpidChain;
                        }
                    })
                    .or_insert_with(|| TrackedProcess {
                        origin: *origin,
                        comm: entry.comm.clone(),
                        ever_observed_ppid_one_runtime: false,
                    });
            }

            // Re-read every previously recorded (pid, start_time) against the current ps snapshot.
            let ps_by_id: BTreeMap<ProcessIdentity, &PsEntry> = ps_entries
                .iter()
                .map(|entry| {
                    (
                        ProcessIdentity {
                            pid: entry.pid,
                            start_time: entry.start_time.clone(),
                        },
                        entry,
                    )
                })
                .collect();

            let mut runtime_orphans = Vec::new();
            for (id, tracked) in &mut history {
                if let Some(live) = ps_by_id.get(id)
                    && tracked.origin == ProcessOrigin::PpidChain
                    && id.pid != args.main_pid
                    && live.ppid == 1
                {
                    tracked.ever_observed_ppid_one_runtime = true;
                    runtime_orphans.push(OrphanProcess {
                        pid: id.pid,
                        start_time: id.start_time.clone(),
                        comm: tracked.comm.clone(),
                        origin: tracked.origin,
                        current_ppid: live.ppid,
                        reason: "runtime_ppid_became_1",
                    });
                }
            }

            let mut total_rss_kib: u64 = 0;
            let mut sampled_processes = Vec::with_capacity(measured.len());
            for (entry, origin) in &measured {
                total_rss_kib = total_rss_kib.saturating_add(entry.rss_kib);
                let sock = sockets_by_pid.get(&entry.pid);
                let tcp_listen_ports: Vec<u16> = sock
                    .map(|s| s.tcp_listen_ports.iter().copied().collect())
                    .unwrap_or_default();
                let unix_socket_paths: Vec<String> = sock
                    .map(|s| s.unix_socket_paths.iter().cloned().collect())
                    .unwrap_or_default();
                recorded_tcp_ports.extend(tcp_listen_ports.iter().copied());
                recorded_unix_sockets.extend(unix_socket_paths.iter().cloned());
                sampled_processes.push(SampledProcess {
                    pid: entry.pid,
                    ppid: entry.ppid,
                    start_time: entry.start_time.clone(),
                    comm: entry.comm.clone(),
                    rss_kib: entry.rss_kib,
                    origin: *origin,
                    tcp_listen_ports,
                    unix_socket_paths,
                });
            }

            let monotonic_ms = probe.monotonic_ms();
            let wall_unix_ms = probe.wall_unix_ms();
            rss_samples.push((wall_unix_ms, total_rss_kib));

            writer.write_line(&SoakSampleLine {
                kind: "sample",
                sample_index,
                monotonic_ms,
                wall_unix_ms,
                total_rss_kib,
                total_rss_bytes: total_rss_kib.saturating_mul(1024),
                process_count: sampled_processes.len(),
                processes: sampled_processes,
                rechecked_history_count: history.len(),
                runtime_orphan_processes: runtime_orphans,
            })?;
            sample_index += 1;

            probe.sleep_duration(Duration::from_secs(args.interval_secs));
        }

        // Main process exited: wait 10s, then re-probe all three orphan classes.
        probe.sleep_duration(Duration::from_secs(POST_EXIT_WAIT_SECS));

        let post_exit_ps = probe.ps_snapshot()?;
        let post_exit_by_id: BTreeMap<ProcessIdentity, &PsEntry> = post_exit_ps
            .iter()
            .map(|entry| {
                (
                    ProcessIdentity {
                        pid: entry.pid,
                        start_time: entry.start_time.clone(),
                    },
                    entry,
                )
            })
            .collect();

        let mut orphan_processes = BTreeSet::new();
        for (id, tracked) in &history {
            if let Some(live) = post_exit_by_id.get(id) {
                orphan_processes.insert(OrphanProcess {
                    pid: id.pid,
                    start_time: id.start_time.clone(),
                    comm: tracked.comm.clone(),
                    origin: tracked.origin,
                    current_ppid: live.ppid,
                    reason: "alive_10s_after_exit",
                });
            } else if tracked.ever_observed_ppid_one_runtime {
                orphan_processes.insert(OrphanProcess {
                    pid: id.pid,
                    start_time: id.start_time.clone(),
                    comm: tracked.comm.clone(),
                    origin: tracked.origin,
                    current_ppid: 1,
                    reason: "runtime_ppid_became_1",
                });
            }
        }

        let post_exit_sockets = probe.active_listening_sockets_systemwide()?;
        let mut orphan_sockets = BTreeSet::new();
        for port in &recorded_tcp_ports {
            if post_exit_sockets.tcp_listen_ports.contains(port) {
                orphan_sockets.insert(OrphanSocket {
                    kind: "tcp_listen",
                    endpoint: port.to_string(),
                });
            }
        }
        for path in &recorded_unix_sockets {
            if post_exit_sockets.unix_socket_paths.contains(path) {
                orphan_sockets.insert(OrphanSocket {
                    kind: "unix_socket",
                    endpoint: path.clone(),
                });
            }
        }

        let mut orphan_profile_locks = probe.probe_profile_locks(&args.engine_dir)?;
        orphan_profile_locks.sort();

        let rss = compute_rss_summary(args.t0_unix_ms, &rss_samples);
        let orphan_processes: Vec<_> = orphan_processes.into_iter().collect();
        let orphan_sockets: Vec<_> = orphan_sockets.into_iter().collect();

        let rss_within_budget = rss
            .rss_growth_ratio
            .is_some_and(|ratio| ratio.is_finite() && ratio <= MAX_RSS_GROWTH_RATIO);
        let passed = rss.duration_sufficient
            && rss_within_budget
            && orphan_processes.is_empty()
            && orphan_sockets.is_empty()
            && orphan_profile_locks.is_empty();

        let verdict = SoakVerdictLine {
            kind: "verdict",
            monotonic_ms: probe.monotonic_ms(),
            wall_unix_ms: probe.wall_unix_ms(),
            sample_count: sample_index,
            duration_sufficient: rss.duration_sufficient,
            warmup_sample_count: rss.warmup_sample_count,
            baseline_sample_count: rss.baseline_sample_count,
            final_sample_count: rss.final_sample_count,
            baseline_median_rss_kib: rss.baseline_median_rss_kib,
            final_median_rss_kib: rss.final_median_rss_kib,
            rss_growth_ratio: rss.rss_growth_ratio,
            max_rss_growth_ratio: MAX_RSS_GROWTH_RATIO,
            orphan_processes,
            orphan_sockets,
            orphan_profile_locks,
            passed,
        };
        writer.write_line(&verdict)?;
        writer.flush()?;
        Ok(verdict)
    }

    /// Build the deduplicated measured process set: main + all `ppid`-chain descendants + matching
    /// LaunchServices `com.apple.WebKit.*` helpers whose display name contains `product_display_name`.
    pub(crate) fn collect_measured_processes(
        main_pid: u32,
        main_start_time: &str,
        product_display_name: &str,
        ps_entries: &[PsEntry],
        lsapp_entries: &[LsAppEntry],
    ) -> Result<Vec<(PsEntry, ProcessOrigin)>> {
        let by_pid: BTreeMap<u32, &PsEntry> = ps_entries.iter().map(|e| (e.pid, e)).collect();
        let mut children_by_ppid: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for entry in ps_entries {
            if entry.pid != entry.ppid {
                children_by_ppid
                    .entry(entry.ppid)
                    .or_default()
                    .push(entry.pid);
            }
        }

        let Some(main_entry) = by_pid.get(&main_pid) else {
            bail!("soak_main_pid_not_found: pid={main_pid}");
        };
        if main_entry.start_time != main_start_time {
            bail!("soak_main_pid_reused: pid={main_pid}");
        }

        let mut selected: BTreeMap<u32, (PsEntry, ProcessOrigin)> = BTreeMap::new();
        let mut queue = VecDeque::new();
        queue.push_back(main_pid);
        while let Some(pid) = queue.pop_front() {
            if selected.contains_key(&pid) {
                continue;
            }
            if let Some(entry) = by_pid.get(&pid) {
                selected.insert(pid, ((*entry).clone(), ProcessOrigin::PpidChain));
                if let Some(children) = children_by_ppid.get(&pid) {
                    for &child in children {
                        if !selected.contains_key(&child) {
                            queue.push_back(child);
                        }
                    }
                }
            }
        }

        if !product_display_name.is_empty() {
            for app in lsapp_entries {
                let is_matching_webkit = app
                    .bundle_id
                    .as_deref()
                    .is_some_and(|bundle| bundle.starts_with(WEBKIT_BUNDLE_PREFIX))
                    && app.display_name.contains(product_display_name);
                if !is_matching_webkit || selected.contains_key(&app.pid) {
                    continue;
                }
                if let Some(entry) = by_pid.get(&app.pid) {
                    selected.insert(
                        app.pid,
                        ((*entry).clone(), ProcessOrigin::WebKitLaunchServices),
                    );
                }
            }
        }

        Ok(selected.into_values().collect())
    }

    #[derive(Clone, Debug, PartialEq)]
    pub(crate) struct RssSummary {
        pub(crate) duration_sufficient: bool,
        pub(crate) warmup_sample_count: usize,
        pub(crate) baseline_sample_count: usize,
        pub(crate) final_sample_count: usize,
        pub(crate) baseline_median_rss_kib: Option<f64>,
        pub(crate) final_median_rss_kib: Option<f64>,
        pub(crate) rss_growth_ratio: Option<f64>,
    }

    /// Compute `t0`-anchored warmup, baseline `[t0+30m, t0+60m]`, and final `[t_last-30m, t_last]`
    /// RSS medians and growth ratio (`final / baseline - 1.0`).
    #[must_use]
    pub(crate) fn compute_rss_summary(t0_unix_ms: i64, samples: &[(i64, u64)]) -> RssSummary {
        let warmup_end = t0_unix_ms.saturating_add(WARMUP_MS);
        let baseline_end = t0_unix_ms.saturating_add(BASELINE_END_MS);

        let mut warmup_count = 0usize;
        let mut baseline_values = Vec::new();
        for &(wall_ms, rss_kib) in samples {
            if wall_ms >= t0_unix_ms && wall_ms < warmup_end {
                warmup_count += 1;
            } else if wall_ms >= warmup_end && wall_ms <= baseline_end {
                baseline_values.push(rss_kib);
            }
        }

        let last_wall_ms = samples.iter().map(|&(t, _)| t).max();
        let duration_window_reached = last_wall_ms.is_some_and(|t_last| t_last >= baseline_end);
        let mut final_values = Vec::new();
        if let Some(t_last) = last_wall_ms
            && duration_window_reached
        {
            let final_start = t_last.saturating_sub(FINAL_WINDOW_MS);
            for &(wall_ms, rss_kib) in samples {
                if wall_ms >= final_start && wall_ms <= t_last {
                    final_values.push(rss_kib);
                }
            }
        }

        let baseline_median = median_u64(&mut baseline_values);
        let final_median = median_u64(&mut final_values);
        let duration_sufficient = duration_window_reached
            && baseline_median.is_some_and(|b| b > 0.0)
            && final_median.is_some();
        let rss_growth_ratio = match (duration_sufficient, baseline_median, final_median) {
            (true, Some(base), Some(fin)) if base > 0.0 => Some(fin / base - 1.0),
            _ => None,
        };

        RssSummary {
            duration_sufficient,
            warmup_sample_count: warmup_count,
            baseline_sample_count: baseline_values.len(),
            final_sample_count: final_values.len(),
            baseline_median_rss_kib: baseline_median,
            final_median_rss_kib: final_median,
            rss_growth_ratio,
        }
    }

    fn median_u64(values: &mut [u64]) -> Option<f64> {
        if values.is_empty() {
            return None;
        }
        values.sort_unstable();
        let mid = values.len() / 2;
        if values.len() % 2 == 1 {
            Some(values[mid] as f64)
        } else {
            Some((values[mid - 1] as f64 + values[mid] as f64) / 2.0)
        }
    }

    /// Probe `<engine_dir>/locks/*` via standard `File::try_lock()` (no new crates, no `unsafe`).
    pub(crate) fn probe_profile_locks_on_disk(engine_dir: &Path) -> Result<Vec<OrphanProfileLock>> {
        let locks_dir = engine_dir.join("locks");
        let dir_meta = match fs::symlink_metadata(&locks_dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => {
                return Ok(vec![OrphanProfileLock {
                    file_name: "locks".to_owned(),
                    reason: format!("locks_dir_unreadable: {err}"),
                }]);
            }
        };
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Ok(vec![OrphanProfileLock {
                file_name: "locks".to_owned(),
                reason: "locks_dir_not_regular_directory".to_owned(),
            }]);
        }

        let mut entries = Vec::new();
        for entry in fs::read_dir(&locks_dir)
            .with_context(|| format!("read locks directory {}", locks_dir.display()))?
        {
            entries.push(entry?);
        }
        entries.sort_by_key(|e| e.file_name());

        let mut orphans = Vec::new();
        for entry in entries {
            let path = entry.path();
            let file_name = entry.file_name().to_string_lossy().into_owned();
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(err) => {
                    orphans.push(OrphanProfileLock {
                        file_name,
                        reason: format!("metadata_error: {err}"),
                    });
                    continue;
                }
            };
            if !meta.file_type().is_file() {
                orphans.push(OrphanProfileLock {
                    file_name,
                    reason: "not_regular_file".to_owned(),
                });
                continue;
            }
            let file = match OpenOptions::new().read(true).write(true).open(&path) {
                Ok(file) => file,
                Err(err) => {
                    orphans.push(OrphanProfileLock {
                        file_name,
                        reason: format!("open_failed: {err}"),
                    });
                    continue;
                }
            };
            if let Err(err) = file.try_lock() {
                orphans.push(OrphanProfileLock {
                    file_name,
                    reason: format!("try_lock_failed: {err}"),
                });
            }
        }
        Ok(orphans)
    }

    pub(super) struct BoundedJsonlWriter {
        file: File,
        bytes_written: usize,
        max_bytes: usize,
    }

    impl BoundedJsonlWriter {
        pub(super) fn create_new(path: &Path, max_bytes: usize) -> Result<Self> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            let file = opts
                .open(path)
                .with_context(|| format!("create soak output file {}", path.display()))?;
            Ok(Self {
                file,
                bytes_written: 0,
                max_bytes,
            })
        }

        pub(super) fn write_line<T: Serialize>(&mut self, value: &T) -> Result<()> {
            let mut encoded = serde_json::to_vec(value).context("serialize soak JSONL line")?;
            encoded.push(b'\n');
            let next_total = self
                .bytes_written
                .checked_add(encoded.len())
                .ok_or_else(|| anyhow!("soak_output_limit_exceeded"))?;
            if next_total > self.max_bytes {
                bail!(
                    "soak_output_limit_exceeded: {} > {} bytes",
                    next_total,
                    self.max_bytes
                );
            }
            self.file
                .write_all(&encoded)
                .context("write soak JSONL line")?;
            self.bytes_written = next_total;
            Ok(())
        }

        fn flush(&mut self) -> Result<()> {
            self.file.flush().context("flush soak JSONL file")
        }
    }

    /// Parse `/bin/ps -ww -ax -o pid=,ppid=,rss=,lstart=,comm=` (with `LC_ALL=C TZ=UTC`).
    ///
    /// Format per line: `<pid> <ppid> <rss_kib> <Day> <Mon> <DD> <HH:MM:SS> <YYYY> <comm...>`
    pub(crate) fn parse_ps_output(stdout: &str) -> Result<Vec<PsEntry>> {
        let mut out = Vec::new();
        for raw_line in stdout.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            let mut tokens = line.split_whitespace();
            let Some(pid_s) = tokens.next() else {
                continue;
            };
            let Some(ppid_s) = tokens.next() else {
                continue;
            };
            let Some(rss_s) = tokens.next() else {
                continue;
            };
            let (Ok(pid), Ok(ppid), Ok(rss_kib)) = (
                pid_s.parse::<u32>(),
                ppid_s.parse::<u32>(),
                rss_s.parse::<u64>(),
            ) else {
                continue;
            };

            // Advance past the 8 fixed tokens (pid, ppid, rss, and 5 lstart fields) preserving spaces in comm.
            let mut rest = line;
            let mut lstart_parts = Vec::with_capacity(5);
            let mut ok = true;
            for idx in 0..8 {
                rest = rest.trim_start();
                let split_at = rest.find(char::is_whitespace).unwrap_or(rest.len());
                let token = &rest[..split_at];
                if token.is_empty() {
                    ok = false;
                    break;
                }
                if idx >= 3 {
                    lstart_parts.push(token);
                }
                rest = &rest[split_at..];
            }
            if !ok || lstart_parts.len() != 5 {
                continue;
            }
            let comm = rest.trim_start().to_owned();
            if comm.is_empty() {
                continue;
            }
            out.push(PsEntry {
                pid,
                ppid,
                rss_kib,
                start_time: lstart_parts.join(" "),
                comm,
            });
        }
        Ok(out)
    }

    /// Extract the display name from a single `lsappinfo` header line such as:
    /// `98) "Wrok Bot Networking" ASN:0x0-0x7ad7ad:` or `"“Wrok Bot”网页内容" ASN:0x...:`
    fn parse_lsappinfo_header_display_name(header_line: &str) -> Option<String> {
        let end_quote = header_line.rfind("\" ASN:0x")?;
        let start_quote = header_line[..end_quote].find('"')?;
        if start_quote >= end_quote {
            return None;
        }
        Some(header_line[start_quote + 1..end_quote].to_owned())
    }

    fn parse_lsappinfo_pid(line: &str) -> Option<u32> {
        let trimmed = line.trim_start();
        let after = trimmed.strip_prefix("pid = ")?;
        let digits = after.split_whitespace().next()?;
        digits.parse::<u32>().ok()
    }

    fn parse_lsappinfo_bundle_id(line: &str) -> Option<String> {
        let trimmed = line.trim_start();
        let after = trimmed.strip_prefix("bundleID=\"")?;
        let end = after.find('"')?;
        Some(after[..end].to_owned())
    }

    /// Parse `/usr/bin/lsappinfo info -only LSDisplayName,CFBundleIdentifier,pid <main_pid>`.
    pub(crate) fn parse_lsappinfo_main_display_name(
        stdout: &str,
        expected_pid: u32,
    ) -> Result<String> {
        let mut display_name: Option<String> = None;
        let mut observed_pid: Option<u32> = None;
        for line in stdout.lines() {
            if display_name.is_none()
                && let Some(name) = parse_lsappinfo_header_display_name(line)
            {
                display_name = Some(name);
            }
            if observed_pid.is_none()
                && let Some(pid) = parse_lsappinfo_pid(line)
            {
                observed_pid = Some(pid);
            }
        }
        let name = display_name
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("soak_lsappinfo_missing_display_name"))?;
        if observed_pid != Some(expected_pid) {
            bail!("soak_lsappinfo_pid_mismatch: expected={expected_pid} observed={observed_pid:?}");
        }
        Ok(name)
    }

    /// Parse `/usr/bin/lsappinfo list` default text output (never uses `-xml`).
    pub(crate) fn parse_lsappinfo_list(stdout: &str) -> Vec<LsAppEntry> {
        let mut entries = Vec::new();
        let mut current_name: Option<String> = None;
        let mut current_bundle: Option<String> = None;
        let mut current_pid: Option<u32> = None;

        let flush = |entries: &mut Vec<LsAppEntry>,
                     name: &mut Option<String>,
                     bundle: &mut Option<String>,
                     pid: &mut Option<u32>| {
            if let (Some(display_name), Some(pid_val)) = (name.take(), pid.take()) {
                entries.push(LsAppEntry {
                    pid: pid_val,
                    display_name,
                    bundle_id: bundle.take(),
                });
            } else {
                *name = None;
                *bundle = None;
                *pid = None;
            }
        };

        for line in stdout.lines() {
            let starts_new_block = line
                .trim_start()
                .split_once(") \"")
                .is_some_and(|(num, _)| !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()))
                && line.contains("\" ASN:0x");
            if starts_new_block {
                flush(
                    &mut entries,
                    &mut current_name,
                    &mut current_bundle,
                    &mut current_pid,
                );
                current_name = parse_lsappinfo_header_display_name(line);
                continue;
            }
            if current_name.is_none() {
                continue;
            }
            if current_bundle.is_none()
                && let Some(bundle) = parse_lsappinfo_bundle_id(line)
            {
                current_bundle = Some(bundle);
            }
            if current_pid.is_none()
                && let Some(pid) = parse_lsappinfo_pid(line)
            {
                current_pid = Some(pid);
            }
        }
        flush(
            &mut entries,
            &mut current_name,
            &mut current_bundle,
            &mut current_pid,
        );
        entries
    }

    /// Filter product Unix socket paths: must start with `/` and exclude OS system daemons
    /// (`/var/run/`, `/private/var/run/`) and anonymous `->0x...` socketpairs.
    #[must_use]
    pub(crate) fn is_tracked_unix_socket_path(path: &str) -> bool {
        path.starts_with('/')
            && !path.starts_with("/var/run/")
            && !path.starts_with("/private/var/run/")
    }

    /// Parse `/usr/sbin/lsof -n -P ... -F pftnT` output into per-PID listening TCP ports and
    /// filtered Unix socket paths.
    pub(crate) fn parse_lsof_field_output(stdout: &str) -> BTreeMap<u32, ProcessSockets> {
        let mut by_pid: BTreeMap<u32, ProcessSockets> = BTreeMap::new();
        let mut cur_pid: Option<u32> = None;
        let mut cur_type: Option<String> = None;
        let mut cur_name: Option<String> = None;
        let mut cur_tcp_state: Option<String> = None;

        let flush_fd = |by_pid: &mut BTreeMap<u32, ProcessSockets>,
                        cur_pid: Option<u32>,
                        cur_type: &mut Option<String>,
                        cur_name: &mut Option<String>,
                        cur_tcp_state: &mut Option<String>| {
            let fd_type = cur_type.take();
            let fd_name = cur_name.take();
            let tcp_state = cur_tcp_state.take();
            let Some(pid) = cur_pid else {
                return;
            };
            let (Some(fd_type), Some(fd_name)) = (fd_type, fd_name) else {
                return;
            };
            match fd_type.as_str() {
                "IPv4" | "IPv6" if tcp_state.as_deref() == Some("LISTEN") => {
                    if let Some((_, port_str)) = fd_name.rsplit_once(':')
                        && let Ok(port) = port_str.parse::<u16>()
                    {
                        by_pid.entry(pid).or_default().tcp_listen_ports.insert(port);
                    }
                }
                "unix" if is_tracked_unix_socket_path(&fd_name) => {
                    by_pid
                        .entry(pid)
                        .or_default()
                        .unix_socket_paths
                        .insert(fd_name);
                }
                _ => {}
            }
        };

        for line in stdout.lines() {
            let mut chars = line.chars();
            let Some(tag) = chars.next() else {
                continue;
            };
            let value = chars.as_str();
            match tag {
                'p' => {
                    flush_fd(
                        &mut by_pid,
                        cur_pid,
                        &mut cur_type,
                        &mut cur_name,
                        &mut cur_tcp_state,
                    );
                    cur_pid = value.parse::<u32>().ok();
                }
                'f' => {
                    flush_fd(
                        &mut by_pid,
                        cur_pid,
                        &mut cur_type,
                        &mut cur_name,
                        &mut cur_tcp_state,
                    );
                }
                't' => cur_type = Some(value.to_owned()),
                'n' => cur_name = Some(value.to_owned()),
                'T' => {
                    if let Some(state) = value.strip_prefix("ST=") {
                        cur_tcp_state = Some(state.to_owned());
                    }
                }
                _ => {}
            }
        }
        flush_fd(
            &mut by_pid,
            cur_pid,
            &mut cur_type,
            &mut cur_name,
            &mut cur_tcp_state,
        );
        by_pid
    }

    #[cfg(target_os = "macos")]
    pub(super) struct MacOsSoakCollector {
        started: std::time::Instant,
    }

    #[cfg(target_os = "macos")]
    impl MacOsSoakCollector {
        pub(super) fn new() -> Self {
            Self {
                started: std::time::Instant::now(),
            }
        }

        fn run_capture(
            program: &str,
            args: &[&str],
            env: &[(&str, &str)],
            allow_exit_1: bool,
        ) -> Result<String> {
            let mut cmd = std::process::Command::new(program);
            cmd.args(args);
            for (k, v) in env {
                cmd.env(k, v);
            }
            let output = cmd.output().with_context(|| format!("spawn {program}"))?;
            let code = output.status.code().unwrap_or(-1);
            if output.status.success() || (allow_exit_1 && code == 1) {
                Ok(String::from_utf8_lossy(&output.stdout).into_owned())
            } else {
                bail!(
                    "command_failed: {program} exit={code} stderr={}",
                    String::from_utf8_lossy(&output.stderr).trim()
                )
            }
        }
    }

    #[cfg(target_os = "macos")]
    impl SoakProbe for MacOsSoakCollector {
        fn host_metadata(&mut self) -> Result<HostMetadata> {
            let model = Self::run_capture("/usr/sbin/sysctl", &["-n", "hw.model"], &[], false)?
                .trim()
                .to_owned();
            let cpu_count: u32 =
                Self::run_capture("/usr/sbin/sysctl", &["-n", "hw.ncpu"], &[], false)?
                    .trim()
                    .parse()
                    .context("parse hw.ncpu")?;
            let memory_bytes: u64 =
                Self::run_capture("/usr/sbin/sysctl", &["-n", "hw.memsize"], &[], false)?
                    .trim()
                    .parse()
                    .context("parse hw.memsize")?;
            let macos_version =
                Self::run_capture("/usr/bin/sw_vers", &["-productVersion"], &[], false)?
                    .trim()
                    .to_owned();
            let macos_build =
                Self::run_capture("/usr/bin/sw_vers", &["-buildVersion"], &[], false)?
                    .trim()
                    .to_owned();
            Ok(HostMetadata {
                machine_model: model,
                cpu_count,
                memory_bytes,
                macos_version,
                macos_build,
            })
        }

        fn main_display_name(&mut self, main_pid: u32) -> Result<String> {
            let pid_str = main_pid.to_string();
            let out = Self::run_capture(
                "/usr/bin/lsappinfo",
                &[
                    "info",
                    "-only",
                    "LSDisplayName,CFBundleIdentifier,pid",
                    &pid_str,
                ],
                &[],
                false,
            )?;
            parse_lsappinfo_main_display_name(&out, main_pid)
        }

        fn ps_snapshot(&mut self) -> Result<Vec<PsEntry>> {
            let out = Self::run_capture(
                "/bin/ps",
                &["-ww", "-ax", "-o", "pid=,ppid=,rss=,lstart=,comm="],
                &[("LC_ALL", "C"), ("TZ", "UTC")],
                false,
            )?;
            parse_ps_output(&out)
        }

        fn lsappinfo_entries(&mut self) -> Result<Vec<LsAppEntry>> {
            let out = Self::run_capture("/usr/bin/lsappinfo", &["list"], &[], false)?;
            Ok(parse_lsappinfo_list(&out))
        }

        fn sockets_for_pids(&mut self, pids: &[u32]) -> Result<BTreeMap<u32, ProcessSockets>> {
            if pids.is_empty() {
                return Ok(BTreeMap::new());
            }
            let csv = pids
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let out = Self::run_capture(
                "/usr/sbin/lsof",
                &["-n", "-P", "-a", "-p", &csv, "-F", "pftnT"],
                &[],
                true,
            )?;
            Ok(parse_lsof_field_output(&out))
        }

        fn active_listening_sockets_systemwide(&mut self) -> Result<SystemSockets> {
            let tcp_out = Self::run_capture(
                "/usr/sbin/lsof",
                &["-n", "-P", "-iTCP", "-sTCP:LISTEN", "-F", "pftnT"],
                &[],
                true,
            )?;
            let uds_out = Self::run_capture(
                "/usr/sbin/lsof",
                &["-n", "-P", "-U", "-F", "pftnT"],
                &[],
                true,
            )?;
            let mut result = SystemSockets::default();
            for sock in parse_lsof_field_output(&tcp_out).into_values() {
                result.tcp_listen_ports.extend(sock.tcp_listen_ports);
            }
            for sock in parse_lsof_field_output(&uds_out).into_values() {
                result.unix_socket_paths.extend(sock.unix_socket_paths);
            }
            Ok(result)
        }

        fn probe_profile_locks(&mut self, engine_dir: &Path) -> Result<Vec<OrphanProfileLock>> {
            probe_profile_locks_on_disk(engine_dir)
        }

        fn monotonic_ms(&mut self) -> u64 {
            u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
        }

        fn wall_unix_ms(&mut self) -> i64 {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        }

        fn sleep_duration(&mut self, duration: Duration) {
            std::thread::sleep(duration);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn temp_dir(prefix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "openmybot-soak-{prefix}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct FakeTick {
        wall_unix_ms: i64,
        monotonic_ms: u64,
        ps: Vec<PsEntry>,
        lsapp: Vec<LsAppEntry>,
        sockets: BTreeMap<u32, ProcessSockets>,
    }

    struct FakeProbe {
        display_name: String,
        ticks: VecDeque<FakeTick>,
        post_exit_ps: Vec<PsEntry>,
        post_exit_sockets: SystemSockets,
        use_real_locks: bool,
        fake_locks: Vec<OrphanProfileLock>,
        last_wall_ms: i64,
        last_monotonic_ms: u64,
        sleeps: Vec<Duration>,
    }

    impl SoakProbe for FakeProbe {
        fn host_metadata(&mut self) -> Result<HostMetadata> {
            Ok(HostMetadata {
                machine_model: "Mac18,5".to_owned(),
                cpu_count: 12,
                memory_bytes: 17_179_869_184,
                macos_version: "27.0.1".to_owned(),
                macos_build: "26A434".to_owned(),
            })
        }

        fn main_display_name(&mut self, _main_pid: u32) -> Result<String> {
            Ok(self.display_name.clone())
        }

        fn ps_snapshot(&mut self) -> Result<Vec<PsEntry>> {
            if let Some(tick) = self.ticks.front() {
                self.last_wall_ms = tick.wall_unix_ms;
                self.last_monotonic_ms = tick.monotonic_ms;
                Ok(tick.ps.clone())
            } else {
                Ok(self.post_exit_ps.clone())
            }
        }

        fn lsappinfo_entries(&mut self) -> Result<Vec<LsAppEntry>> {
            Ok(self
                .ticks
                .front()
                .map_or_else(Vec::new, |t| t.lsapp.clone()))
        }

        fn sockets_for_pids(&mut self, pids: &[u32]) -> Result<BTreeMap<u32, ProcessSockets>> {
            let pid_set: BTreeSet<u32> = pids.iter().copied().collect();
            let mut filtered = BTreeMap::new();
            if let Some(tick) = self.ticks.front() {
                for (pid, sock) in &tick.sockets {
                    if pid_set.contains(pid) {
                        filtered.insert(*pid, sock.clone());
                    }
                }
            }
            Ok(filtered)
        }

        fn active_listening_sockets_systemwide(&mut self) -> Result<SystemSockets> {
            Ok(self.post_exit_sockets.clone())
        }

        fn probe_profile_locks(&mut self, engine_dir: &Path) -> Result<Vec<OrphanProfileLock>> {
            if self.use_real_locks {
                probe_profile_locks_on_disk(engine_dir)
            } else {
                Ok(self.fake_locks.clone())
            }
        }

        fn monotonic_ms(&mut self) -> u64 {
            self.last_monotonic_ms
        }

        fn wall_unix_ms(&mut self) -> i64 {
            self.last_wall_ms
        }

        fn sleep_duration(&mut self, duration: Duration) {
            self.sleeps.push(duration);
            if !self.ticks.is_empty() {
                self.ticks.pop_front();
            } else {
                self.last_monotonic_ms = self
                    .last_monotonic_ms
                    .saturating_add(u64::try_from(duration.as_millis()).unwrap_or(0));
                self.last_wall_ms = self
                    .last_wall_ms
                    .saturating_add(i64::try_from(duration.as_millis()).unwrap_or(0));
            }
        }
    }

    fn ps_row(pid: u32, ppid: u32, rss_kib: u64, start: &str, comm: &str) -> PsEntry {
        PsEntry {
            pid,
            ppid,
            rss_kib,
            start_time: start.to_owned(),
            comm: comm.to_owned(),
        }
    }

    fn base_args(root: &Path, t0: i64) -> SoakCliArgs {
        SoakCliArgs {
            main_pid: 100,
            app_data_root: root.join("app-data"),
            engine_dir: root.join("engine-install"),
            t0_unix_ms: t0,
            out_path: root.join("soak.jsonl"),
            artifact_digest: TEST_DIGEST.to_owned(),
            scopes: 4,
            interval_secs: 60,
        }
    }

    #[test]
    fn parse_args_enforces_closed_flags_abs_paths_distinct_engine_dir_and_digest() {
        let root = temp_dir("args");
        let app_data = root.join("app-data");
        let engine = root.join("engine");
        let out = root.join("out.jsonl");
        let args: Vec<String> = [
            "--pid",
            "42",
            "--app-data-root",
            app_data.to_str().unwrap(),
            "--engine-dir",
            engine.to_str().unwrap(),
            "--t0-unix-ms",
            "1700000000000",
            "--out",
            out.to_str().unwrap(),
            "--artifact-digest",
            TEST_DIGEST,
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let parsed = parse_args(&args).unwrap();
        assert_eq!(parsed.main_pid, 42);
        assert_eq!(parsed.scopes, 4);
        assert_eq!(parsed.interval_secs, 60);

        // Same --app-data-root and --engine-dir must be rejected.
        let mut same_dirs = args.clone();
        same_dirs[5] = app_data.to_str().unwrap().to_owned();
        assert!(parse_args(&same_dirs).is_err());

        // Unknown flag rejected.
        let mut unknown = args.clone();
        unknown.extend(["--extra".to_owned(), "1".to_owned()]);
        assert!(parse_args(&unknown).is_err());

        // Uppercase or short digest rejected.
        let mut bad_digest = args.clone();
        bad_digest[11] = TEST_DIGEST.to_uppercase();
        assert!(parse_args(&bad_digest).is_err());

        // Relative --out rejected.
        let mut rel_out = args;
        rel_out[9] = "relative/soak.jsonl".to_owned();
        assert!(parse_args(&rel_out).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parsers_handle_real_macos_ps_lsappinfo_chinese_and_english_and_lsof_outputs() {
        let ps_text = "\
 5320     1  42000 Sat Dec 19 10:58:08 2026 /Applications/Wrok Bot.app/Contents/MacOS/wrok-bot
 5324     1  17440 Sat Dec 19 10:58:08 2026 /System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.GPU.xpc/Contents/MacOS/com.apple.WebKit.GPU
";
        let ps = parse_ps_output(ps_text).unwrap();
        assert_eq!(ps.len(), 2);
        assert_eq!(ps[0].pid, 5320);
        assert_eq!(ps[0].rss_kib, 42_000);
        assert_eq!(ps[0].start_time, "Sat Dec 19 10:58:08 2026");
        assert_eq!(
            ps[0].comm,
            "/Applications/Wrok Bot.app/Contents/MacOS/wrok-bot"
        );

        let main_info = r#""Wrok Bot" ASN:0x0-0x7ac7ac: (in front) 
    bundleID="com.acosmi.wrokbot"
    pid = 5320 !cgsConnection"#;
        assert_eq!(
            parse_lsappinfo_main_display_name(main_info, 5320).unwrap(),
            "Wrok Bot"
        );
        assert!(parse_lsappinfo_main_display_name(main_info, 9999).is_err());

        let lsapp_text = r#"97) "Wrok Bot" ASN:0x0-0x7ac7ac: (in front) 
    bundleID="com.acosmi.wrokbot"
    pid = 5320 token=[sess=100022]
98) "Wrok Bot Networking" ASN:0x0-0x7ad7ad: 
    bundleID="com.apple.WebKit.Networking"
    pid = 5326 token=[sess=100022]
99) "Wrok Bot Graphics and Media" ASN:0x0-0x7ae7ae: 
    bundleID="com.apple.WebKit.GPU"
    pid = 5324 token=[sess=100022]
100) "“Wrok Bot”网页内容" ASN:0x0-0x7af7af: 
    bundleID="com.apple.WebKit.WebContent"
    pid = 5325 token=[sess=100022]
101) "“Safari浏览器”网页内容" ASN:0x0-0x7b07b0: 
    bundleID="com.apple.WebKit.WebContent"
    pid = 35396 token=[sess=100022]
"#;
        let parsed_apps = parse_lsappinfo_list(lsapp_text);
        assert_eq!(parsed_apps.len(), 5);
        assert_eq!(parsed_apps[3].display_name, "“Wrok Bot”网页内容");
        assert!(parsed_apps[3].display_name.contains("Wrok Bot"));
        assert_eq!(
            parsed_apps[3].bundle_id.as_deref(),
            Some("com.apple.WebKit.WebContent")
        );

        let lsof_text = "\
p5320
f5
tIPv4
n127.0.0.1:57699
TST=LISTEN
f6
tIPv4
n127.0.0.1:57700->127.0.0.1:443
TST=ESTABLISHED
f7
tunix
n/tmp/wrokbot/pg.sock
f8
tunix
n->0xe23cde3973fc288a
f9
tunix
n/var/run/mDNSResponder
f10
tunix
n/private/var/run/syslog
";
        let sockets = parse_lsof_field_output(lsof_text);
        let entry = sockets.get(&5320).unwrap();
        assert_eq!(entry.tcp_listen_ports, BTreeSet::from([57699]));
        assert_eq!(
            entry.unix_socket_paths,
            BTreeSet::from(["/tmp/wrokbot/pg.sock".to_owned()])
        );
    }

    #[test]
    fn measured_set_unions_ppid_chain_and_webkit_deduplicates_and_excludes_unrelated_webkit() {
        let ps = vec![
            ps_row(100, 1, 10_000, "Sat Dec 19 10:00:00 2026", "wrok-bot"),
            ps_row(101, 100, 20_000, "Sat Dec 19 10:00:01 2026", "postgres"),
            ps_row(102, 101, 5_000, "Sat Dec 19 10:00:02 2026", "pg-worker"),
            ps_row(
                200,
                1,
                15_000,
                "Sat Dec 19 10:00:03 2026",
                "com.apple.WebKit.WebContent",
            ),
            ps_row(
                201,
                1,
                8_000,
                "Sat Dec 19 10:00:03 2026",
                "com.apple.WebKit.Networking",
            ),
            ps_row(
                202,
                1,
                7_000,
                "Sat Dec 19 10:00:03 2026",
                "com.apple.WebKit.GPU",
            ),
            ps_row(
                300,
                1,
                99_000,
                "Sat Dec 19 09:00:00 2026",
                "com.apple.WebKit.WebContent",
            ),
        ];
        let lsapp = vec![
            LsAppEntry {
                pid: 100,
                display_name: "Wrok Bot".to_owned(),
                bundle_id: Some("com.acosmi.wrokbot".to_owned()),
            },
            // Duplicate PID already in ppid chain (101) must deduplicate and remain PpidChain.
            LsAppEntry {
                pid: 101,
                display_name: "Wrok Bot Web Content".to_owned(),
                bundle_id: Some("com.apple.WebKit.WebContent".to_owned()),
            },
            LsAppEntry {
                pid: 200,
                display_name: "“Wrok Bot”网页内容".to_owned(),
                bundle_id: Some("com.apple.WebKit.WebContent".to_owned()),
            },
            LsAppEntry {
                pid: 201,
                display_name: "Wrok Bot Networking".to_owned(),
                bundle_id: Some("com.apple.WebKit.Networking".to_owned()),
            },
            LsAppEntry {
                pid: 202,
                display_name: "Wrok Bot Graphics and Media".to_owned(),
                bundle_id: Some("com.apple.WebKit.GPU".to_owned()),
            },
            // Unrelated Safari WebKit helper must be excluded.
            LsAppEntry {
                pid: 300,
                display_name: "Safari Web Content".to_owned(),
                bundle_id: Some("com.apple.WebKit.WebContent".to_owned()),
            },
        ];

        let measured =
            collect_measured_processes(100, "Sat Dec 19 10:00:00 2026", "Wrok Bot", &ps, &lsapp)
                .unwrap();
        let pids: Vec<u32> = measured.iter().map(|(e, _)| e.pid).collect();
        assert_eq!(pids, vec![100, 101, 102, 200, 201, 202]);
        assert_eq!(
            measured.iter().find(|(e, _)| e.pid == 101).unwrap().1,
            ProcessOrigin::PpidChain
        );
        assert_eq!(
            measured.iter().find(|(e, _)| e.pid == 200).unwrap().1,
            ProcessOrigin::WebKitLaunchServices
        );
        let total_rss: u64 = measured.iter().map(|(e, _)| e.rss_kib).sum();
        assert_eq!(total_rss, 65_000);
    }

    #[test]
    fn rss_summary_computes_t0_medians_and_rejects_short_duration() {
        let t0 = 1_700_000_000_000_i64;
        let min = 60_000_i64;

        // Short run ending before t0+60m must report insufficient duration and null growth.
        let short = compute_rss_summary(t0, &[(t0 + 5 * min, 100), (t0 + 40 * min, 100)]);
        assert!(!short.duration_sufficient);
        assert_eq!(short.rss_growth_ratio, None);

        // Full run: warmup spike ignored, baseline [t0+30m, t0+60m] median = 100, final median = 105 -> +5%.
        let full = compute_rss_summary(
            t0,
            &[
                (t0 + 5 * min, 999),  // warmup (excluded)
                (t0 + 30 * min, 90),  // baseline
                (t0 + 45 * min, 100), // baseline
                (t0 + 55 * min, 110), // baseline -> median = 100
                (t0 + 120 * min, 104),
                (t0 + 135 * min, 106), // final [105m..135m] -> median = 105
            ],
        );
        assert!(full.duration_sufficient);
        assert_eq!(full.warmup_sample_count, 1);
        assert_eq!(full.baseline_sample_count, 3);
        assert_eq!(full.final_sample_count, 2);
        assert_eq!(full.baseline_median_rss_kib, Some(100.0));
        assert_eq!(full.final_median_rss_kib, Some(105.0));
        assert!((full.rss_growth_ratio.unwrap() - 0.05).abs() < 1e-9);
    }

    #[test]
    fn run_soak_passes_clean_run_and_writes_exact_jsonl_without_private_paths() {
        let root = temp_dir("clean");
        let t0 = 1_700_000_000_000_i64;
        let min = 60_000_i64;
        let args = base_args(&root, t0);
        fs::create_dir_all(args.engine_dir.join("locks")).unwrap();
        fs::write(args.engine_dir.join("locks/profile-1.lock"), b"").unwrap();

        let make_tick = |offset_min: i64, main_rss: u64, wk_rss: u64| FakeTick {
            wall_unix_ms: t0 + offset_min * min,
            monotonic_ms: (offset_min * min) as u64,
            ps: vec![
                ps_row(100, 1, main_rss, "Sat Dec 19 10:00:00 2026", "wrok-bot"),
                ps_row(101, 100, 10_000, "Sat Dec 19 10:00:01 2026", "postgres"),
                ps_row(
                    200,
                    1,
                    wk_rss,
                    "Sat Dec 19 10:00:02 2026",
                    "com.apple.WebKit.WebContent",
                ),
            ],
            lsapp: vec![LsAppEntry {
                pid: 200,
                display_name: "Wrok Bot Web Content".to_owned(),
                bundle_id: Some("com.apple.WebKit.WebContent".to_owned()),
            }],
            sockets: BTreeMap::from([(
                100,
                ProcessSockets {
                    tcp_listen_ports: BTreeSet::from([45123]),
                    unix_socket_paths: BTreeSet::from(["/tmp/wrokbot/screen.sock".to_owned()]),
                },
            )]),
        };

        let mut probe = FakeProbe {
            display_name: "Wrok Bot".to_owned(),
            ticks: VecDeque::from([
                make_tick(5, 50_000, 50_000),   // warmup
                make_tick(35, 40_000, 50_000),  // baseline total = 100_000
                make_tick(50, 40_000, 50_000),  // baseline total = 100_000
                make_tick(120, 45_000, 50_000), // final total = 105_000 (+5% <= 10%)
                make_tick(135, 45_000, 50_000),
            ]),
            post_exit_ps: Vec::new(),
            post_exit_sockets: SystemSockets::default(),
            use_real_locks: true,
            fake_locks: Vec::new(),
            last_wall_ms: t0,
            last_monotonic_ms: 0,
            sleeps: Vec::new(),
        };

        let verdict = run_soak_with_probe(&args, &mut probe, MAX_OUTPUT_BYTES).unwrap();
        assert!(verdict.passed);
        assert_eq!(verdict.sample_count, 5);
        assert!(verdict.orphan_processes.is_empty());
        assert!(verdict.orphan_sockets.is_empty());
        assert!(verdict.orphan_profile_locks.is_empty());
        assert_eq!(
            probe.sleeps.last().copied(),
            Some(Duration::from_secs(POST_EXIT_WAIT_SECS))
        );

        let content = fs::read_to_string(&args.out_path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 7); // 1 header + 5 samples + 1 verdict
        let header: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(header["kind"], "header");
        assert_eq!(header["productDisplayName"], "Wrok Bot");
        assert_eq!(header["artifactDigest"], TEST_DIGEST);
        assert_eq!(header["scopes"], 4);
        assert_eq!(header["t0UnixMs"], t0);
        assert_eq!(header["intervalSecs"], 60);
        assert_eq!(header["method"], SOAK_METHOD);
        assert!(!lines[0].contains(args.app_data_root.to_str().unwrap()));
        assert!(!lines[0].contains(args.engine_dir.to_str().unwrap()));
        let last: serde_json::Value = serde_json::from_str(lines[6]).unwrap();
        assert_eq!(last["kind"], "verdict");
        assert_eq!(last["passed"], true);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn runtime_reread_and_post_exit_catch_all_three_orphan_classes_with_real_file_lock() {
        let root = temp_dir("orphans");
        let t0 = 1_700_000_000_000_i64;
        let min = 60_000_i64;
        let args = base_args(&root, t0);
        let locks_dir = args.engine_dir.join("locks");
        fs::create_dir_all(&locks_dir).unwrap();
        let lock_path = locks_dir.join("scope-1.lock");
        let held_lock_file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();
        held_lock_file.try_lock().unwrap();

        let mut probe = FakeProbe {
            display_name: "Wrok Bot".to_owned(),
            ticks: VecDeque::from([
                FakeTick {
                    wall_unix_ms: t0 + 35 * min,
                    monotonic_ms: 1_000,
                    ps: vec![
                        ps_row(100, 1, 40_000, "Sat Dec 19 10:00:00 2026", "wrok-bot"),
                        ps_row(101, 100, 10_000, "Sat Dec 19 10:00:01 2026", "helper-child"),
                        ps_row(
                            200,
                            1,
                            20_000,
                            "Sat Dec 19 10:00:02 2026",
                            "com.apple.WebKit.WebContent",
                        ),
                    ],
                    lsapp: vec![LsAppEntry {
                        pid: 200,
                        display_name: "Wrok Bot Web Content".to_owned(),
                        bundle_id: Some("com.apple.WebKit.WebContent".to_owned()),
                    }],
                    sockets: BTreeMap::from([(
                        101,
                        ProcessSockets {
                            tcp_listen_ports: BTreeSet::from([54321]),
                            unix_socket_paths: BTreeSet::from(["/tmp/wrokbot/pg.sock".to_owned()]),
                        },
                    )]),
                },
                // Sample 2: pid 101 reparented to ppid=1 while running -> runtime orphan!
                // Meanwhile pid 200 (WebKit) also has ppid=1 at runtime -> NOT runtime orphan!
                FakeTick {
                    wall_unix_ms: t0 + 90 * min,
                    monotonic_ms: 2_000,
                    ps: vec![
                        ps_row(100, 1, 40_000, "Sat Dec 19 10:00:00 2026", "wrok-bot"),
                        ps_row(101, 1, 10_000, "Sat Dec 19 10:00:01 2026", "helper-child"),
                        ps_row(
                            200,
                            1,
                            20_000,
                            "Sat Dec 19 10:00:02 2026",
                            "com.apple.WebKit.WebContent",
                        ),
                    ],
                    lsapp: vec![LsAppEntry {
                        pid: 200,
                        display_name: "Wrok Bot Web Content".to_owned(),
                        bundle_id: Some("com.apple.WebKit.WebContent".to_owned()),
                    }],
                    sockets: BTreeMap::new(),
                },
            ]),
            // 10s after exit: pid 200 (WebKit) is STILL alive, TCP port 54321 & UDS still held!
            post_exit_ps: vec![ps_row(
                200,
                1,
                20_000,
                "Sat Dec 19 10:00:02 2026",
                "com.apple.WebKit.WebContent",
            )],
            post_exit_sockets: SystemSockets {
                tcp_listen_ports: BTreeSet::from([54321]),
                unix_socket_paths: BTreeSet::from(["/tmp/wrokbot/pg.sock".to_owned()]),
            },
            use_real_locks: true,
            fake_locks: Vec::new(),
            last_wall_ms: t0,
            last_monotonic_ms: 0,
            sleeps: Vec::new(),
        };

        let verdict = run_soak_with_probe(&args, &mut probe, MAX_OUTPUT_BYTES).unwrap();
        assert!(!verdict.passed);

        // Verify sample 2 logged ONLY pid 101 as runtime orphan (NOT WebKit pid 200).
        let lines: Vec<String> = fs::read_to_string(&args.out_path)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        let sample2: serde_json::Value = serde_json::from_str(&lines[2]).unwrap();
        let runtime_orphans = sample2["runtimeOrphanProcesses"].as_array().unwrap();
        assert_eq!(runtime_orphans.len(), 1);
        assert_eq!(runtime_orphans[0]["pid"], 101);

        // Post-exit verdict catches BOTH pid 101 (runtime ppid=1) AND pid 200 (WebKit alive 10s after exit).
        assert_eq!(verdict.orphan_processes.len(), 2);
        assert!(verdict.orphan_processes.iter().any(|p| p.pid == 101));
        assert!(verdict.orphan_processes.iter().any(|p| p.pid == 200));
        // Both TCP listen port and Unix socket caught.
        assert_eq!(verdict.orphan_sockets.len(), 2);
        // Real held flock on scope-1.lock caught via File::try_lock().
        assert_eq!(verdict.orphan_profile_locks.len(), 1);
        assert_eq!(verdict.orphan_profile_locks[0].file_name, "scope-1.lock");

        drop(held_lock_file);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn hard_limits_fail_with_error_on_257_processes_and_output_budget_overflow() {
        let root = temp_dir("limits");
        let t0 = 1_700_000_000_000_i64;
        let args = base_args(&root, t0);

        // 1. 257 measured processes (1 main + 256 children) -> immediate error.
        let mut ps_257 = vec![ps_row(100, 1, 1000, "Sat Dec 19 10:00:00 2026", "wrok-bot")];
        for child in 101..(101 + MAX_MEASURED_PROCESSES as u32) {
            ps_257.push(ps_row(child, 100, 100, "Sat Dec 19 10:00:01 2026", "child"));
        }
        assert_eq!(ps_257.len(), MAX_MEASURED_PROCESSES + 1);
        let mut probe_257 = FakeProbe {
            display_name: "Wrok Bot".to_owned(),
            ticks: VecDeque::from([FakeTick {
                wall_unix_ms: t0,
                monotonic_ms: 0,
                ps: ps_257,
                lsapp: Vec::new(),
                sockets: BTreeMap::new(),
            }]),
            post_exit_ps: Vec::new(),
            post_exit_sockets: SystemSockets::default(),
            use_real_locks: false,
            fake_locks: Vec::new(),
            last_wall_ms: t0,
            last_monotonic_ms: 0,
            sleeps: Vec::new(),
        };
        let err = run_soak_with_probe(&args, &mut probe_257, MAX_OUTPUT_BYTES).unwrap_err();
        assert!(err.to_string().contains("soak_process_limit_exceeded"));

        // 2. Output file budget overflow -> fails cleanly without exceeding budget on disk.
        let mut args_small = base_args(&root, t0);
        args_small.out_path = root.join("tiny-cap.jsonl");
        let mut probe_small = FakeProbe {
            display_name: "Wrok Bot".to_owned(),
            ticks: VecDeque::from([FakeTick {
                wall_unix_ms: t0,
                monotonic_ms: 0,
                ps: vec![ps_row(100, 1, 1000, "Sat Dec 19 10:00:00 2026", "wrok-bot")],
                lsapp: Vec::new(),
                sockets: BTreeMap::new(),
            }]),
            post_exit_ps: Vec::new(),
            post_exit_sockets: SystemSockets::default(),
            use_real_locks: false,
            fake_locks: Vec::new(),
            last_wall_ms: t0,
            last_monotonic_ms: 0,
            sleeps: Vec::new(),
        };
        // Header alone exceeds 100 bytes; BoundedJsonlWriter fails before writing over budget.
        let err = run_soak_with_probe(&args_small, &mut probe_small, 100).unwrap_err();
        assert!(err.to_string().contains("soak_output_limit_exceeded"));
        assert!(fs::metadata(&args_small.out_path).unwrap().len() <= 100);
        assert_eq!(MAX_OUTPUT_BYTES, 64 * 1024 * 1024);

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn probe_profile_locks_flags_symlink_without_following_and_accepts_absent_locks_dir() {
        let root = temp_dir("locks-edge");
        let empty_engine = root.join("engine-no-locks");
        fs::create_dir_all(&empty_engine).unwrap();
        assert!(
            probe_profile_locks_on_disk(&empty_engine)
                .unwrap()
                .is_empty()
        );

        let engine = root.join("engine-symlink");
        let locks = engine.join("locks");
        fs::create_dir_all(&locks).unwrap();
        let outside = root.join("outside.txt");
        fs::write(&outside, b"do-not-follow").unwrap();
        std::os::unix::fs::symlink(&outside, locks.join("bad.lock")).unwrap();
        let orphans = probe_profile_locks_on_disk(&engine).unwrap();
        assert_eq!(orphans.len(), 1);
        assert_eq!(orphans[0].file_name, "bad.lock");
        assert_eq!(orphans[0].reason, "not_regular_file");

        let _ = fs::remove_dir_all(&root);
    }
}
