//! DeepSeek Harness (`dsh`) ACP over stdio driver tests: version window + `gate_sha256` (T08),
//! gate materialization & load-failure boundary, happy/resume/error flows, permission relay (T04),
//! descendant process-group stop ladder (T05), and output/line/stall limits (T09).
use omb_hostdriver::{
    HostDriver, HostDriverConfig, HostKind, Limits, VersionWindow, WorkspaceRoots, profile,
};
use omb_store::{
    Decision, migrate,
    testkit::{
        Fixture, Session, deadline, decide, insert_event_for_run, insert_host_binding_for,
        insert_sender_in_for, set_terminal,
    },
};
use openmybot_application::{
    ProviderAdapter, ProviderEvent, ProviderExtensionKey, ProviderFailure, ProviderMessage,
    ProviderMessageRole, ProviderOutputKind, ProviderPortError, ProviderRequest, ProviderRoute,
    ProviderSession, ProviderUsage, StopOutcome,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use uuid::Uuid;

const FAKE_DSH: &str = env!("CARGO_BIN_EXE_fake-dsh-acp");

struct Env {
    fixture: Fixture,
    session: Session,
    store: Arc<tokio_postgres::Client>,
    store_driver: tokio::task::JoinHandle<Result<(), tokio_postgres::Error>>,
    home: PathBuf,
    workspace: PathBuf,
    host_dir: PathBuf,
    report: PathBuf,
}

impl Env {
    async fn new() -> Self {
        let mut fixture = Fixture::new().await;
        let mut session = fixture.connect().await;
        migrate(&mut session.client, deadline()).await.unwrap();
        let (client, store_driver) = fixture.open().await;
        let mut bytes = [0; 8];
        getrandom::fill(&mut bytes).unwrap();
        let suffix: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let home = std::env::temp_dir().join(format!("omb-dsh-{suffix}"));
        std::fs::create_dir_all(home.join("ws")).unwrap();
        std::fs::create_dir_all(home.join("data/hosts")).unwrap();
        let home = std::fs::canonicalize(home).unwrap();
        Self {
            fixture,
            session,
            store: Arc::new(client),
            store_driver,
            workspace: home.join("ws"),
            host_dir: home.join("data/hosts/dsh"),
            report: home.join("report.jsonl"),
            home,
        }
    }

    fn client(&self) -> &tokio_postgres::Client {
        &self.session.client
    }

    async fn stop(self) {
        self.store_driver.abort();
        let _ = self.store_driver.await;
        self.session.close().await;
        self.fixture.stop().await;
        std::fs::remove_dir_all(&self.home).unwrap();
    }

    fn window_full(
        &self,
        accepted_version: &str,
        probed_version: &str,
        gate_sha256: &str,
        scenario: &str,
        extra_args: &[&str],
        extra: &[(&str, &str)],
    ) -> VersionWindow {
        let mut env = BTreeMap::from([
            ("FAKE_DSH_SCENARIO".to_owned(), scenario.to_owned()),
            ("FAKE_DSH_VERSION".to_owned(), probed_version.to_owned()),
            (
                "FAKE_DSH_REPORT".to_owned(),
                self.report.to_str().unwrap().to_owned(),
            ),
        ]);
        env.extend(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        VersionWindow::for_host(
            HostKind::Dsh,
            &json!({"accepted": [{
                "version": accepted_version,
                "extra_args": extra_args,
                "extra_env": env,
                "gates": {"G1": "pass", "G2": "pass", "G3": "pass", "G4": "pass", "G5": "pass", "G6": "pass"},
                "verified_at": "2026-12-09T00:00:00Z",
                "engine_commit": "0123456789abcdef0123456789abcdef01234567",
                "record": "compat/dsh/0.2.2-rc.2.md",
                "gate_sha256": gate_sha256,
            }]})
            .to_string(),
        )
        .unwrap()
    }

    fn window(&self, scenario: &str, extra: &[(&str, &str)]) -> VersionWindow {
        let digest = profile(HostKind::Dsh).gate_sha256().unwrap();
        self.window_full("0.2.2-rc.2", "0.2.2-rc.2", &digest, scenario, &[], extra)
    }

    fn config_with_binary(
        &self,
        binary: Option<PathBuf>,
        window: VersionWindow,
        limits: Limits,
    ) -> HostDriverConfig {
        HostDriverConfig {
            kind: HostKind::Dsh,
            binary,
            home: self.home.clone(),
            host_dir: self.host_dir.clone(),
            roots: WorkspaceRoots::parse(&self.home, std::slice::from_ref(&self.workspace))
                .unwrap(),
            window,
            limits,
        }
    }

    fn driver(&self, window: VersionWindow, limits: Limits) -> HostDriver {
        HostDriver::new(
            self.config_with_binary(Some(PathBuf::from(FAKE_DSH)), window, limits),
            Arc::clone(&self.store),
        )
    }

    async fn host(&self) -> Uuid {
        insert_host_binding_for(
            self.client(),
            HostKind::Dsh,
            self.workspace.to_str().unwrap(),
        )
        .await
    }

    async fn sender(&self, channel: &str, thread: &str) -> Uuid {
        insert_sender_in_for(
            self.client(),
            HostKind::Dsh,
            channel,
            "1001",
            &format!("{channel}:42"),
            thread,
            self.workspace.to_str().unwrap(),
        )
        .await
    }

    async fn event(&self, binding: Uuid, run: &str, thread: &str) -> Uuid {
        insert_event_for_run(self.client(), binding, run, thread, "dispatched").await
    }

    async fn row(&self, run: &str) -> Value {
        self.client()
            .query_one(
                "SELECT row_to_json(h) FROM openmybot.host_driver_sessions h WHERE record_kind='session' AND run_id=$1",
                &[&run],
            )
            .await
            .unwrap()
            .get(0)
    }

    async fn permissions(&self, run: &str) -> Vec<Value> {
        self.client()
            .query(
                "SELECT row_to_json(h) FROM openmybot.host_driver_sessions h WHERE record_kind='permission' AND run_id=$1 ORDER BY requested_at,native_request_id",
                &[&run],
            )
            .await
            .unwrap()
            .iter()
            .map(|row| row.get(0))
            .collect()
    }

    async fn requested(&self, run: &str, count: usize) -> Vec<Value> {
        eventually(async || {
            let rows = self.permissions(run).await;
            (rows.len() >= count).then_some(rows)
        })
        .await
    }

    fn observed(&self) -> Vec<Value> {
        std::fs::read_to_string(&self.report)
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}

fn of(observations: &[Value], event: &str) -> Vec<Value> {
    observations
        .iter()
        .filter(|o| o["event"] == event)
        .cloned()
        .collect()
}

fn stdin(observations: &[Value]) -> Vec<Value> {
    of(observations, "stdin")
        .into_iter()
        .map(|o| o["frame"].clone())
        .collect()
}

async fn eventually<T>(mut probe: impl AsyncFnMut() -> Option<T>) -> T {
    let limit = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(value) = probe().await {
            return value;
        }
        assert!(tokio::time::Instant::now() < limit, "condition deadline");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn request(binding: Uuid) -> ProviderRequest {
    let user = |content: String| ProviderMessage {
        role: ProviderMessageRole::User,
        content,
        tool_call_id: None,
        tool_name: None,
        tool_calls: Vec::new(),
        reasoning_blocks: Vec::new(),
    };
    ProviderRequest {
        route: ProviderRoute::Extension(ProviderExtensionKey::new("dsh").unwrap()),
        messages: vec![
            user(format!("[omb-binding {binding}]\ntemplate")),
            user("material".into()),
        ],
        tools: Vec::new(),
        max_output_tokens: None,
        rate_card: None,
        cost_cap: None,
        thinking_effort: None,
    }
}

async fn start(
    driver: &HostDriver,
    binding: Uuid,
) -> Result<Box<dyn ProviderSession>, ProviderPortError> {
    driver.adapter().start(request(binding)).await
}

fn is_terminal(event: &ProviderEvent) -> bool {
    matches!(event, ProviderEvent::Completed | ProviderEvent::Failed(_))
}

async fn terminal(session: &mut Box<dyn ProviderSession>) -> Vec<ProviderEvent> {
    let mut events = Vec::new();
    loop {
        let event = tokio::time::timeout(Duration::from_secs(60), session.next_event())
            .await
            .expect("terminal deadline")
            .unwrap()
            .expect("stream ended before a terminal");
        let done = is_terminal(&event);
        events.push(event);
        if done {
            return events;
        }
    }
}

async fn started(session: &mut Box<dyn ProviderSession>) -> String {
    let event = tokio::time::timeout(Duration::from_secs(30), session.next_event())
        .await
        .expect("init deadline")
        .unwrap()
        .unwrap();
    match event {
        ProviderEvent::ResponseStarted { response_id } => response_id,
        other => panic!("expected ResponseStarted, got {other:?}"),
    }
}

fn quick() -> Limits {
    Limits {
        stop_grace: Duration::from_secs(2),
        term_grace: Duration::from_secs(1),
        kill_grace: Duration::from_secs(1),
        permission_poll: Duration::from_millis(50),
        ..Limits::default()
    }
}

fn pid_of(row: &Value) -> rustix::process::Pid {
    rustix::process::Pid::from_raw(row["pgid"].as_i64().unwrap() as i32).unwrap()
}

fn group_gone(pgid: rustix::process::Pid) -> bool {
    rustix::process::test_kill_process_group(pgid) == Err(rustix::io::Errno::SRCH)
}

fn process_gone(pid: i64) -> bool {
    rustix::process::test_kill_process(rustix::process::Pid::from_raw(pid as i32).unwrap())
        == Err(rustix::io::Errno::SRCH)
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn t08_empty_window_gate_sha_mismatch_and_prerelease_mismatch_reject_without_run_child() {
    let env = Env::new().await;
    let binding = env.host().await;

    // 1. Embedded empty window rejects.
    let e1 = env.event(binding, "t08-empty", "TH").await;
    let empty_driver = env.driver(VersionWindow::embedded(HostKind::Dsh), quick());
    assert_eq!(
        start(&empty_driver, binding).await.err(),
        Some(ProviderPortError::Unavailable)
    );
    let row = env.row("t08-empty").await;
    assert_eq!(row["host_kind"], "dsh");
    assert_eq!(row["end_reason"], "version_rejected");
    assert!(row["child_pid"].is_null());
    set_terminal(env.client(), e1, "failed").await;

    // 2. Matching version with mismatched gate_sha256 rejects as version_rejected.
    let _ = std::fs::remove_file(&env.report);
    let e2 = env.event(binding, "t08-gate-sha", "TH").await;
    let bad_gate = env.window_full(
        "0.2.2-rc.2",
        "0.2.2-rc.2",
        &"0".repeat(64),
        "happy",
        &[],
        &[],
    );
    let bad_gate_driver = env.driver(bad_gate, quick());
    assert_eq!(
        start(&bad_gate_driver, binding).await.err(),
        Some(ProviderPortError::Unavailable)
    );
    let row = env.row("t08-gate-sha").await;
    assert_eq!(row["end_reason"], "version_rejected");
    assert!(row["child_pid"].is_null());
    // Only `--version` probe ran; no ACP run child spawned.
    assert_eq!(of(&env.observed(), "start").len(), 1);
    assert_eq!(
        of(&env.observed(), "start")[0]["argv"][1],
        json!("--version")
    );
    set_terminal(env.client(), e2, "failed").await;

    // 3. Truncated version `0.2.2` does not accept `0.2.2-rc.2`.
    let _ = std::fs::remove_file(&env.report);
    let e3 = env.event(binding, "t08-prerelease", "TH").await;
    let digest = profile(HostKind::Dsh).gate_sha256().unwrap();
    let truncated = env.window_full("0.2.2", "0.2.2-rc.2", &digest, "happy", &[], &[]);
    let truncated_driver = env.driver(truncated, quick());
    assert_eq!(
        start(&truncated_driver, binding).await.err(),
        Some(ProviderPortError::Unavailable)
    );
    let row = env.row("t08-prerelease").await;
    assert_eq!(row["end_reason"], "version_rejected");
    assert!(row["child_pid"].is_null());
    assert_eq!(of(&env.observed(), "start").len(), 1);
    set_terminal(env.client(), e3, "failed").await;

    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; real dsh binary via OMB_REAL_DSH_BIN; serial"]
async fn t08_real_dsh_binary_empty_window_and_mismatched_gate_sha_reject() {
    let binary = PathBuf::from(
        std::env::var("OMB_REAL_DSH_BIN").expect("OMB_REAL_DSH_BIN must point to real dsh"),
    );
    let env = Env::new().await;
    let binding = env.host().await;

    // 1. Embedded empty window rejects the real binary.
    let e1 = env.event(binding, "real-empty", "TH").await;
    let empty_driver = HostDriver::new(
        env.config_with_binary(
            Some(binary.clone()),
            VersionWindow::embedded(HostKind::Dsh),
            quick(),
        ),
        Arc::clone(&env.store),
    );
    assert_eq!(
        start(&empty_driver, binding).await.err(),
        Some(ProviderPortError::Unavailable)
    );
    let row = env.row("real-empty").await;
    assert_eq!(row["host_kind"], "dsh");
    assert_eq!(row["end_reason"], "version_rejected");
    assert!(row["child_pid"].is_null());
    set_terminal(env.client(), e1, "failed").await;

    // 2. Real binary version with mismatched gate_sha256 rejects as version_rejected.
    let e2 = env.event(binding, "real-bad-gate", "TH").await;
    let bad_gate = VersionWindow::for_host(
        HostKind::Dsh,
        &json!({"accepted": [{
            "version": "0.2.2-rc.2",
            "extra_args": [],
            "extra_env": {},
            "gates": {"G1": "pass", "G2": "pass", "G3": "pass", "G4": "pass", "G5": "pass", "G6": "pass"},
            "verified_at": "2026-12-09T00:00:00Z",
            "engine_commit": "0123456789abcdef0123456789abcdef01234567",
            "record": "compat/dsh/0.2.2-rc.2.md",
            "gate_sha256": "f".repeat(64),
        }]})
        .to_string(),
    )
    .unwrap();
    let bad_driver = HostDriver::new(
        env.config_with_binary(Some(binary.clone()), bad_gate, quick()),
        Arc::clone(&env.store),
    );
    assert_eq!(
        start(&bad_driver, binding).await.err(),
        Some(ProviderPortError::Unavailable)
    );
    let row = env.row("real-bad-gate").await;
    assert_eq!(row["end_reason"], "version_rejected");
    assert!(row["child_pid"].is_null());
    set_terminal(env.client(), e2, "failed").await;

    // 3. Truncated `0.2.2` with valid gate_sha256 still rejects `0.2.2-rc.2`.
    let e3 = env.event(binding, "real-trunc", "TH").await;
    let digest = profile(HostKind::Dsh).gate_sha256().unwrap();
    let trunc_window = VersionWindow::for_host(
        HostKind::Dsh,
        &json!({"accepted": [{
            "version": "0.2.2",
            "extra_args": [],
            "extra_env": {},
            "gates": {"G1": "pass", "G2": "pass", "G3": "pass", "G4": "pass", "G5": "pass", "G6": "pass"},
            "verified_at": "2026-12-09T00:00:00Z",
            "engine_commit": "0123456789abcdef0123456789abcdef01234567",
            "record": "compat/dsh/0.2.2.md",
            "gate_sha256": digest,
        }]})
        .to_string(),
    )
    .unwrap();
    let trunc_driver = HostDriver::new(
        env.config_with_binary(Some(binary), trunc_window, quick()),
        Arc::clone(&env.store),
    );
    assert_eq!(
        start(&trunc_driver, binding).await.err(),
        Some(ProviderPortError::Unavailable)
    );
    assert_eq!(
        env.row("real-trunc").await["end_reason"],
        "version_rejected"
    );
    set_terminal(env.client(), e3, "failed").await;

    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn gate_materialization_argv_closed_env_and_forbidden_args() {
    let env = Env::new().await;
    let binding = env.host().await;

    // Pre-create tampered gate files to verify overwrite before every spawn.
    std::fs::create_dir_all(env.host_dir.join("gate")).unwrap();
    std::fs::set_permissions(
        env.host_dir.join("gate"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    std::fs::write(env.host_dir.join("gate/omb-gate.mjs"), b"tampered").unwrap();

    let e1 = env.event(binding, "dsh-happy-env", "TH").await;
    let driver = env.driver(env.window("happy", &[]), quick());
    let mut session = start(&driver, binding).await.unwrap();
    let events = terminal(&mut session).await;
    assert_eq!(events.last(), Some(&ProviderEvent::Completed));

    // Subdirs are all 0700 and gate files were overwritten to 0600 exact contents.
    for sub in ["tmp", "gate", "home", "agents"] {
        let mode = std::fs::symlink_metadata(env.host_dir.join(sub))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700, "subdir {sub}");
    }
    let patch_path = env.host_dir.join("gate/omb-gate.patch.yml");
    let mjs_path = env.host_dir.join("gate/omb-gate.mjs");
    assert_eq!(
        std::fs::read(&mjs_path).unwrap(),
        include_bytes!("../gates/dsh/omb-gate.mjs")
    );
    assert_eq!(
        std::fs::read(&patch_path).unwrap(),
        include_bytes!("../gates/dsh/omb-gate.patch.yml")
    );

    let starts = of(&env.observed(), "start");
    assert_eq!(starts.len(), 2);
    let run = &starts[1];
    assert_eq!(run["patch_mode"], 0o600);
    assert_eq!(run["gate_mode"], 0o600);
    assert_eq!(
        run["argv"],
        json!([
            FAKE_DSH,
            "--profile",
            "acp",
            "--patch",
            patch_path.to_str().unwrap()
        ])
    );
    assert_eq!(run["cwd"], env.workspace.to_str().unwrap());
    let fake_dir = Path::new(FAKE_DSH).parent().unwrap().to_str().unwrap();
    assert_eq!(
        run["env"],
        json!({
            "PATH": format!("/usr/bin:/bin:/usr/sbin:/sbin:{fake_dir}"),
            "HOME": env.host_dir.join("home").to_str().unwrap(),
            "LANG": "en_US.UTF-8",
            "TERM": "dumb",
            "TMPDIR": env.host_dir.join("tmp").to_str().unwrap(),
            "OPENBOT_HOST_DRIVER_CHILD": "1",
            "DSH_HOME": env.host_dir.join("home").to_str().unwrap(),
            "DSH_AGENTS_HOME": env.host_dir.join("agents").to_str().unwrap(),
            "DSH_TELEMETRY_DISABLED": "1",
            "FAKE_DSH_SCENARIO": "happy",
            "FAKE_DSH_VERSION": "0.2.2-rc.2",
            "FAKE_DSH_REPORT": env.report.to_str().unwrap(),
        })
    );
    set_terminal(env.client(), e1, "succeeded").await;

    // Forbidden extra_args fail spawn without starting a run child.
    let digest = profile(HostKind::Dsh).gate_sha256().unwrap();
    for (idx, bad) in ["--profile", "--patch", "web", "plugin"]
        .into_iter()
        .enumerate()
    {
        let _ = std::fs::remove_file(&env.report);
        let run_id = format!("dsh-forbid-{idx}");
        let ev = env.event(binding, &run_id, "TH").await;
        let window = env.window_full("0.2.2-rc.2", "0.2.2-rc.2", &digest, "happy", &[bad], &[]);
        let driver = env.driver(window, quick());
        assert_eq!(
            start(&driver, binding).await.err(),
            Some(ProviderPortError::Unavailable),
            "forbidden arg {bad}"
        );
        let row = env.row(&run_id).await;
        assert_eq!(row["end_reason"], "spawn_failed");
        assert!(row["child_pid"].is_null());
        assert_eq!(of(&env.observed(), "start").len(), 1);
        set_terminal(env.client(), ev, "failed").await;
    }

    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn gate_load_failure_and_init_errors_fail_start_directly_as_unavailable() {
    let env = Env::new().await;
    let binding = env.host().await;

    // 1. Child exits before initialize response (e.g. gate load failure).
    let e1 = env.event(binding, "gate-fail", "TH").await;
    let driver = env.driver(env.window("gate_load_fail", &[]), quick());
    assert_eq!(
        start(&driver, binding).await.err(),
        Some(ProviderPortError::Unavailable)
    );
    let row = env.row("gate-fail").await;
    assert_eq!(row["host_kind"], "dsh");
    assert_eq!(row["end_reason"], "spawn_failed");
    assert_eq!(row["exit_code"], 1);
    assert!(row["init_at"].is_null());
    assert!(row["native_session_id"].is_null());
    assert!(
        row["stderr_tail"]
            .as_str()
            .unwrap()
            .contains("omb-gate.mjs")
    );
    set_terminal(env.client(), e1, "failed").await;

    // 2. JSON-RPC error response to initialize also returns Err(Unavailable) + spawn_failed.
    let e2 = env.event(binding, "init-err", "TH").await;
    let driver = env.driver(env.window("init_error", &[]), quick());
    assert_eq!(
        start(&driver, binding).await.err(),
        Some(ProviderPortError::Unavailable)
    );
    assert_eq!(env.row("init-err").await["end_reason"], "spawn_failed");
    set_terminal(env.client(), e2, "failed").await;

    // 3. No initialize response within init_timeout returns Err(Unavailable) + init_timeout.
    let e3 = env.event(binding, "init-timeout", "TH").await;
    let limits = Limits {
        init_timeout: Duration::from_millis(200),
        stop_grace: Duration::from_millis(200),
        ..quick()
    };
    let driver = env.driver(env.window("no_init_response", &[]), limits);
    assert_eq!(
        start(&driver, binding).await.err(),
        Some(ProviderPortError::Unavailable)
    );
    assert_eq!(env.row("init-timeout").await["end_reason"], "init_timeout");
    set_terminal(env.client(), e3, "failed").await;

    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn happy_multi_message_unsupported_requests_and_error_endings() {
    let env = Env::new().await;
    let binding = env.host().await;

    // 1. Happy path: checks initialize, session/new, session/prompt, chunk accumulation, usage.
    let e1 = env.event(binding, "happy-1", "TH").await;
    let driver = env.driver(env.window("happy", &[]), quick());
    let mut session = start(&driver, binding).await.unwrap();
    let events = terminal(&mut session).await;
    assert_eq!(
        events,
        vec![
            ProviderEvent::ResponseStarted {
                response_id: "dsh-session-1".into(),
            },
            ProviderEvent::OutputItemAdded {
                index: 0,
                kind: ProviderOutputKind::Message,
            },
            ProviderEvent::TextDelta {
                index: 0,
                delta: "hello fro".into(),
            },
            ProviderEvent::TextDelta {
                index: 0,
                delta: "m fake dsh".into(),
            },
            ProviderEvent::Usage(ProviderUsage {
                input_tokens: 11,
                output_tokens: 7,
                total_tokens: 18,
                cached_input_tokens: None,
                cache_creation_input_tokens: None,
            }),
            ProviderEvent::Completed,
        ]
    );
    let row = env.row("happy-1").await;
    assert_eq!(row["end_reason"], "result_success");
    assert_eq!(row["result_summary"], "hello from fake dsh");
    assert_eq!(row["host_version"], "0.2.2-rc.2");
    assert_eq!(row["resumable"], true);
    let frames = stdin(&env.observed());
    assert_eq!(frames[0]["method"], "initialize");
    assert_eq!(frames[0]["params"]["clientCapabilities"], json!({}));
    assert_eq!(frames[1]["method"], "session/new");
    assert_eq!(frames[1]["params"]["mcpServers"], json!([]));
    assert_eq!(frames[2]["method"], "session/prompt");
    assert_eq!(
        frames[2]["params"]["prompt"],
        json!([{"type": "text", "text": "template\n\nmaterial"}])
    );
    set_terminal(env.client(), e1, "succeeded").await;

    // 2. Multiple messageIds split into distinct output item indices.
    let e2 = env.event(binding, "multi-msg", "T-multi").await;
    let driver = env.driver(env.window("multi_message", &[]), quick());
    let mut session = start(&driver, binding).await.unwrap();
    let events = terminal(&mut session).await;
    assert_eq!(
        events,
        vec![
            ProviderEvent::ResponseStarted {
                response_id: "dsh-session-1".into(),
            },
            ProviderEvent::OutputItemAdded {
                index: 0,
                kind: ProviderOutputKind::Message,
            },
            ProviderEvent::TextDelta {
                index: 0,
                delta: "first ".into(),
            },
            ProviderEvent::TextDelta {
                index: 0,
                delta: "part".into(),
            },
            ProviderEvent::OutputItemAdded {
                index: 1,
                kind: ProviderOutputKind::Message,
            },
            ProviderEvent::TextDelta {
                index: 1,
                delta: "second part".into(),
            },
            ProviderEvent::Usage(ProviderUsage {
                input_tokens: 11,
                output_tokens: 7,
                total_tokens: 18,
                cached_input_tokens: None,
                cache_creation_input_tokens: None,
            }),
            ProviderEvent::Completed,
        ]
    );
    set_terminal(env.client(), e2, "succeeded").await;

    // 3. Child non-permission JSON-RPC requests receive method_unsupported.
    let _ = std::fs::remove_file(&env.report);
    let e3 = env.event(binding, "unsupported-req", "T-unsup").await;
    let driver = env.driver(env.window("unsupported_requests", &[]), quick());
    let mut session = start(&driver, binding).await.unwrap();
    assert_eq!(
        terminal(&mut session).await.last(),
        Some(&ProviderEvent::Completed)
    );
    let frames = stdin(&env.observed());
    assert!(frames.iter().any(|f| {
        f["id"] == "fs-1"
            && f["error"]["code"] == -32601
            && f["error"]["message"] == "method_unsupported"
    }));
    assert!(frames.iter().any(|f| {
        f["id"] == "term-1"
            && f["error"]["code"] == -32601
            && f["error"]["message"] == "method_unsupported"
    }));
    set_terminal(env.client(), e3, "succeeded").await;

    // 4. Error endings: empty_turn -> protocol_error, prompt_error / max_tokens -> GenerationFailed.
    for (scenario, run_id, expected_reason, expected_failure) in [
        (
            "empty_turn",
            "end-empty",
            "protocol_error",
            ProviderFailure::InvalidResponse,
        ),
        (
            "prompt_error",
            "end-err",
            "result_error",
            ProviderFailure::GenerationFailed,
        ),
        (
            "prompt_max_tokens",
            "end-max",
            "result_error",
            ProviderFailure::GenerationFailed,
        ),
        (
            "non_json",
            "end-nonjson",
            "protocol_error",
            ProviderFailure::InvalidResponse,
        ),
    ] {
        let ev = env.event(binding, run_id, run_id).await;
        let driver = env.driver(env.window(scenario, &[]), quick());
        let mut session = start(&driver, binding).await.unwrap();
        let events = terminal(&mut session).await;
        assert_eq!(
            events.last(),
            Some(&ProviderEvent::Failed(expected_failure)),
            "{scenario}"
        );
        assert_eq!(env.row(run_id).await["end_reason"], expected_reason);
        set_terminal(env.client(), ev, "failed").await;
    }

    // 5. Spontaneous stopReason == "cancelled" ends in stop_requested without Completed/Failed.
    let ev = env.event(binding, "end-cancel", "T-cancel").await;
    let driver = env.driver(env.window("prompt_cancelled", &[]), quick());
    let mut session = start(&driver, binding).await.unwrap();
    let _ = started(&mut session).await;
    assert_eq!(session.next_event().await, Ok(None));
    let row = env.row("end-cancel").await;
    assert_eq!(row["end_reason"], "stop_requested");
    assert_eq!(row["stop_outcome"], "confirmed");
    set_terminal(env.client(), ev, "cancelled").await;

    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn acp_resume_uses_jsonrpc_session_resume_and_clears_resumable_on_failure() {
    let env = Env::new().await;
    let binding = env.sender("telegram", "TH").await;

    // Turn 1 establishes session `dsh-s1`.
    let e1 = env.event(binding, "res-1", "TH").await;
    let driver = env.driver(
        env.window("happy", &[("FAKE_DSH_SESSION", "dsh-s1")]),
        quick(),
    );
    let mut session = start(&driver, binding).await.unwrap();
    assert_eq!(
        terminal(&mut session).await.last(),
        Some(&ProviderEvent::Completed)
    );
    set_terminal(env.client(), e1, "succeeded").await;

    // Turn 2 resumes `dsh-s1` via JSON-RPC `session/resume` (no CLI `--resume` flag).
    let _ = std::fs::remove_file(&env.report);
    let e2 = env.event(binding, "res-2", "TH").await;
    let driver = env.driver(env.window("happy", &[]), quick());
    let mut session = start(&driver, binding).await.unwrap();
    let events = terminal(&mut session).await;
    assert_eq!(events.last(), Some(&ProviderEvent::Completed));
    assert_eq!(
        events[0],
        ProviderEvent::ResponseStarted {
            response_id: "dsh-s1".into(),
        }
    );
    let run_argv = &of(&env.observed(), "start")[1]["argv"];
    assert!(!run_argv.as_array().unwrap().iter().any(|a| a == "--resume"));
    let frames = stdin(&env.observed());
    assert_eq!(frames[1]["method"], "session/resume");
    assert_eq!(frames[1]["params"]["sessionId"], "dsh-s1");
    assert_eq!(env.row("res-2").await["resumed_from"], "dsh-s1");
    set_terminal(env.client(), e2, "succeeded").await;

    // Fresh sender thread: Turn 3 establishes `dsh-s-err`, Turn 4 fails `session/resume` ->
    // marks `resume_failed` and clears `resumable` on Turn 3, Turn 5 starts fresh with `session/new`.
    let fail_binding = env.sender("feishu", "TH-fail").await;
    let e3 = env.event(fail_binding, "res-3", "TH-fail").await;
    let driver = env.driver(
        env.window("happy", &[("FAKE_DSH_SESSION", "dsh-s-err")]),
        quick(),
    );
    let mut session = start(&driver, fail_binding).await.unwrap();
    assert_eq!(
        terminal(&mut session).await.last(),
        Some(&ProviderEvent::Completed)
    );
    assert_eq!(env.row("res-3").await["resumable"], true);
    set_terminal(env.client(), e3, "succeeded").await;

    let e4 = env.event(fail_binding, "res-4", "TH-fail").await;
    let driver = env.driver(env.window("resume_error", &[]), quick());
    let mut session = start(&driver, fail_binding).await.unwrap();
    let events = terminal(&mut session).await;
    assert_eq!(
        events.last(),
        Some(&ProviderEvent::Failed(ProviderFailure::GenerationFailed))
    );
    assert_eq!(env.row("res-4").await["end_reason"], "resume_failed");
    assert_eq!(env.row("res-4").await["resumed_from"], "dsh-s-err");
    assert_eq!(env.row("res-3").await["resumable"], false);
    set_terminal(env.client(), e4, "failed").await;

    let _ = std::fs::remove_file(&env.report);
    let e5 = env.event(fail_binding, "res-5", "TH-fail").await;
    let driver = env.driver(
        env.window("happy", &[("FAKE_DSH_SESSION", "dsh-s2")]),
        quick(),
    );
    let mut session = start(&driver, fail_binding).await.unwrap();
    assert_eq!(
        terminal(&mut session).await.last(),
        Some(&ProviderEvent::Completed)
    );
    let frames = stdin(&env.observed());
    assert_eq!(frames[1]["method"], "session/new");
    assert!(env.row("res-5").await["resumed_from"].is_null());
    set_terminal(env.client(), e5, "succeeded").await;

    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn t04_permissions_never_readonly_never_allow_always_and_require_tool_call() {
    let env = Env::new().await;
    let sender = env.sender("telegram", "T-perm").await;

    // 1. Even `Read` waits for owner because `dsh` readonly_tools is empty, and sender gets DeepSeek Harness notice.
    let e1 = env.event(sender, "perm-read", "T-perm").await;
    let driver = env.driver(
        env.window(
            "permission",
            &[
                ("FAKE_DSH_TOOL", "Read"),
                ("FAKE_DSH_INPUT", r#"{"file_path":"notes.txt"}"#),
            ],
        ),
        quick(),
    );
    let mut session = start(&driver, sender).await.unwrap();
    let _ = started(&mut session).await;
    let rows = env.requested("perm-read", 1).await;
    assert!(rows[0]["decision"].is_null());
    let perm_id = rows[0]["permission_id"].as_str().unwrap().to_owned();
    let delivery: Value = env
        .client()
        .query_one(
            "SELECT row_to_json(d) FROM openmybot.deliveries d WHERE idempotency_key=$1",
            &[&format!("perm:{perm_id}")],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(delivery["kind"], "permission_notice");
    assert!(
        delivery["body"]
            .as_str()
            .unwrap()
            .contains("DeepSeek Harness")
    );
    decide(env.client(), &perm_id, Decision::Deny).await;
    assert_eq!(
        terminal(&mut session).await.last(),
        Some(&ProviderEvent::Completed)
    );
    let frames = stdin(&env.observed());
    assert!(frames.iter().any(|f| {
        f["id"] == "perm-1"
            && f["result"]["outcome"] == json!({"outcome": "selected", "optionId": "reject-once"})
    }));
    set_terminal(env.client(), e1, "succeeded").await;

    // 2. Allow picks `allow-once` (NEVER `allow-always` even though it is first) and records artifact_paths.
    let _ = std::fs::remove_file(&env.report);
    let host = env.host().await;
    let e2 = env.event(host, "perm-allow", "T-allow").await;
    let driver = env.driver(
        env.window(
            "two_permissions",
            &[
                ("FAKE_DSH_TOOL", "Write"),
                (
                    "FAKE_DSH_INPUT",
                    r#"{"file_path":"a.txt","content":"alpha"}"#,
                ),
                (
                    "FAKE_DSH_INPUT2",
                    r#"{"file_path":"b.txt","content":"beta"}"#,
                ),
            ],
        ),
        quick(),
    );
    let mut session = start(&driver, host).await.unwrap();
    let _ = started(&mut session).await;
    let rows = env.requested("perm-allow", 2).await;
    for row in &rows {
        decide(
            env.client(),
            row["permission_id"].as_str().unwrap(),
            Decision::Allow,
        )
        .await;
    }
    assert_eq!(
        terminal(&mut session).await.last(),
        Some(&ProviderEvent::Completed)
    );
    assert_eq!(
        std::fs::read_to_string(env.workspace.join("a.txt")).unwrap(),
        "alpha"
    );
    assert_eq!(
        std::fs::read_to_string(env.workspace.join("b.txt")).unwrap(),
        "beta"
    );
    assert_eq!(
        env.row("perm-allow").await["artifact_paths"],
        json!(["a.txt", "b.txt"])
    );
    let frames = stdin(&env.observed());
    assert!(
        !frames
            .iter()
            .any(|f| f["result"]["outcome"]["optionId"] == "allow-always")
    );
    assert!(frames.iter().any(|f| {
        f["id"] == "perm-1"
            && f["result"]["outcome"] == json!({"outcome": "selected", "optionId": "allow-once"})
    }));
    set_terminal(env.client(), e2, "succeeded").await;

    // 3. When only `allow-always` is offered, Allow falls back to `cancelled` (never selects `allow-always`).
    let _ = std::fs::remove_file(&env.report);
    let e3 = env.event(host, "perm-only-always", "T-always").await;
    let driver = env.driver(
        env.window(
            "permission_only_allow_always",
            &[(
                "FAKE_DSH_INPUT",
                r#"{"file_path":"nope.txt","content":"x"}"#,
            )],
        ),
        quick(),
    );
    let mut session = start(&driver, host).await.unwrap();
    let _ = started(&mut session).await;
    let rows = env.requested("perm-only-always", 1).await;
    decide(
        env.client(),
        rows[0]["permission_id"].as_str().unwrap(),
        Decision::Allow,
    )
    .await;
    assert_eq!(
        terminal(&mut session).await.last(),
        Some(&ProviderEvent::Completed)
    );
    assert!(!env.workspace.join("nope.txt").exists());
    let frames = stdin(&env.observed());
    assert!(frames.iter().any(|f| {
        f["id"] == "perm-1" && f["result"]["outcome"] == json!({"outcome": "cancelled"})
    }));
    set_terminal(env.client(), e3, "succeeded").await;

    // 4. `session/request_permission` without preceding `tool_call` is protocol_error + InvalidResponse.
    let e4 = env.event(host, "perm-no-tc", "T-notc").await;
    let driver = env.driver(env.window("permission_without_tool_call", &[]), quick());
    let mut session = start(&driver, host).await.unwrap();
    let events = terminal(&mut session).await;
    assert_eq!(
        events.last(),
        Some(&ProviderEvent::Failed(ProviderFailure::InvalidResponse))
    );
    assert_eq!(env.row("perm-no-tc").await["end_reason"], "protocol_error");
    set_terminal(env.client(), e4, "failed").await;

    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn t05_acp_stop_ladder_permission_cancel_order_and_descendant_groups() {
    let env = Env::new().await;
    let binding = env.host().await;

    // 1. Pending permission is answered `cancelled` BEFORE `session/cancel` notification.
    let e1 = env.event(binding, "stop-perm", "T1").await;
    let driver = env.driver(
        env.window("permission", &[("FAKE_DSH_HOLD_MS", "500")]),
        quick(),
    );
    let mut session = start(&driver, binding).await.unwrap();
    let _ = started(&mut session).await;
    let _ = env.requested("stop-perm", 1).await;
    let outcome = session.request_stop().await.unwrap();
    assert!(matches!(outcome, StopOutcome::Confirmed { .. }));
    let perm = &env.permissions("stop-perm").await[0];
    assert_eq!(
        (perm["decision"].as_str(), perm["decided_via"].as_str()),
        (Some("deny"), Some("run_stopped"))
    );
    let frames = stdin(&env.observed());
    let cancelled_perm = frames
        .iter()
        .position(|f| {
            f["id"] == "perm-1" && f["result"]["outcome"] == json!({"outcome": "cancelled"})
        })
        .unwrap();
    let cancel_note = frames
        .iter()
        .position(|f| f["method"] == "session/cancel")
        .unwrap();
    assert!(cancelled_perm < cancel_note);
    set_terminal(env.client(), e1, "cancelled").await;

    // 2. Cooperative cancel, ignore_cancel, ignore_eof, ignore_term.
    for (scenario, run_id) in [
        ("cooperative", "stop-coop"),
        ("ignore_cancel", "stop-ign-cancel"),
        ("ignore_eof", "stop-ign-eof"),
        ("ignore_term", "stop-ign-term"),
    ] {
        let ev = env.event(binding, run_id, run_id).await;
        let limits = Limits {
            stop_grace: Duration::from_millis(250),
            term_grace: Duration::from_millis(300),
            kill_grace: Duration::from_secs(1),
            ..quick()
        };
        let driver = env.driver(env.window(scenario, &[]), limits);
        let mut session = start(&driver, binding).await.unwrap();
        let _ = started(&mut session).await;
        let outcome = session.request_stop().await.unwrap();
        assert!(
            matches!(outcome, StopOutcome::Confirmed { .. }),
            "{scenario}"
        );
        let row = env.row(run_id).await;
        assert_eq!(row["end_reason"], "stop_requested", "{scenario}");
        assert_eq!(row["stop_outcome"], "confirmed", "{scenario}");
        assert!(group_gone(pid_of(&row)), "{scenario}");
        set_terminal(env.client(), ev, "cancelled").await;
    }

    // 3. 10 rounds of detached setsid descendant killed -> Confirmed.
    let confirmed_limits = Limits {
        stop_grace: Duration::from_millis(200),
        term_grace: Duration::from_millis(300),
        kill_grace: Duration::from_secs(1),
        ..quick()
    };
    for round in 0..10 {
        let _ = std::fs::remove_file(&env.report);
        let run_id = format!("dsh-setsid-ok-{round}");
        let ev = env.event(binding, &run_id, "T-setsid").await;
        let driver = env.driver(env.window("setsid_ignore_term", &[]), confirmed_limits);
        let mut session = start(&driver, binding).await.unwrap();
        let _ = started(&mut session).await;
        let (desc_pid, desc_pgid) = eventually(async || {
            of(&env.observed(), "detached").first().map(|d| {
                (
                    d["pid"].as_i64().unwrap(),
                    rustix::process::Pid::from_raw(d["pgid"].as_i64().unwrap() as i32).unwrap(),
                )
            })
        })
        .await;
        let outcome = session.request_stop().await.unwrap();
        let row = env.row(&run_id).await;
        assert!(
            matches!(outcome, StopOutcome::Confirmed { .. }),
            "round {round}"
        );
        assert_eq!(row["stop_outcome"], "confirmed", "round {round}");
        assert!(group_gone(pid_of(&row)), "round {round}");
        assert!(group_gone(desc_pgid), "round {round}");
        assert!(process_gone(desc_pid), "round {round}");
        set_terminal(env.client(), ev, "cancelled").await;
    }

    // 4. 10 rounds of detached setsid descendant surviving zero kill_grace -> Unknown.
    let unknown_limits = Limits {
        stop_grace: Duration::from_millis(200),
        term_grace: Duration::from_millis(300),
        kill_grace: Duration::ZERO,
        ..quick()
    };
    for round in 0..10 {
        let _ = std::fs::remove_file(&env.report);
        let run_id = format!("dsh-setsid-unk-{round}");
        let ev = env.event(binding, &run_id, "T-setsid-u").await;
        let driver = env.driver(env.window("setsid_ignore_term", &[]), unknown_limits);
        let mut session = start(&driver, binding).await.unwrap();
        let _ = started(&mut session).await;
        let desc_pgid = eventually(async || {
            of(&env.observed(), "detached").first().map(|d| {
                rustix::process::Pid::from_raw(d["pgid"].as_i64().unwrap() as i32).unwrap()
            })
        })
        .await;
        let outcome = session.request_stop().await.unwrap();
        let row = env.row(&run_id).await;
        assert_eq!(outcome, StopOutcome::Unknown, "round {round}");
        assert_eq!(row["stop_outcome"], "unknown", "round {round}");
        let _ = rustix::process::kill_process_group(desc_pgid, rustix::process::Signal::KILL);
        eventually(async || group_gone(desc_pgid).then_some(())).await;
        set_terminal(env.client(), ev, "cancelled").await;
    }

    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn t09_acp_output_line_stderr_tail_and_stall_limits() {
    let env = Env::new().await;
    let binding = env.host().await;

    // 1. Exact output_max succeeds; +1 fails with output_limit.
    let cap = 2048u64;
    let e1 = env.event(binding, "lim-exact", "T1").await;
    let driver = env.driver(
        env.window("exact", &[("FAKE_DSH_BYTES", &cap.to_string())]),
        Limits {
            output_max: cap,
            ..quick()
        },
    );
    let mut session = start(&driver, binding).await.unwrap();
    assert_eq!(
        terminal(&mut session).await.last(),
        Some(&ProviderEvent::Completed)
    );
    assert_eq!(env.row("lim-exact").await["output_bytes"], cap as i64);
    set_terminal(env.client(), e1, "succeeded").await;

    let e2 = env.event(binding, "lim-flood", "T2").await;
    let driver = env.driver(
        env.window("flood", &[("FAKE_DSH_BYTES", "4096")]),
        Limits {
            output_max: cap,
            ..quick()
        },
    );
    let mut session = start(&driver, binding).await.unwrap();
    assert_eq!(
        terminal(&mut session).await.last(),
        Some(&ProviderEvent::Failed(ProviderFailure::InvalidResponse))
    );
    assert_eq!(env.row("lim-flood").await["end_reason"], "output_limit");
    set_terminal(env.client(), e2, "failed").await;

    // 2. Line limit exceeded -> line_limit.
    let e3 = env.event(binding, "lim-line", "T3").await;
    let driver = env.driver(
        env.window("long_line", &[("FAKE_DSH_BYTES", "512")]),
        Limits {
            line_max: 256,
            ..quick()
        },
    );
    let mut session = start(&driver, binding).await.unwrap();
    assert_eq!(
        terminal(&mut session).await.last(),
        Some(&ProviderEvent::Failed(ProviderFailure::InvalidResponse))
    );
    assert_eq!(env.row("lim-line").await["end_reason"], "line_limit");
    set_terminal(env.client(), e3, "failed").await;

    // 3. Stderr tail is capped to last 2048 bytes.
    let e4 = env.event(binding, "lim-stderr", "T4").await;
    let driver = env.driver(env.window("stderr", &[("FAKE_DSH_BYTES", "4096")]), quick());
    let mut session = start(&driver, binding).await.unwrap();
    assert_eq!(
        terminal(&mut session).await.last(),
        Some(&ProviderEvent::Completed)
    );
    let tail = env.row("lim-stderr").await["stderr_tail"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(tail.len(), 2048);
    set_terminal(env.client(), e4, "succeeded").await;

    // 4. Stalled silence -> stalled + StreamStalled.
    let e5 = env.event(binding, "lim-stall", "T5").await;
    let driver = env.driver(
        env.window("silence", &[]),
        Limits {
            stall: Duration::from_millis(200),
            stop_grace: Duration::from_millis(200),
            ..quick()
        },
    );
    let mut session = start(&driver, binding).await.unwrap();
    assert_eq!(
        terminal(&mut session).await.last(),
        Some(&ProviderEvent::Failed(ProviderFailure::StreamStalled))
    );
    assert_eq!(env.row("lim-stall").await["end_reason"], "stalled");
    set_terminal(env.client(), e5, "failed").await;

    env.stop().await;
}
