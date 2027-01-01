//! Google Antigravity (`agy`) ACP over stdio driver tests: version window (T08), real `agy`
//! binary empty-window rejection without touching real `$HOME/.gemini`, pre-spawn workspace
//! hook/plugin refusal and isolated `HOME` strict `settings.json`/`hooks.json` atomic overwrite
//! (D08), ACP happy/resume/error/permission-relay flows (including inline/updated `params.toolCall`),
//! and descendant process-group stop ladder.
use omb_hostdriver::{
    HostDriver, HostDriverConfig, HostKind, Limits, VersionWindow, WorkspaceRoots,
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
    ProviderSession, StopOutcome,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap, os::unix::fs::PermissionsExt, path::PathBuf, sync::Arc, time::Duration,
};
use uuid::Uuid;

const FAKE_ACP: &str = env!("CARGO_BIN_EXE_fake-dsh-acp");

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
        let home = std::env::temp_dir().join(format!("omb-agy-{suffix}"));
        std::fs::create_dir_all(home.join("ws")).unwrap();
        std::fs::create_dir_all(home.join("data/hosts")).unwrap();
        let home = std::fs::canonicalize(home).unwrap();
        Self {
            fixture,
            session,
            store: Arc::new(client),
            store_driver,
            workspace: home.join("ws"),
            host_dir: home.join("data/hosts/agy"),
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
            HostKind::Agy,
            &json!({"accepted": [{
                "version": accepted_version,
                "extra_args": extra_args,
                "extra_env": env,
                "gates": {"G1": "pass", "G2": "pass", "G3": "pass", "G4": "pass", "G5": "pass", "G6": "pass"},
                "verified_at": "2026-12-10T00:00:00Z",
                "engine_commit": "0123456789abcdef0123456789abcdef01234567",
                "record": "compat/agy/1.5.28.md",
            }]})
            .to_string(),
        )
        .unwrap()
    }

    fn window(&self, scenario: &str, extra: &[(&str, &str)]) -> VersionWindow {
        self.window_full("1.5.28", "1.5.28", scenario, &[], extra)
    }

    fn config_with_binary(
        &self,
        binary: Option<PathBuf>,
        window: VersionWindow,
        limits: Limits,
    ) -> HostDriverConfig {
        HostDriverConfig {
            kind: HostKind::Agy,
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
            self.config_with_binary(Some(PathBuf::from(FAKE_ACP)), window, limits),
            Arc::clone(&self.store),
        )
    }

    async fn host(&self) -> Uuid {
        insert_host_binding_for(
            self.client(),
            HostKind::Agy,
            self.workspace.to_str().unwrap(),
        )
        .await
    }

    async fn sender(&self, channel: &str, thread: &str) -> Uuid {
        insert_sender_in_for(
            self.client(),
            HostKind::Agy,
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
                "SELECT row_to_json(h) FROM openmybot.host_driver_sessions h WHERE record_kind='permission' AND run_id=$1 ORDER BY requested_at",
                &[&run],
            )
            .await
            .unwrap()
            .iter()
            .map(|row| row.get(0))
            .collect()
    }

    async fn deliveries(&self) -> Vec<Value> {
        self.client()
            .query(
                "SELECT row_to_json(d) FROM openmybot.deliveries d ORDER BY created_at",
                &[],
            )
            .await
            .unwrap()
            .iter()
            .map(|row| row.get(0))
            .collect()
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
        route: ProviderRoute::Extension(ProviderExtensionKey::new("agy").unwrap()),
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
async fn t08_agy_empty_window_and_version_mismatch_reject_without_run_child() {
    let env = Env::new().await;
    let binding = env.host().await;

    // 1. Embedded empty window rejects before any ACP run child starts.
    let e1 = env.event(binding, "agy-t08-empty", "TH").await;
    let empty_driver = env.driver(VersionWindow::embedded(HostKind::Agy), quick());
    assert_eq!(
        start(&empty_driver, binding).await.err(),
        Some(ProviderPortError::Unavailable)
    );
    let row = env.row("agy-t08-empty").await;
    assert_eq!(row["host_kind"], "agy");
    assert_eq!(row["end_reason"], "version_rejected");
    assert!(row["child_pid"].is_null());
    set_terminal(env.client(), e1, "failed").await;

    // 2. Non-matching version runs only `--version` and rejects with version_rejected.
    let _ = std::fs::remove_file(&env.report);
    let e2 = env.event(binding, "agy-t08-mismatch", "TH").await;
    let mismatch = env.window_full("1.5.27", "1.5.28", "happy", &[], &[]);
    let driver = env.driver(mismatch, quick());
    assert_eq!(
        start(&driver, binding).await.err(),
        Some(ProviderPortError::Unavailable)
    );
    let row = env.row("agy-t08-mismatch").await;
    assert_eq!(row["host_kind"], "agy");
    assert_eq!(row["end_reason"], "version_rejected");
    assert!(row["child_pid"].is_null());
    let starts = of(&env.observed(), "start");
    assert_eq!(starts.len(), 1);
    assert_eq!(starts[0]["argv"][1], json!("--version"));
    assert_eq!(
        starts[0]["env"]["HOME"],
        json!(env.host_dir.join("home").to_str().unwrap())
    );
    set_terminal(env.client(), e2, "failed").await;

    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; real agy binary via OMB_REAL_AGY_BIN; serial"]
async fn t08_real_agy_binary_empty_window_rejects_without_touching_real_home() {
    let binary = PathBuf::from(
        std::env::var("OMB_REAL_AGY_BIN").expect("OMB_REAL_AGY_BIN must point to real agy"),
    );
    assert!(binary.is_absolute(), "OMB_REAL_AGY_BIN must be absolute");
    let env = Env::new().await;
    let binding = env.host().await;

    // 1. Embedded empty window rejects real `agy` with version_rejected and no run child.
    let e1 = env.event(binding, "real-agy-empty", "TH").await;
    let driver = HostDriver::new(
        env.config_with_binary(
            Some(binary.clone()),
            VersionWindow::embedded(HostKind::Agy),
            quick(),
        ),
        Arc::clone(&env.store),
    );
    assert_eq!(
        start(&driver, binding).await.err(),
        Some(ProviderPortError::Unavailable)
    );
    let row = env.row("real-agy-empty").await;
    assert_eq!(row["host_kind"], "agy");
    assert_eq!(row["end_reason"], "version_rejected");
    assert!(row["child_pid"].is_null());
    // Neither the owner home nor the isolated agy home received any session config from `--version`.
    assert!(!env.home.join(".gemini").exists());
    set_terminal(env.client(), e1, "failed").await;

    // 2. Non-matching window entry runs real `agy --version` and rejects with version_rejected.
    let e2 = env.event(binding, "real-agy-mismatch", "TH").await;
    let bogus = VersionWindow::for_host(
        HostKind::Agy,
        &json!({"accepted": [{
            "version": "0.0.0",
            "extra_args": [],
            "extra_env": {},
            "gates": {"G1": "pass", "G2": "pass", "G3": "pass", "G4": "pass", "G5": "pass", "G6": "pass"},
            "verified_at": "2026-12-10T00:00:00Z",
            "engine_commit": "0123456789abcdef0123456789abcdef01234567",
            "record": "compat/agy/0.0.0.md",
        }]})
        .to_string(),
    )
    .unwrap();
    let driver = HostDriver::new(
        env.config_with_binary(Some(binary), bogus, quick()),
        Arc::clone(&env.store),
    );
    assert_eq!(
        start(&driver, binding).await.err(),
        Some(ProviderPortError::Unavailable)
    );
    let row = env.row("real-agy-mismatch").await;
    assert_eq!(row["host_kind"], "agy");
    assert_eq!(row["end_reason"], "version_rejected");
    assert!(row["child_pid"].is_null());
    assert!(!env.home.join(".gemini").exists());
    set_terminal(env.client(), e2, "failed").await;

    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn agy_prespawn_rejects_workspace_hooks_plugins_and_recovers_normalized_settings_and_hooks() {
    let env = Env::new().await;
    let binding = env.host().await;

    // 1. Every forbidden workspace hook/plugin path causes spawn_failed before ACP child starts.
    for (idx, rel) in [
        ".agents/hooks.json",
        ".agent/hooks.json",
        "_agents/hooks.json",
        "_agent/hooks.json",
        ".agents/plugins",
        ".agent/plugins",
        "_agents/plugins",
        "_agent/plugins",
    ]
    .into_iter()
    .enumerate()
    {
        let _ = std::fs::remove_file(&env.report);
        let path = env.workspace.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        if rel.ends_with(".json") {
            std::fs::write(&path, b"{}").unwrap();
        } else {
            std::fs::create_dir_all(&path).unwrap();
        }
        let run_id = format!("agy-ws-forbid-{idx}");
        let ev = env.event(binding, &run_id, "TH").await;
        let driver = env.driver(env.window("happy", &[]), quick());
        assert_eq!(
            start(&driver, binding).await.err(),
            Some(ProviderPortError::Unavailable),
            "{rel}"
        );
        let row = env.row(&run_id).await;
        assert_eq!(row["host_kind"], "agy", "{rel}");
        assert_eq!(row["end_reason"], "spawn_failed", "{rel}");
        assert!(row["child_pid"].is_null(), "{rel}");
        let starts = of(&env.observed(), "start");
        assert_eq!(starts.len(), 1, "{rel}: only --version should run");
        assert_eq!(starts[0]["argv"][1], json!("--version"));
        set_terminal(env.client(), ev, "failed").await;
        if path.is_dir() {
            std::fs::remove_dir_all(&path).unwrap();
        } else {
            std::fs::remove_file(&path).unwrap();
        }
    }

    // 2. First run mutates settings.json + hooks.json (simulating agy normalization); second run
    // observes both atomically overwritten back to strict 0600 bytes before spawning.
    let _ = std::fs::remove_file(&env.report);
    let e1 = env.event(binding, "agy-norm-1", "TH").await;
    let driver = env.driver(env.window("normalize_settings", &[]), quick());
    let mut session = start(&driver, binding).await.unwrap();
    assert_eq!(
        terminal(&mut session).await.last(),
        Some(&ProviderEvent::Completed)
    );
    let starts = of(&env.observed(), "start");
    assert_eq!(starts.len(), 2);
    assert_eq!(
        starts[1]["argv"],
        json!([FAKE_ACP, "acp", "--stdio", "--disable-telemetry"])
    );
    assert_eq!(
        starts[1]["env"]["HOME"],
        json!(env.host_dir.join("home").to_str().unwrap())
    );
    assert_eq!(
        starts[0]["env"]["HOME"], starts[1]["env"]["HOME"],
        "the version probe also uses the isolated home"
    );
    let mode = std::fs::symlink_metadata(env.host_dir.join("home"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, 0o700);
    assert_eq!(starts[1]["agy_settings_mode"], json!(0o600));
    let settings = starts[1]["agy_settings_body"].as_str().unwrap();
    let parsed: Value = serde_json::from_str(settings).unwrap();
    let mut deny = Vec::new();
    for path in [
        env.home.join("data"),
        env.home.join(".ssh"),
        env.home.join(".aws"),
        env.home.join(".gnupg"),
        env.home.join("Library/Keychains"),
    ] {
        deny.push(format!("read_file({}/**)", path.display()));
        deny.push(format!("write_file({}/**)", path.display()));
    }
    assert_eq!(
        parsed,
        json!({
            "toolPermission": "strict",
            "enableTerminalSandbox": false,
            "allowNonWorkspaceAccess": false,
            "permissions": {
                "ask": ["read_file(*)", "write_file(*)", "command(*)", "read_url(*)", "execute_url(*)", "mcp(*)"],
                "deny": deny,
            },
        })
    );
    assert_eq!(starts[1]["agy_hooks_mode"], json!(0o600));
    assert_eq!(starts[1]["agy_hooks_body"], json!("{}"));
    // Confirm the child did drift settings.json and hooks.json on disk.
    let settings_path = env
        .host_dir
        .join("home/.gemini/antigravity-cli/settings.json");
    let hooks_path = env.host_dir.join("home/.gemini/config/hooks.json");
    assert_ne!(std::fs::read_to_string(&settings_path).unwrap(), settings);
    assert_ne!(std::fs::read_to_string(&hooks_path).unwrap(), "{}");
    set_terminal(env.client(), e1, "succeeded").await;

    let _ = std::fs::remove_file(&env.report);
    let e2 = env.event(binding, "agy-norm-2", "TH").await;
    let driver = env.driver(env.window("happy", &[]), quick());
    let mut session = start(&driver, binding).await.unwrap();
    assert_eq!(
        terminal(&mut session).await.last(),
        Some(&ProviderEvent::Completed)
    );
    let starts = of(&env.observed(), "start");
    assert_eq!(starts.len(), 2);
    assert_eq!(starts[1]["agy_settings_mode"], json!(0o600));
    assert_eq!(starts[1]["agy_settings_body"], json!(settings));
    assert_eq!(starts[1]["agy_hooks_mode"], json!(0o600));
    assert_eq!(starts[1]["agy_hooks_body"], json!("{}"));
    assert!(!env.home.join(".gemini").exists());
    set_terminal(env.client(), e2, "succeeded").await;

    // 3. Symlink at settings.json rejects as spawn_failed without touching symlink target.
    let decoy = env.home.join("decoy.json");
    std::fs::write(&decoy, b"untouched").unwrap();
    std::fs::remove_file(&settings_path).unwrap();
    std::os::unix::fs::symlink(&decoy, &settings_path).unwrap();
    let e3 = env.event(binding, "agy-symlink", "TH").await;
    let driver = env.driver(env.window("happy", &[]), quick());
    assert_eq!(
        start(&driver, binding).await.err(),
        Some(ProviderPortError::Unavailable)
    );
    assert_eq!(env.row("agy-symlink").await["end_reason"], "spawn_failed");
    assert_eq!(std::fs::read(&decoy).unwrap(), b"untouched");
    std::fs::remove_file(&settings_path).unwrap();
    set_terminal(env.client(), e3, "failed").await;

    // 4. Forbidden argv flag in window entry rejects as spawn_failed before ACP child starts.
    let _ = std::fs::remove_file(&env.report);
    let e4 = env.event(binding, "agy-forbid-arg", "TH").await;
    let bad_arg = env.window_full("1.5.28", "1.5.28", "happy", &["--mode=yolo"], &[]);
    let driver = env.driver(bad_arg, quick());
    assert_eq!(
        start(&driver, binding).await.err(),
        Some(ProviderPortError::Unavailable)
    );
    assert_eq!(
        env.row("agy-forbid-arg").await["end_reason"],
        "spawn_failed"
    );
    assert_eq!(of(&env.observed(), "start").len(), 1);
    set_terminal(env.client(), e4, "failed").await;

    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn agy_acp_happy_resume_and_early_exit_flows() {
    let env = Env::new().await;
    let sender = env.sender("telegram", "T-agy").await;

    // 1. Happy run establishes resumable native session.
    let e1 = env.event(sender, "agy-happy-1", "T-agy").await;
    let driver = env.driver(
        env.window(
            "happy",
            &[
                ("FAKE_DSH_SESSION", "agy-sess-1"),
                ("FAKE_DSH_TEXT", "hello from agy"),
            ],
        ),
        quick(),
    );
    let mut session = start(&driver, sender).await.unwrap();
    let events = terminal(&mut session).await;
    assert_eq!(
        events[0],
        ProviderEvent::ResponseStarted {
            response_id: "agy-sess-1".into()
        }
    );
    assert!(events.contains(&ProviderEvent::OutputItemAdded {
        index: 0,
        kind: ProviderOutputKind::Message,
    }));
    assert_eq!(events.last(), Some(&ProviderEvent::Completed));
    let row1 = env.row("agy-happy-1").await;
    assert_eq!(row1["host_kind"], "agy");
    assert_eq!(row1["native_session_id"], "agy-sess-1");
    assert_eq!(row1["resumable"], true);
    assert_eq!(row1["result_summary"], "hello from agy");
    set_terminal(env.client(), e1, "succeeded").await;

    // 2. Second run on the same thread resumes via ACP session/resume (no `--resume` CLI flag).
    let _ = std::fs::remove_file(&env.report);
    let e2 = env.event(sender, "agy-resume-ok", "T-agy").await;
    let driver = env.driver(env.window("happy", &[]), quick());
    let mut session = start(&driver, sender).await.unwrap();
    assert_eq!(
        terminal(&mut session).await.last(),
        Some(&ProviderEvent::Completed)
    );
    let starts = of(&env.observed(), "start");
    assert!(
        !starts[1]["argv"]
            .as_array()
            .unwrap()
            .iter()
            .any(|arg| arg == "--resume")
    );
    let sent = stdin(&env.observed());
    assert_eq!(sent[1]["method"], "session/resume");
    assert_eq!(sent[1]["params"]["sessionId"], "agy-sess-1");
    let row2 = env.row("agy-resume-ok").await;
    assert_eq!(row2["resumed_from"], "agy-sess-1");
    assert_eq!(row2["end_reason"], "result_success");
    set_terminal(env.client(), e2, "succeeded").await;

    // 3. Resume failure ends with resume_failed and clears resumable on the prior session.
    let e3 = env.event(sender, "agy-resume-fail", "T-agy").await;
    let driver = env.driver(env.window("resume_error", &[]), quick());
    let mut session = start(&driver, sender).await.unwrap();
    assert_eq!(
        terminal(&mut session).await.last(),
        Some(&ProviderEvent::Failed(ProviderFailure::GenerationFailed))
    );
    assert_eq!(
        env.row("agy-resume-fail").await["end_reason"],
        "resume_failed"
    );
    assert_eq!(env.row("agy-resume-ok").await["resumable"], false);
    set_terminal(env.client(), e3, "failed").await;

    // 4. Child exit before initialize returns Unavailable + spawn_failed.
    let e4 = env.event(sender, "agy-early-exit", "T-agy-2").await;
    let driver = env.driver(env.window("gate_load_fail", &[]), quick());
    assert_eq!(
        start(&driver, sender).await.err(),
        Some(ProviderPortError::Unavailable)
    );
    let row4 = env.row("agy-early-exit").await;
    assert_eq!(row4["host_kind"], "agy");
    assert_eq!(row4["end_reason"], "spawn_failed");
    set_terminal(env.client(), e4, "failed").await;

    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn agy_acp_permission_relay_inline_update_empty_title_and_no_readonly_bypass() {
    let env = Env::new().await;
    let sender = env.sender("telegram", "T-perm").await;

    // 1. Inline params.toolCall (title + rawInput without prior tool_call update) -> notice names
    // Google Antigravity, allow executes file write and records artifact.
    let e1 = env.event(sender, "agy-perm-inline", "T-perm").await;
    let driver = env.driver(
        env.window(
            "permission_inline_tool_call",
            &[
                ("FAKE_DSH_TOOL", "write_file"),
                (
                    "FAKE_DSH_INPUT",
                    r#"{"file_path":"agy-inline.txt","content":"inline-ok"}"#,
                ),
            ],
        ),
        quick(),
    );
    let mut session = start(&driver, sender).await.unwrap();
    let perm_id = eventually(async || {
        env.permissions("agy-perm-inline")
            .await
            .first()
            .map(|row| row["permission_id"].as_str().unwrap().to_owned())
    })
    .await;
    let perm_row = env.permissions("agy-perm-inline").await.pop().unwrap();
    assert_eq!(perm_row["tool_name"], "write_file");
    let deliveries = env.deliveries().await;
    let notice = deliveries[0]["body"].as_str().unwrap();
    assert!(
        notice.starts_with("Google Antigravity run agy-perm"),
        "{notice}"
    );
    assert!(notice.contains(&perm_id), "{notice}");
    decide(env.client(), &perm_id, Decision::Allow).await;
    assert_eq!(
        terminal(&mut session).await.last(),
        Some(&ProviderEvent::Completed)
    );
    assert_eq!(
        std::fs::read_to_string(env.workspace.join("agy-inline.txt")).unwrap(),
        "inline-ok"
    );
    let row1 = env.row("agy-perm-inline").await;
    assert_eq!(row1["artifact_paths"], json!(["agy-inline.txt"]));
    set_terminal(env.client(), e1, "succeeded").await;

    // 2. params.toolCall updates earlier tool_call title and rawInput; even Read waits for owner.
    let e2 = env.event(sender, "agy-perm-upd", "T-perm-2").await;
    let driver = env.driver(
        env.window(
            "permission_update_tool_call",
            &[
                ("FAKE_DSH_TOOL", "Read"),
                ("FAKE_DSH_INPUT", r#"{"file_path":"agy-inline.txt"}"#),
            ],
        ),
        quick(),
    );
    let mut session = start(&driver, sender).await.unwrap();
    let perm_id = eventually(async || {
        env.permissions("agy-perm-upd")
            .await
            .first()
            .map(|row| row["permission_id"].as_str().unwrap().to_owned())
    })
    .await;
    let perm_row = env.permissions("agy-perm-upd").await.pop().unwrap();
    assert_eq!(perm_row["tool_name"], "Read");
    assert!(perm_row["decision"].is_null());
    assert!(
        perm_row["input_summary"]
            .as_str()
            .unwrap()
            .contains("agy-inline.txt")
    );
    decide(env.client(), &perm_id, Decision::Deny).await;
    assert_eq!(
        terminal(&mut session).await.last(),
        Some(&ProviderEvent::Completed)
    );
    assert_eq!(env.row("agy-perm-upd").await["result_summary"], "denied");
    set_terminal(env.client(), e2, "succeeded").await;

    // 3. Empty title on session/request_permission with no prior cached title -> protocol_error.
    let e3 = env.event(sender, "agy-perm-empty", "T-perm-3").await;
    let driver = env.driver(env.window("permission_empty_title", &[]), quick());
    let mut session = start(&driver, sender).await.unwrap();
    assert_eq!(
        terminal(&mut session).await.last(),
        Some(&ProviderEvent::Failed(ProviderFailure::InvalidResponse))
    );
    assert_eq!(
        env.row("agy-perm-empty").await["end_reason"],
        "protocol_error"
    );
    set_terminal(env.client(), e3, "failed").await;

    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn agy_acp_stop_ladder_and_setsid_descendant_termination() {
    let env = Env::new().await;
    let binding = env.host().await;

    // 1. Cooperative cancel -> session/cancel -> Confirmed.
    let e1 = env.event(binding, "agy-stop-coop", "T-stop").await;
    let driver = env.driver(env.window("cooperative", &[]), quick());
    let mut session = start(&driver, binding).await.unwrap();
    let _ = started(&mut session).await;
    let outcome = session.request_stop().await.unwrap();
    assert!(matches!(outcome, StopOutcome::Confirmed { .. }));
    let row1 = env.row("agy-stop-coop").await;
    assert_eq!(row1["end_reason"], "stop_requested");
    assert_eq!(row1["stop_outcome"], "confirmed");
    assert!(group_gone(pid_of(&row1)));
    assert!(
        stdin(&env.observed())
            .iter()
            .any(|frame| frame["method"] == "session/cancel")
    );
    set_terminal(env.client(), e1, "cancelled").await;

    // 2. Detached setsid descendant ignoring SIGTERM is killed and confirmed gone.
    let _ = std::fs::remove_file(&env.report);
    let e2 = env.event(binding, "agy-stop-setsid", "T-stop-2").await;
    let driver = env.driver(
        env.window("setsid_ignore_term", &[]),
        Limits {
            stop_grace: Duration::from_millis(200),
            term_grace: Duration::from_millis(300),
            kill_grace: Duration::from_secs(2),
            ..quick()
        },
    );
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
    assert!(matches!(outcome, StopOutcome::Confirmed { .. }));
    let row2 = env.row("agy-stop-setsid").await;
    assert_eq!(row2["stop_outcome"], "confirmed");
    assert!(group_gone(pid_of(&row2)));
    assert!(group_gone(desc_pgid));
    assert!(process_gone(desc_pid));
    set_terminal(env.client(), e2, "cancelled").await;

    // Verify isolated agy dir permissions remained private 0700.
    assert_eq!(
        std::fs::symlink_metadata(env.host_dir.join("home"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o700
    );
    env.stop().await;
}
