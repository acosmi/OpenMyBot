//! Dispatch claim, receipt recording and expiry against an own PostgreSQL 17.11 cluster.
use omb_store::{
    AcceptOutcome, ChannelKind, Claim, Command, Content, DispatchCoalescing, DispatchItem,
    DispatchOutcome, Disposition, IdentityKey, LockedDispatch, MSG_TEXT_MAX, NormalizedEvent,
    OpenRun, ReplyTexts, StateLabels, TerminalKind, accept_event, claim_dispatch, expire_pending,
    lock_dispatch, migrate, open_run, record_dispatch, record_terminal, resolve_run,
    revoke_binding,
    testkit::{
        Fixture, Session, deadline, insert_receiver, insert_sender, set_terminal, shift_event,
    },
    unfinished_runs,
};
use sha2::{Digest, Sha256};
use std::time::Duration;
use time::OffsetDateTime;
use tokio_postgres::Client;
use uuid::Uuid;

const STATES: StateLabels<'static> = StateLabels {
    none: "-",
    queued: "queued",
    running: "running",
    conflict: "-",
    expired: "expired",
    cancelled: "-",
    succeeded: "-",
    failed: "-",
    reconciliation: "-",
};
const REPLIES: ReplyTexts<'static> = ReplyTexts {
    help: "help",
    already_bound: "-",
    unknown_command: "-",
    cancel_requested: "-",
    cancel_none: "no active run",
    status: "{state} ({pending})",
    states: STATES,
    outside_window: "-",
    too_long: "-",
    unsupported: "-",
    queue_full: "-",
};
const TTL: Duration = Duration::from_secs(24 * 3600);
const SINGLE_EVENT: DispatchCoalescing = DispatchCoalescing {
    window: Duration::ZERO,
    max_wait: Duration::from_secs(8),
    max_events: 1,
};

struct Env {
    fixture: Fixture,
    session: Session,
    telegram: Uuid,
    feishu: Uuid,
    a: Uuid,
    b: Uuid,
}
impl Env {
    /// Telegram sender `a` and Feishu sender `b`, each behind an active receiver.
    async fn new() -> Self {
        let mut fixture = Fixture::new().await;
        let mut session = fixture.connect().await;
        migrate(&mut session.client, deadline()).await.unwrap();
        let telegram = insert_receiver(&session.client, "telegram", "1001").await;
        let feishu = insert_receiver(&session.client, "feishu", "cli_app").await;
        let a = insert_sender(
            &session.client,
            "telegram",
            "1001",
            "telegram:42",
            "thread-A",
        )
        .await;
        let b = insert_sender(
            &session.client,
            "feishu",
            "cli_app",
            "feishu:ou_1",
            "thread-B",
        )
        .await;
        Self {
            fixture,
            session,
            telegram,
            feishu,
            a,
            b,
        }
    }
    fn incoming(
        &self,
        telegram: bool,
        key: &str,
        event_type: &str,
        content: Content,
    ) -> (Uuid, NormalizedEvent) {
        let (channel, source, sender, receiver) = if telegram {
            (
                ChannelKind::from_static("telegram"),
                "1001",
                "telegram:42",
                self.telegram,
            )
        } else {
            (
                ChannelKind::from_static("feishu"),
                "cli_app",
                "feishu:ou_1",
                self.feishu,
            )
        };
        (
            receiver,
            NormalizedEvent {
                channel,
                source_key: source.into(),
                event_key: key.into(),
                event_type: event_type.into(),
                occurred_at: Some(OffsetDateTime::now_utc()),
                private: true,
                sender: IdentityKey::parse(sender),
                chat: IdentityKey::parse(sender),
                fingerprint: Some(Sha256::digest(key.as_bytes()).into()),
                content,
            },
        )
    }
    /// Accepts one message for sender `a` (`telegram`) or `b` (`feishu`) and returns its record id.
    async fn message(&mut self, telegram: bool, key: &str) -> Uuid {
        self.accept_message(telegram, key, "message", format!("text {key}"))
            .await
    }
    async fn accept_message(
        &mut self,
        telegram: bool,
        key: &str,
        event_type: &str,
        text: String,
    ) -> Uuid {
        let (receiver, incoming) = self.incoming(
            telegram,
            key,
            event_type,
            Content::Text {
                text,
                command: None,
                pair_code: None,
            },
        );
        assert_eq!(
            accept_event(
                &mut self.session.client,
                receiver,
                &incoming,
                &REPLIES,
                deadline()
            )
            .await
            .unwrap(),
            AcceptOutcome::Recorded(Disposition::AcceptedMessage)
        );
        self.session
            .client
            .query_one(
                "SELECT record_id FROM openmybot.channel_events WHERE event_key=$1 AND source_key=$2",
                &[&key, &incoming.source_key],
            )
            .await
            .unwrap()
            .get(0)
    }
    async fn claim(&self, coalescing: DispatchCoalescing) -> Option<Uuid> {
        match claim_dispatch(&self.session.client, coalescing)
            .await
            .unwrap()
        {
            Claim::Item(item) => Some(item.record_id),
            Claim::Idle { .. } => None,
        }
    }
    async fn due(&self, coalescing: DispatchCoalescing) -> DispatchItem {
        let Claim::Item(item) = claim_dispatch(&self.session.client, coalescing)
            .await
            .unwrap()
        else {
            panic!("item expected");
        };
        item
    }
    async fn wake_at(&self, coalescing: DispatchCoalescing) -> Option<OffsetDateTime> {
        let Claim::Idle { wake_at } = claim_dispatch(&self.session.client, coalescing)
            .await
            .unwrap()
        else {
            panic!("idle expected");
        };
        wake_at
    }
    async fn accepted_at(&self, id: Uuid) -> OffsetDateTime {
        self.session
            .client
            .query_one(
                "SELECT accepted_at FROM openmybot.channel_events WHERE record_id=$1",
                &[&id],
            )
            .await
            .unwrap()
            .get(0)
    }
    async fn lock(&mut self, id: Uuid, coalescing: DispatchCoalescing) -> LockedDispatch<'_> {
        lock_dispatch(&mut self.session.client, id, coalescing, deadline())
            .await
            .unwrap()
            .unwrap()
    }
    /// Records `outcome` as the dispatcher does: under the event's lock, only while it is pending.
    async fn record(&mut self, id: Uuid, coalescing: DispatchCoalescing, outcome: DispatchOutcome) {
        if let Some(dispatch) = lock_dispatch(&mut self.session.client, id, coalescing, deadline())
            .await
            .unwrap()
        {
            record_dispatch(dispatch, outcome, deadline())
                .await
                .unwrap();
        }
    }
    async fn control(
        &mut self,
        key: &str,
        text: &str,
        command: Command,
        outcome: AcceptOutcome,
        reply: &str,
    ) {
        let (receiver, incoming) = self.incoming(
            true,
            key,
            "message",
            Content::Text {
                text: text.into(),
                command: Some(command),
                pair_code: None,
            },
        );
        assert_eq!(
            accept_event(
                &mut self.session.client,
                receiver,
                &incoming,
                &REPLIES,
                deadline()
            )
            .await
            .unwrap(),
            outcome
        );
        let row = self.session.client.query_one(
            "SELECT e.disposition,e.run_id IS NULL AND e.dispatch_status IS NULL AND e.batch_run_id IS NULL,d.body
             FROM openmybot.channel_events e JOIN openmybot.deliveries d
               ON d.idempotency_key='control_reply:'||e.record_id AND d.kind='control_reply' AND d.status='pending'
             WHERE e.event_key=$1",
            &[&key],
        ).await.unwrap();
        assert_eq!(row.get::<_, &str>(0), "control_command");
        assert!(row.get::<_, bool>(1));
        assert_eq!(row.get::<_, &str>(2), reply);
    }
    async fn stop(self) {
        self.session.close().await;
        self.fixture.stop().await;
    }
}
async fn event(client: &Client, id: Uuid) -> serde_json::Value {
    omb_store::testkit::read_row(client, "channel_events", "record_id", id).await
}
async fn binding(client: &Client, id: Uuid) -> (String, Option<String>, bool) {
    let row = client.query_one("SELECT status,status_reason,suspended_at IS NOT NULL FROM openmybot.channel_bindings WHERE binding_id=$1", &[&id]).await.unwrap();
    (row.get(0), row.get(1), row.get(2))
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn five_messages_in_two_seconds_dispatch_once_and_share_terminal() {
    let mut env = Env::new().await;
    let coalescing = DispatchCoalescing::default();
    let prior = env.message(true, "prior").await;
    env.record(prior, SINGLE_EVENT, DispatchOutcome::Dispatched)
        .await;
    let keys = ["batch-1", "batch-2", "batch-3", "batch-4", "batch-5"];
    let mut ids = Vec::new();
    for key in keys {
        ids.push(env.message(true, key).await);
    }
    let accepted = env
        .session
        .client
        .query(
            "SELECT run_id,fingerprint,accepted_at FROM openmybot.channel_events
         WHERE record_id=ANY($1) ORDER BY accepted_at,record_id",
            &[&ids],
        )
        .await
        .unwrap();
    let first: OffsetDateTime = accepted[0].get(2);
    let last: OffsetDateTime = accepted[4].get(2);
    assert!(last - first < time::Duration::seconds(2));
    let original_run_ids: Vec<&str> = accepted.iter().map(|row| row.get(0)).collect();
    assert_eq!(
        original_run_ids
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        5
    );

    env.session
        .client
        .execute(
            "UPDATE openmybot.channel_events SET accepted_at=accepted_at-interval '4 seconds'
         WHERE record_id=ANY($1)",
            &[&ids],
        )
        .await
        .unwrap();
    assert_eq!(env.wake_at(coalescing).await, None);
    set_terminal(&env.session.client, prior, "succeeded").await;
    let leader = env.due(coalescing).await;
    assert_eq!(leader.record_id, ids[0]);
    assert_eq!(leader.run_id, original_run_ids[0]);
    let (receiver, late) = env.incoming(
        true,
        "batch-late",
        "message",
        Content::Text {
            text: "later".into(),
            command: None,
            pair_code: None,
        },
    );
    let mut producer = env.fixture.connect().await;
    let locked = env.lock(leader.record_id, coalescing).await;
    assert_eq!(
        locked.text,
        "text batch-1\n\ntext batch-2\n\ntext batch-3\n\ntext batch-4\n\ntext batch-5"
    );
    assert_eq!(
        accept_event(&mut producer.client, receiver, &late, &REPLIES, deadline())
            .await
            .unwrap(),
        AcceptOutcome::Recorded(Disposition::AcceptedMessage)
    );
    record_dispatch(locked, DispatchOutcome::Dispatched, deadline())
        .await
        .unwrap();
    producer.close().await;

    let open = OpenRun {
        thread_id: leader.thread_id,
        run_id: leader.run_id,
    };
    assert_eq!(
        open_run(&env.session.client, env.a).await.unwrap().as_ref(),
        Some(&open)
    );
    assert_eq!(
        unfinished_runs(&env.session.client, deadline())
            .await
            .unwrap()
            .as_slice(),
        std::slice::from_ref(&open)
    );
    assert_eq!(
        resolve_run(&env.session.client, env.a)
            .await
            .unwrap()
            .unwrap()
            .run_id,
        open.run_id
    );
    assert_eq!(env.wake_at(coalescing).await, None);
    assert!(
        record_terminal(
            &mut env.session.client,
            &open.run_id,
            TerminalKind::Succeeded,
            deadline()
        )
        .await
        .unwrap()
        .unwrap()
        .written
    );
    assert!(
        !record_terminal(
            &mut env.session.client,
            &open.run_id,
            TerminalKind::Failed,
            deadline()
        )
        .await
        .unwrap()
        .unwrap()
        .written
    );
    let rows = env
        .session
        .client
        .query(
            "SELECT event_key,run_id,fingerprint,dispatch_status,batch_run_id,dispatch_attempts,
                dispatched_at,terminal_kind,terminal_at
         FROM openmybot.channel_events WHERE record_id=ANY($1) ORDER BY accepted_at,record_id",
            &[&ids],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), keys.len());
    let dispatched_at: OffsetDateTime = rows[0].get(6);
    let terminal_at: OffsetDateTime = rows[0].get(8);
    for (index, (after, before)) in rows.iter().zip(&accepted).enumerate() {
        assert_eq!(after.get::<_, &str>(0), keys[index]);
        assert_eq!(after.get::<_, &str>(1), original_run_ids[index]);
        assert_eq!(after.get::<_, Vec<u8>>(2), before.get::<_, Vec<u8>>(1));
        assert_eq!(
            after.get::<_, &str>(3),
            if index == 0 {
                "dispatched"
            } else {
                "coalesced"
            }
        );
        assert_eq!(after.get::<_, &str>(4), open.run_id);
        assert_eq!(after.get::<_, i32>(5), 1);
        assert_eq!(after.get::<_, OffsetDateTime>(6), dispatched_at);
        assert_eq!(after.get::<_, &str>(7), "succeeded");
        assert_eq!(after.get::<_, OffsetDateTime>(8), terminal_at);
    }
    let result = env
        .session
        .client
        .query_one("SELECT kind,idempotency_key FROM openmybot.deliveries", &[])
        .await
        .unwrap();
    assert_eq!(result.get::<_, &str>(0), "run_result");
    assert_eq!(result.get::<_, &str>(1), format!("result:{}", open.run_id));
    assert!(
        unfinished_runs(&env.session.client, deadline())
            .await
            .unwrap()
            .is_empty()
    );
    let late_id = env.session.client.query_one(
        "SELECT record_id FROM openmybot.channel_events WHERE event_key='batch-late'
           AND dispatch_status='pending' AND dispatch_attempts=0 AND batch_run_id IS NULL AND terminal_kind IS NULL",
        &[],
    ).await.unwrap().get(0);
    shift_event(&env.session.client, late_id, "accepted_at", -4.0).await;
    assert_eq!(env.due(coalescing).await.record_id, late_id);
    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn sender_claim_observes_three_second_debounce_eight_second_bound_and_ten_event_limit() {
    let mut env = Env::new().await;
    let coalescing = DispatchCoalescing::default();
    let first = env.message(true, "first").await;
    let first_at = env.accepted_at(first).await;
    assert_eq!(
        env.wake_at(coalescing).await,
        Some(first_at + time::Duration::seconds(3))
    );
    let oversized = DispatchCoalescing {
        window: Duration::from_secs(12),
        max_wait: Duration::from_secs(20),
        ..coalescing
    };
    assert_eq!(
        env.wake_at(oversized).await,
        Some(first_at + time::Duration::seconds(10))
    );
    let latest = env.message(true, "latest").await;
    assert_eq!(
        env.wake_at(coalescing).await,
        Some(env.accepted_at(latest).await + time::Duration::seconds(3))
    );
    shift_event(&env.session.client, first, "accepted_at", -6.0).await;
    assert_eq!(
        env.wake_at(coalescing).await,
        Some(env.accepted_at(first).await + time::Duration::seconds(8))
    );
    shift_event(&env.session.client, first, "accepted_at", -9.0).await;
    assert_eq!(env.due(coalescing).await.record_id, first);
    env.record(first, coalescing, DispatchOutcome::Conflict)
        .await;

    let mut messages = Vec::new();
    for index in 0..9 {
        messages.push(env.message(true, &format!("limit-{index}")).await);
    }
    assert!(env.wake_at(coalescing).await.is_some());
    messages.push(env.message(true, "limit-9").await);
    assert_eq!(env.due(coalescing).await.record_id, messages[0]);
    let overflow = env.message(true, "limit-10").await;
    let locked = env.lock(messages[0], coalescing).await;
    assert_eq!(
        locked.text,
        (0..10)
            .map(|index| format!("text limit-{index}"))
            .collect::<Vec<_>>()
            .join("\n\n")
    );
    record_dispatch(locked, DispatchOutcome::Dispatched, deadline())
        .await
        .unwrap();
    let held = event(&env.session.client, overflow).await;
    assert_eq!(held["dispatch_status"], "pending");
    assert_eq!(held["dispatch_attempts"], 0);
    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn utf8_batch_byte_limit_allows_exact_fit_and_splits_without_skipping_fifo() {
    let mut env = Env::new().await;
    let coalescing = DispatchCoalescing::default();
    let texts = [
        "é".repeat(MSG_TEXT_MAX / 4),
        "界".repeat((MSG_TEXT_MAX / 2 - 2) / 3),
        "🦀".repeat(MSG_TEXT_MAX / 4 - 1),
        "xyz".into(),
        "a".into(),
    ];
    let exact = texts[..2].join("\n\n");
    assert_eq!(exact.len(), MSG_TEXT_MAX);
    let mut ids = Vec::new();
    for (index, text) in texts.iter().enumerate() {
        ids.push(
            env.accept_message(true, &format!("bytes-{index}"), "message", text.clone())
                .await,
        );
    }
    env.session
        .client
        .execute(
            "UPDATE openmybot.channel_events SET accepted_at=accepted_at-interval '4 seconds'
         WHERE record_id=ANY($1)",
            &[&ids],
        )
        .await
        .unwrap();

    // The second batch cannot add "xyz" by one byte; it also cannot skip that row to add "a".
    for (start, end, expected) in [
        (0, 2, exact),
        (2, 3, texts[2].clone()),
        (3, 5, texts[3..].join("\n\n")),
    ] {
        let leader = env.due(coalescing).await;
        assert_eq!(leader.record_id, ids[start]);
        let locked = env.lock(leader.record_id, coalescing).await;
        assert_eq!(locked.text, expected);
        record_dispatch(locked, DispatchOutcome::Dispatched, deadline())
            .await
            .unwrap();
        for id in &ids[end..] {
            let row = event(&env.session.client, *id).await;
            assert_eq!(row["dispatch_status"], "pending");
            assert_eq!(row["dispatch_attempts"], 0);
        }
        record_terminal(
            &mut env.session.client,
            &leader.run_id,
            TerminalKind::Succeeded,
            deadline(),
        )
        .await
        .unwrap()
        .unwrap();
    }
    assert_eq!(env.wake_at(coalescing).await, None);
    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn control_commands_reply_during_debounce_and_stay_out_of_sender_batch() {
    let mut env = Env::new().await;
    let coalescing = DispatchCoalescing::default();
    let first = env.message(true, "first").await;
    let control = AcceptOutcome::Recorded(Disposition::ControlCommand);
    env.control("help", "/help", Command::Help, control, "help")
        .await;
    env.control("status", "/status", Command::Status, control, "queued (1)")
        .await;
    env.control(
        "cancel",
        "/cancel",
        Command::Cancel,
        AcceptOutcome::Cancel(env.a),
        "no active run",
    )
    .await;
    let second = env.message(true, "second").await;
    assert_eq!(
        env.wake_at(coalescing).await,
        Some(env.accepted_at(second).await + time::Duration::seconds(3))
    );
    shift_event(&env.session.client, first, "accepted_at", -5.0).await;
    shift_event(&env.session.client, second, "accepted_at", -4.0).await;
    assert_eq!(env.due(coalescing).await.record_id, first);
    let locked = env.lock(first, coalescing).await;
    assert_eq!(locked.text, "text first\n\ntext second");
    record_dispatch(locked, DispatchOutcome::Dispatched, deadline())
        .await
        .unwrap();
    env.control(
        "status-running",
        "/status",
        Command::Status,
        control,
        "running (0)",
    )
    .await;
    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn timer_event_dispatches_alone_and_separates_sender_batches() {
    let mut env = Env::new().await;
    let coalescing = DispatchCoalescing::default();
    let first = env.message(true, "first").await;
    let timer = env
        .accept_message(true, "timer", "timer.fired", "reminder".into())
        .await;
    let last = env.message(true, "last").await;
    shift_event(&env.session.client, first, "accepted_at", -4.0).await;

    for (id, text) in [(first, "text first"), (timer, "reminder")] {
        let leader = env.due(coalescing).await;
        assert_eq!(leader.record_id, id);
        let locked = env.lock(id, coalescing).await;
        assert_eq!(locked.text, text);
        record_dispatch(locked, DispatchOutcome::Dispatched, deadline())
            .await
            .unwrap();
        record_terminal(
            &mut env.session.client,
            &leader.run_id,
            TerminalKind::Succeeded,
            deadline(),
        )
        .await
        .unwrap()
        .unwrap();
    }
    assert_eq!(
        env.wake_at(coalescing).await,
        Some(env.accepted_at(last).await + time::Duration::seconds(3))
    );
    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn claims_oldest_pending_event_per_active_binding_in_accepted_order() {
    let mut env = Env::new().await;
    let a1 = env.message(true, "a1").await;
    let b1 = env.message(false, "b1").await;
    let a2 = env.message(true, "a2").await;
    let Claim::Item(item) = claim_dispatch(&env.session.client, SINGLE_EVENT)
        .await
        .unwrap()
    else {
        panic!("item expected");
    };
    assert_eq!(item.record_id, a1);
    assert_eq!(item.binding_id, env.a);
    assert_eq!(item.revision, 1);
    assert_eq!(item.thread_id, "thread-A");
    assert_eq!(item.text, "text a1");
    assert_eq!(item.attempts, 0);
    assert_eq!(item.run_id, event(&env.session.client, a1).await["run_id"]);
    env.record(a1, SINGLE_EVENT, DispatchOutcome::Dispatched)
        .await;
    assert_eq!(env.claim(SINGLE_EVENT).await, Some(b1));
    env.record(b1, SINGLE_EVENT, DispatchOutcome::Dispatched)
        .await;
    assert_eq!(env.claim(SINGLE_EVENT).await, None);
    set_terminal(&env.session.client, a1, "succeeded").await;
    assert_eq!(env.claim(SINGLE_EVENT).await, Some(a2));
    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn at_most_one_non_terminal_run_per_binding() {
    let mut env = Env::new().await;
    let a1 = env.message(true, "a1").await;
    env.message(true, "a2").await;
    env.message(true, "a3").await;
    env.record(a1, SINGLE_EVENT, DispatchOutcome::Dispatched)
        .await;
    for _ in 0..3 {
        assert_eq!(env.claim(SINGLE_EVENT).await, None);
    }
    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn terminal_marker_releases_next_event() {
    let mut env = Env::new().await;
    let a1 = env.message(true, "a1").await;
    let a2 = env.message(true, "a2").await;
    env.record(a1, SINGLE_EVENT, DispatchOutcome::Dispatched)
        .await;
    assert_eq!(env.claim(SINGLE_EVENT).await, None);
    for kind in ["failed", "cancelled", "succeeded"] {
        set_terminal(&env.session.client, a1, kind).await;
        assert_eq!(env.claim(SINGLE_EVENT).await, Some(a2), "{kind}");
    }
    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn latest_reconciliation_required_pauses_binding() {
    let mut env = Env::new().await;
    let a1 = env.message(true, "a1").await;
    let a2 = env.message(true, "a2").await;
    let a3 = env.message(true, "a3").await;
    env.record(a1, SINGLE_EVENT, DispatchOutcome::Dispatched)
        .await;
    set_terminal(&env.session.client, a1, "reconciliation_required").await;
    assert_eq!(env.claim(SINGLE_EVENT).await, None);
    // A newer dispatched run with an ordinary terminal supersedes the older reconciliation.
    env.record(a2, SINGLE_EVENT, DispatchOutcome::Dispatched)
        .await;
    set_terminal(&env.session.client, a2, "succeeded").await;
    assert_eq!(env.claim(SINGLE_EVENT).await, Some(a3));
    let b1 = env.message(false, "b1").await;
    env.record(a3, SINGLE_EVENT, DispatchOutcome::Dispatched)
        .await;
    set_terminal(&env.session.client, a3, "reconciliation_required").await;
    env.message(true, "a4").await;
    assert_eq!(env.claim(SINGLE_EVENT).await, Some(b1));
    env.record(b1, SINGLE_EVENT, DispatchOutcome::Conflict)
        .await;
    assert_eq!(env.claim(SINGLE_EVENT).await, None);
    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn suspended_or_revoked_binding_is_not_claimed() {
    let mut env = Env::new().await;
    env.message(true, "a1").await;
    let b1 = env.message(false, "b1").await;
    env.session.client.execute("UPDATE openmybot.channel_bindings SET status='suspended',status_reason='restore_detected',suspended_at=statement_timestamp() WHERE binding_id=$1", &[&env.a]).await.unwrap();
    assert_eq!(env.claim(SINGLE_EVENT).await, Some(b1));
    revoke_binding(&mut env.session.client, env.b, deadline())
        .await
        .unwrap();
    assert_eq!(
        event(&env.session.client, b1).await["dispatch_status"],
        "cancelled"
    );
    env.session
        .client
        .execute(
            "UPDATE openmybot.channel_events SET dispatch_status='pending' WHERE record_id=$1",
            &[&b1],
        )
        .await
        .unwrap();
    assert_eq!(env.claim(SINGLE_EVENT).await, None);
    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn claim_does_not_filter_by_channel_kind() {
    let mut env = Env::new().await;
    let b1 = env.message(false, "b1").await;
    let Claim::Item(item) = claim_dispatch(&env.session.client, SINGLE_EVENT)
        .await
        .unwrap()
    else {
        panic!("feishu item expected");
    };
    assert_eq!((item.record_id, item.binding_id), (b1, env.b));
    assert_eq!(item.thread_id, "thread-B");
    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn retry_scheduled_head_blocks_later_events_and_reports_wake_time() {
    let mut env = Env::new().await;
    let coalescing = DispatchCoalescing::default();
    let a1 = env.message(true, "a1").await;
    let a2 = env.message(true, "a2").await;
    shift_event(&env.session.client, a1, "accepted_at", -5.0).await;
    shift_event(&env.session.client, a2, "accepted_at", -4.0).await;
    let follower = event(&env.session.client, a2).await;
    assert_eq!(env.due(coalescing).await.record_id, a1);
    let dispatch = env.lock(a1, coalescing).await;
    assert_eq!(dispatch.text, "text a1\n\ntext a2");
    record_dispatch(
        dispatch,
        DispatchOutcome::RetryAfter(Duration::from_secs(60)),
        deadline(),
    )
    .await
    .unwrap();
    let head = event(&env.session.client, a1).await;
    assert_eq!(head["dispatch_status"], "pending");
    assert_eq!(head["dispatch_attempts"], 1);
    assert!(head["batch_run_id"].is_null());
    assert_eq!(event(&env.session.client, a2).await, follower);
    let a3 = env.message(true, "a3").await;
    shift_event(&env.session.client, a3, "accepted_at", -4.0).await;
    let next: OffsetDateTime = env
        .session
        .client
        .query_one(
            "SELECT next_dispatch_at FROM openmybot.channel_events WHERE record_id=$1",
            &[&a1],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(env.wake_at(coalescing).await, Some(next));
    let b1 = env.message(false, "b1").await;
    shift_event(&env.session.client, b1, "accepted_at", -4.0).await;
    env.record(
        b1,
        coalescing,
        DispatchOutcome::RetryAfter(Duration::from_secs(30)),
    )
    .await;
    let sooner: OffsetDateTime = env
        .session
        .client
        .query_one(
            "SELECT next_dispatch_at FROM openmybot.channel_events WHERE record_id=$1",
            &[&b1],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(env.wake_at(coalescing).await, Some(sooner));
    env.session.client.execute("UPDATE openmybot.channel_events SET next_dispatch_at=statement_timestamp()-interval '1 second' WHERE record_id=$1", &[&a1]).await.unwrap();
    assert_eq!(env.claim(coalescing).await, Some(a1));
    let dispatch = env.lock(a1, coalescing).await;
    assert_eq!(dispatch.text, "text a1\n\ntext a2\n\ntext a3");
    record_dispatch(dispatch, DispatchOutcome::Dispatched, deadline())
        .await
        .unwrap();
    let head = event(&env.session.client, a1).await;
    assert_eq!(head["dispatch_status"], "dispatched");
    assert_eq!(head["dispatch_attempts"], 2);
    for id in [a2, a3] {
        let follower = event(&env.session.client, id).await;
        assert_eq!(follower["dispatch_status"], "coalesced");
        assert_eq!(follower["dispatch_attempts"], 1);
    }
    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn prepared_batch_replays_after_disconnect_and_preserves_late_event() {
    let mut env = Env::new().await;
    let coalescing = DispatchCoalescing::default();
    let first = env.message(true, "first").await;
    let follower = env.message(true, "follower").await;
    shift_event(&env.session.client, first, "accepted_at", -5.0).await;
    shift_event(&env.session.client, follower, "accepted_at", -4.0).await;
    assert_eq!(env.due(coalescing).await.record_id, first);
    let original_text = "text first\n\ntext follower";
    let (mut original_client, driver) = env.fixture.open().await;
    let dispatch = lock_dispatch(&mut original_client, first, coalescing, deadline())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dispatch.text, original_text);
    // Lose the connection while the receipt transaction is still open.
    driver.abort();
    assert!(driver.await.unwrap_err().is_cancelled());
    drop(dispatch);
    drop(original_client);

    let late = env.message(true, "late").await;
    let mut restarted = env.fixture.connect().await;
    let Claim::Item(leader) = claim_dispatch(&restarted.client, coalescing).await.unwrap() else {
        panic!("prepared leader expected");
    };
    assert_eq!(leader.record_id, first);
    let replay = lock_dispatch(&mut restarted.client, first, coalescing, deadline())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(replay.text, original_text);
    record_dispatch(
        replay,
        DispatchOutcome::RetryUncertain(Duration::ZERO),
        deadline(),
    )
    .await
    .unwrap();
    for id in [first, follower] {
        let stored = event(&env.session.client, id).await;
        assert_eq!(stored["dispatch_status"], "pending");
        assert_eq!(stored["batch_run_id"], stored["run_id"]);
    }
    let terminal = record_terminal(
        &mut env.session.client,
        &leader.run_id,
        TerminalKind::Succeeded,
        deadline(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(terminal.written);
    assert!(
        lock_dispatch(&mut restarted.client, first, coalescing, deadline())
            .await
            .unwrap()
            .is_none()
    );
    restarted.close().await;
    let leader_row = event(&env.session.client, first).await;
    assert_eq!(leader_row["dispatch_status"], "dispatched");
    assert_eq!(leader_row["terminal_kind"], "succeeded");
    assert!(leader_row["terminal_at"].is_string());
    let member = event(&env.session.client, follower).await;
    assert_eq!(member["dispatch_status"], "coalesced");
    assert_eq!(member["batch_run_id"], leader.run_id);
    assert_eq!(member["terminal_kind"], "succeeded");
    assert_eq!(member["terminal_at"], leader_row["terminal_at"]);
    let late_row = event(&env.session.client, late).await;
    assert_eq!(late_row["dispatch_status"], "pending");
    assert_eq!(late_row["dispatch_attempts"], 0);
    assert!(late_row["batch_run_id"].is_null());
    for id in [first, follower] {
        shift_event(
            &env.session.client,
            id,
            "accepted_at",
            -TTL.as_secs_f64() - 1.0,
        )
        .await;
    }
    let expired = expire_pending(&mut env.session.client, TTL, "NOTICE", deadline())
        .await
        .unwrap();
    assert_eq!(expired.count, 0);
    assert_eq!(
        expired.next_due,
        Some(env.accepted_at(late).await + time::Duration::hours(24))
    );
    let delivery = env
        .session
        .client
        .query_one("SELECT kind,idempotency_key FROM openmybot.deliveries", &[])
        .await
        .unwrap();
    assert_eq!(delivery.get::<_, &str>(0), "run_result");
    assert_eq!(
        delivery.get::<_, &str>(1),
        format!("result:{}", leader.run_id)
    );
    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn dispatched_outcome_records_status_time_and_attempts() {
    let mut env = Env::new().await;
    let a1 = env.message(true, "a1").await;
    env.record(
        a1,
        SINGLE_EVENT,
        DispatchOutcome::RetryAfter(Duration::from_secs(0)),
    )
    .await;
    env.record(a1, SINGLE_EVENT, DispatchOutcome::Dispatched)
        .await;
    let stored = event(&env.session.client, a1).await;
    assert_eq!(stored["dispatch_status"], "dispatched");
    assert_eq!(stored["dispatch_attempts"], 2);
    assert!(!stored["dispatched_at"].is_null());
    assert!(stored["terminal_kind"].is_null());
    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn conflict_outcome_is_final_and_not_reclaimed() {
    let mut env = Env::new().await;
    let coalescing = DispatchCoalescing {
        max_events: 2,
        ..Default::default()
    };
    let a1 = env.message(true, "a1").await;
    let included = env.message(true, "included").await;
    let a2 = env.message(true, "a2").await;
    assert_eq!(env.due(coalescing).await.record_id, a1);
    let dispatch = env.lock(a1, coalescing).await;
    assert_eq!(dispatch.text, "text a1\n\ntext included");
    record_dispatch(dispatch, DispatchOutcome::Conflict, deadline())
        .await
        .unwrap();
    for id in [a1, included] {
        let stored = event(&env.session.client, id).await;
        assert_eq!(stored["dispatch_status"], "conflict");
        assert_eq!(stored["dispatch_attempts"], 1);
        assert!(stored["batch_run_id"].is_null());
    }
    shift_event(&env.session.client, a2, "accepted_at", -4.0).await;
    assert_eq!(env.claim(coalescing).await, Some(a2));
    env.record(a1, coalescing, DispatchOutcome::Dispatched)
        .await;
    assert_eq!(
        event(&env.session.client, a1).await["dispatch_status"],
        "conflict"
    );
    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn retry_after_keeps_pending_increments_attempts_and_sets_next_time() {
    let mut env = Env::new().await;
    let a1 = env.message(true, "a1").await;
    for attempt in 1..=3 {
        env.record(
            a1,
            SINGLE_EVENT,
            DispatchOutcome::RetryAfter(Duration::from_secs(5)),
        )
        .await;
        let row = env.session.client.query_one("SELECT dispatch_status,dispatch_attempts,extract(epoch FROM next_dispatch_at-statement_timestamp())::float8 FROM openmybot.channel_events WHERE record_id=$1", &[&a1]).await.unwrap();
        assert_eq!(row.get::<_, String>(0), "pending");
        assert_eq!(row.get::<_, i32>(1), attempt);
        let remaining: f64 = row.get(2);
        assert!((3.0..=5.0).contains(&remaining), "{remaining}");
    }
    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn outcome_is_ignored_when_event_is_no_longer_pending() {
    let mut env = Env::new().await;
    let a1 = env.message(true, "a1").await;
    assert_eq!(env.claim(SINGLE_EVENT).await, Some(a1));
    revoke_binding(&mut env.session.client, env.a, deadline())
        .await
        .unwrap();
    let before = event(&env.session.client, a1).await;
    assert_eq!(before["dispatch_status"], "cancelled");
    for outcome in [
        DispatchOutcome::Dispatched,
        DispatchOutcome::RetryAfter(Duration::from_secs(1)),
        DispatchOutcome::Conflict,
        DispatchOutcome::GrantStale,
    ] {
        env.record(a1, SINGLE_EVENT, outcome).await;
        assert_eq!(event(&env.session.client, a1).await, before);
    }
    assert_eq!(binding(&env.session.client, env.a).await.0, "revoked");
    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn grant_stale_cancels_event_and_suspends_active_binding() {
    let mut env = Env::new().await;
    let a1 = env.message(true, "a1").await;
    env.record(a1, SINGLE_EVENT, DispatchOutcome::GrantStale)
        .await;
    let stored = event(&env.session.client, a1).await;
    assert_eq!(stored["dispatch_status"], "cancelled");
    assert_eq!(stored["dispatch_attempts"], 1);
    assert_eq!(
        binding(&env.session.client, env.a).await,
        ("suspended".into(), Some("grant_stale".into()), true)
    );
    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn grant_stale_on_non_active_binding_only_cancels_event() {
    let mut env = Env::new().await;
    let a1 = env.message(true, "a1").await;
    env.session.client.execute("UPDATE openmybot.channel_bindings SET status='suspended',status_reason='restore_detected',suspended_at=statement_timestamp()-interval '1 hour' WHERE binding_id=$1", &[&env.a]).await.unwrap();
    let before: String = env
        .session
        .client
        .query_one(
            "SELECT row_to_json(b)::text FROM openmybot.channel_bindings b WHERE binding_id=$1",
            &[&env.a],
        )
        .await
        .unwrap()
        .get(0);
    env.record(a1, SINGLE_EVENT, DispatchOutcome::GrantStale)
        .await;
    assert_eq!(
        event(&env.session.client, a1).await["dispatch_status"],
        "cancelled"
    );
    let after: String = env
        .session
        .client
        .query_one(
            "SELECT row_to_json(b)::text FROM openmybot.channel_bindings b WHERE binding_id=$1",
            &[&env.a],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(after, before);
    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn grant_stale_leaves_other_pending_events_pending() {
    let mut env = Env::new().await;
    let coalescing = DispatchCoalescing {
        max_events: 2,
        ..Default::default()
    };
    let a1 = env.message(true, "a1").await;
    let included = env.message(true, "included").await;
    let a2 = env.message(true, "a2").await;
    let a3 = env.message(true, "a3").await;
    assert_eq!(env.due(coalescing).await.record_id, a1);
    let dispatch = env.lock(a1, coalescing).await;
    assert_eq!(dispatch.text, "text a1\n\ntext included");
    record_dispatch(dispatch, DispatchOutcome::GrantStale, deadline())
        .await
        .unwrap();
    for id in [a1, included] {
        let stored = event(&env.session.client, id).await;
        assert_eq!(stored["dispatch_status"], "cancelled");
        assert_eq!(stored["dispatch_attempts"], 1);
        assert!(stored["batch_run_id"].is_null());
    }
    for id in [a2, a3] {
        let stored = event(&env.session.client, id).await;
        assert_eq!(stored["dispatch_status"], "pending");
        assert_eq!(stored["dispatch_attempts"], 0);
    }
    assert_eq!(env.claim(coalescing).await, None);
    env.session.client.execute("UPDATE openmybot.channel_bindings SET status='active',status_reason=NULL,revision=revision+1 WHERE binding_id=$1", &[&env.a]).await.unwrap();
    let item = env.due(coalescing).await;
    assert_eq!((item.record_id, item.revision), (a2, 2));
    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn expiry_marks_older_than_ttl_expired_and_inserts_expiry_notice_once() {
    let mut env = Env::new().await;
    let a1 = env.message(true, "a1").await;
    let a2 = env.message(true, "a2").await;
    shift_event(&env.session.client, a1, "accepted_at", -(25.0 * 3600.0)).await;
    let expired = expire_pending(&mut env.session.client, TTL, "NOTICE", deadline())
        .await
        .unwrap();
    assert_eq!(expired.count, 1);
    assert_eq!(
        event(&env.session.client, a1).await["dispatch_status"],
        "expired"
    );
    assert_eq!(
        event(&env.session.client, a2).await["dispatch_status"],
        "pending"
    );
    let again = expire_pending(&mut env.session.client, TTL, "NOTICE", deadline())
        .await
        .unwrap();
    assert_eq!(again.count, 0);
    let rows = env.session.client.query("SELECT binding_id,channel_kind,chat_key,kind,idempotency_key,body,status FROM openmybot.deliveries", &[]).await.unwrap();
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.get::<_, Uuid>(0), env.a);
    assert_eq!(row.get::<_, String>(1), "telegram");
    assert_eq!(row.get::<_, String>(2), "telegram:42");
    assert_eq!(row.get::<_, String>(3), "expiry_notice");
    assert_eq!(row.get::<_, String>(4), format!("expiry_notice:{a1}"));
    assert_eq!(row.get::<_, String>(5), "NOTICE");
    assert_eq!(row.get::<_, String>(6), "pending");
    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn oldest_members_ttl_expires_whole_prepared_batch_and_keeps_late_event_pending() {
    let mut env = Env::new().await;
    let coalescing = DispatchCoalescing::default();
    let oldest = env.message(true, "oldest").await;
    let member = env.message(true, "member").await;
    shift_event(&env.session.client, oldest, "accepted_at", -5.0).await;
    shift_event(&env.session.client, member, "accepted_at", -4.0).await;
    assert_eq!(env.due(coalescing).await.record_id, oldest);
    env.record(
        oldest,
        coalescing,
        DispatchOutcome::RetryUncertain(Duration::from_secs(30)),
    )
    .await;
    let late = env.message(true, "late").await;
    shift_event(
        &env.session.client,
        oldest,
        "accepted_at",
        -TTL.as_secs_f64() - 1.0,
    )
    .await;

    let expired = expire_pending(&mut env.session.client, TTL, "NOTICE", deadline())
        .await
        .unwrap();
    assert_eq!(expired.count, 2);
    assert_eq!(
        expired.next_due,
        Some(env.accepted_at(late).await + time::Duration::hours(24))
    );
    for id in [oldest, member] {
        let stored = event(&env.session.client, id).await;
        assert_eq!(stored["dispatch_status"], "expired");
        assert!(stored["batch_run_id"].is_null());
    }
    let untouched = event(&env.session.client, late).await;
    assert_eq!(untouched["dispatch_status"], "pending");
    assert!(untouched["batch_run_id"].is_null());
    let notices = env.session.client.query(
        "SELECT idempotency_key FROM openmybot.deliveries WHERE kind='expiry_notice' ORDER BY idempotency_key",
        &[],
    ).await.unwrap().iter().map(|row| row.get::<_, String>(0)).collect::<Vec<_>>();
    let mut expected = [
        format!("expiry_notice:{oldest}"),
        format!("expiry_notice:{member}"),
    ];
    expected.sort();
    assert_eq!(notices, expected);
    assert_eq!(
        expire_pending(&mut env.session.client, TTL, "NOTICE", deadline())
            .await
            .unwrap()
            .count,
        0
    );
    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn expiry_notice_for_suspended_binding_is_still_inserted() {
    let mut env = Env::new().await;
    let a1 = env.message(true, "a1").await;
    let b1 = env.message(false, "b1").await;
    env.session.client.execute("UPDATE openmybot.channel_bindings SET status='suspended',status_reason='grant_stale',suspended_at=statement_timestamp() WHERE binding_id=$1", &[&env.a]).await.unwrap();
    shift_event(&env.session.client, a1, "accepted_at", -(25.0 * 3600.0)).await;
    let expired = expire_pending(&mut env.session.client, TTL, "NOTICE", deadline())
        .await
        .unwrap();
    assert_eq!(expired.count, 1);
    let row = env.session.client.query_one("SELECT idempotency_key,binding_id,chat_key FROM openmybot.deliveries WHERE kind='expiry_notice'", &[]).await.unwrap();
    assert_eq!(row.get::<_, String>(0), format!("expiry_notice:{a1}"));
    assert_eq!(row.get::<_, Uuid>(1), env.a);
    assert_eq!(row.get::<_, String>(2), "telegram:42");
    assert_eq!(
        event(&env.session.client, a1).await["dispatch_status"],
        "expired"
    );
    assert_eq!(
        event(&env.session.client, b1).await["dispatch_status"],
        "pending"
    );
    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn expire_pending_reports_next_due_time() {
    let mut env = Env::new().await;
    let empty = expire_pending(&mut env.session.client, TTL, "NOTICE", deadline())
        .await
        .unwrap();
    assert_eq!((empty.count, empty.next_due), (0, None));
    let a1 = env.message(true, "a1").await;
    let b1 = env.message(false, "b1").await;
    shift_event(&env.session.client, a1, "accepted_at", -(20.0 * 3600.0)).await;
    shift_event(&env.session.client, b1, "accepted_at", -(23.0 * 3600.0)).await;
    let expired = expire_pending(&mut env.session.client, TTL, "NOTICE", deadline())
        .await
        .unwrap();
    assert_eq!(expired.count, 0);
    let accepted: OffsetDateTime = env
        .session
        .client
        .query_one(
            "SELECT accepted_at FROM openmybot.channel_events WHERE record_id=$1",
            &[&b1],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(expired.next_due, Some(accepted + time::Duration::hours(24)));
    env.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn expiry_notice_insert_failure_rolls_back_whole_statement_and_recovers_with_exact_one_notice()
 {
    let mut env = Env::new().await;
    let coalescing = DispatchCoalescing::default();

    // Two expired events in a prepared batch plus one standalone expired event and one fresh event.
    let batch_oldest = env.message(true, "batch-oldest").await;
    let batch_member = env.message(true, "batch-member").await;
    shift_event(&env.session.client, batch_oldest, "accepted_at", -5.0).await;
    shift_event(&env.session.client, batch_member, "accepted_at", -4.0).await;
    assert_eq!(env.due(coalescing).await.record_id, batch_oldest);
    env.record(
        batch_oldest,
        coalescing,
        DispatchOutcome::RetryUncertain(Duration::from_secs(30)),
    )
    .await;
    let standalone_expired = env.message(false, "standalone-expired").await;
    let fresh = env.message(false, "fresh").await;

    shift_event(
        &env.session.client,
        batch_oldest,
        "accepted_at",
        -TTL.as_secs_f64() - 60.0,
    )
    .await;
    shift_event(
        &env.session.client,
        standalone_expired,
        "accepted_at",
        -TTL.as_secs_f64() - 30.0,
    )
    .await;

    let oldest_batch_before = event(&env.session.client, batch_oldest).await["batch_run_id"]
        .as_str()
        .expect("prepared batch leader retains batch_run_id")
        .to_owned();
    let member_batch_before = event(&env.session.client, batch_member).await["batch_run_id"]
        .as_str()
        .expect("prepared batch member retains batch_run_id")
        .to_owned();

    // Inject a failure mid-CTE on the expiry_notice insert for standalone_expired so even an
    // earlier expiry_notice insert inside the same statement must roll back atomically.
    let fail_key = format!("expiry_notice:{standalone_expired}");
    env.session
        .client
        .batch_execute(&format!(
            "CREATE FUNCTION openmybot.fail_expiry_notice_once() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
                 IF NEW.kind = 'expiry_notice' AND NEW.idempotency_key = '{fail_key}' THEN
                     RAISE EXCEPTION 'injected expiry_notice failure';
                 END IF;
                 RETURN NEW;
             END$$;
             CREATE TRIGGER fail_expiry_notice_trigger
             BEFORE INSERT ON openmybot.deliveries
             FOR EACH ROW EXECUTE FUNCTION openmybot.fail_expiry_notice_once();"
        ))
        .await
        .unwrap();

    match expire_pending(&mut env.session.client, TTL, "NOTICE", deadline()).await {
        Err(omb_store::StoreError::DispatchFailed) => {}
        Ok(_) => panic!("expiry_notice insert failure must fail expire_pending"),
        Err(other) => panic!("unexpected error from failed expiry_notice insert: {other:?}"),
    }

    // Entire SQL statement rolled back: zero events expired, prepared batch intact, zero notices.
    for id in [batch_oldest, batch_member, standalone_expired, fresh] {
        assert_eq!(
            event(&env.session.client, id).await["dispatch_status"],
            "pending",
            "event {id} must stay pending after rolled-back expiry"
        );
    }
    assert_eq!(
        event(&env.session.client, batch_oldest).await["batch_run_id"].as_str(),
        Some(oldest_batch_before.as_str())
    );
    assert_eq!(
        event(&env.session.client, batch_member).await["batch_run_id"].as_str(),
        Some(member_batch_before.as_str())
    );
    let notice_count: i64 = env
        .session
        .client
        .query_one(
            "SELECT count(*) FROM openmybot.deliveries WHERE kind='expiry_notice'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(notice_count, 0);

    // Clear the injected fault and retry: all three expired events commit with one notice each.
    env.session
        .client
        .batch_execute(
            "DROP TRIGGER fail_expiry_notice_trigger ON openmybot.deliveries;
             DROP FUNCTION openmybot.fail_expiry_notice_once();",
        )
        .await
        .unwrap();

    let expired = expire_pending(&mut env.session.client, TTL, "NOTICE", deadline())
        .await
        .unwrap();
    assert_eq!(expired.count, 3);
    for id in [batch_oldest, batch_member, standalone_expired] {
        let row = event(&env.session.client, id).await;
        assert_eq!(row["dispatch_status"], "expired");
        assert!(row["batch_run_id"].is_null());
    }
    assert_eq!(
        event(&env.session.client, fresh).await["dispatch_status"],
        "pending"
    );

    let notices: Vec<(String, String, String)> = env
        .session
        .client
        .query(
            "SELECT idempotency_key, body, status FROM openmybot.deliveries
             WHERE kind='expiry_notice' ORDER BY idempotency_key",
            &[],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect();
    let mut expected = vec![
        (
            format!("expiry_notice:{batch_oldest}"),
            "NOTICE".to_owned(),
            "pending".to_owned(),
        ),
        (
            format!("expiry_notice:{batch_member}"),
            "NOTICE".to_owned(),
            "pending".to_owned(),
        ),
        (
            format!("expiry_notice:{standalone_expired}"),
            "NOTICE".to_owned(),
            "pending".to_owned(),
        ),
    ];
    expected.sort();
    assert_eq!(notices, expected);

    // Re-running after recovery is a no-op with zero duplicate notices.
    assert_eq!(
        expire_pending(&mut env.session.client, TTL, "NOTICE", deadline())
            .await
            .unwrap()
            .count,
        0
    );
    let after_count: i64 = env
        .session
        .client
        .query_one(
            "SELECT count(*) FROM openmybot.deliveries WHERE kind='expiry_notice'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(after_count, 3);
    env.stop().await;
}
