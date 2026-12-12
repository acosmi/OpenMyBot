use omb_store::testkit::{
    Fixture, Session, deadline, insert_event_for_run, insert_host_binding, insert_receiver,
    insert_sender, suspend_binding,
};
use omb_store::{
    ControlTokenStart, DISPATCH_QUEUE_MAX, MSG_TEXT_MAX, MisfirePolicy, NewTimer, NotifyPolicy,
    StoreError, TIMER_LIST_PAGE_SIZE, TimerAdvance, TimerSchedule, TimerStatus, add_timer,
    advance_due_timer, delete_expired, list_timers, migrate, next_timer_at, pause_timer,
    reconfirm_binding, remove_timer, resume_timer, revoke_binding, start_control_token,
};
use time::OffsetDateTime;
use tokio_postgres::Client;
use uuid::Uuid;

async fn setup() -> (Fixture, Session) {
    let mut fixture = Fixture::new().await;
    let mut session = fixture.connect().await;
    migrate(&mut session.client, deadline()).await.unwrap();
    (fixture, session)
}

fn timer(binding_id: Uuid, schedule: TimerSchedule) -> NewTimer {
    NewTimer {
        binding_id,
        name: "Check workspace".to_owned(),
        schedule,
        timezone: "UTC".to_owned(),
        prompt: r"Review \new files.".to_owned(),
        notify_policy: NotifyPolicy::OnSignal,
        misfire_policy: MisfirePolicy::CoalesceLatest,
        max_runs: None,
    }
}

async fn db_time(client: &Client, sql: &str) -> OffsetDateTime {
    client.query_one(sql, &[]).await.unwrap().get(0)
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn list_pages_use_timer_id_cursors_and_reject_oversized_cron_before_insert() {
    let (fixture, session) = setup().await;
    let binding = insert_sender(&session.client, "telegram", "1", "telegram:42", "thread").await;
    let padded_cron = |bytes| format!("*{}* * * *", " ".repeat(bytes - 8));
    assert_eq!(
        add_timer(
            &session.client,
            timer(binding, TimerSchedule::Cron(padded_cron(MSG_TEXT_MAX + 1))),
            deadline(),
        )
        .await
        .unwrap_err(),
        StoreError::TimerCronInvalid,
    );
    assert!(list_timers(&session.client, None).await.unwrap().is_empty());

    let mut expected = Vec::new();
    for _ in 0..(TIMER_LIST_PAGE_SIZE * 2 + 2) {
        let view = add_timer(
            &session.client,
            timer(binding, TimerSchedule::Cron(padded_cron(MSG_TEXT_MAX))),
            deadline(),
        )
        .await
        .unwrap();
        assert_eq!(view.cron_expr.unwrap().len(), MSG_TEXT_MAX);
        expected.push(view.timer_id);
    }
    expected.sort_unstable();
    let first = list_timers(&session.client, None).await.unwrap();
    assert_eq!(first.len(), TIMER_LIST_PAGE_SIZE + 1);
    let second = list_timers(
        &session.client,
        Some(first[TIMER_LIST_PAGE_SIZE - 1].timer_id),
    )
    .await
    .unwrap();
    assert_eq!(second.len(), TIMER_LIST_PAGE_SIZE + 1);
    let third = list_timers(
        &session.client,
        Some(second[TIMER_LIST_PAGE_SIZE - 1].timer_id),
    )
    .await
    .unwrap();
    assert_eq!(third.len(), 2);
    let actual: Vec<_> = first[..TIMER_LIST_PAGE_SIZE]
        .iter()
        .chain(&second[..TIMER_LIST_PAGE_SIZE])
        .chain(&third)
        .map(|view| view.timer_id)
        .collect();
    assert_eq!(actual, expected);
    session.close().await;
    fixture.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn cron_coalesces_four_missed_slots_once_and_sets_the_next_future_slot() {
    let (fixture, mut session) = setup().await;
    let binding = insert_sender(&session.client, "telegram", "1", "telegram:42", "thread").await;
    let latest = db_time(
        &session.client,
        "SELECT date_trunc('minute', statement_timestamp(), 'UTC')",
    )
    .await;
    let created = add_timer(
        &session.client,
        timer(binding, TimerSchedule::Cron("* * * * *".to_owned())),
        deadline(),
    )
    .await
    .unwrap();
    let missed = latest - time::Duration::minutes(3);
    session
        .client
        .execute(
            "UPDATE openmybot.timers SET next_fire_at=$2 WHERE timer_id=$1",
            &[&created.timer_id, &missed],
        )
        .await
        .unwrap();
    assert_eq!(
        advance_due_timer(&mut session.client, deadline())
            .await
            .unwrap(),
        TimerAdvance::Fired
    );
    let completed = list_timers(&session.client, None).await.unwrap().remove(0);
    assert_eq!(completed.status, TimerStatus::Active);
    assert_eq!(completed.fired_count, 1);
    let last = completed.last_fired_at.unwrap();
    assert!(last >= latest);
    assert_eq!(
        next_timer_at(&session.client).await.unwrap(),
        Some(last + time::Duration::minutes(1))
    );
    let fired = session
        .client
        .query_one("SELECT event_key,occurred_at FROM openmybot.channel_events WHERE event_type='timer.fired'", &[])
        .await
        .unwrap();
    assert_eq!(
        fired.get::<_, String>(0),
        format!("timer:{}:{}", created.timer_id, last.unix_timestamp())
    );
    assert_eq!(fired.get::<_, OffsetDateTime>(1), last);
    session.close().await;
    fixture.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn one_shot_rolls_back_event_with_its_state_and_replays_the_same_slot_once() {
    let (fixture, mut session) = setup().await;
    let inserted = insert_sender(&session.client, "telegram", "1", "telegram:42", "thread").await;
    let binding = Uuid::from_u128(11);
    session
        .client
        .execute(
            "UPDATE openmybot.channel_bindings SET binding_id=$2 WHERE binding_id=$1",
            &[&inserted, &binding],
        )
        .await
        .unwrap();
    let created = add_timer(
        &session.client,
        timer(binding, TimerSchedule::OneShot(OffsetDateTime::UNIX_EPOCH)),
        deadline(),
    )
    .await
    .unwrap();
    let id = Uuid::from_u128(10);
    session
        .client
        .execute(
            "UPDATE openmybot.timers SET timer_id=$2 WHERE timer_id=$1",
            &[&created.timer_id, &id],
        )
        .await
        .unwrap();
    session.client.batch_execute(
        "ALTER TABLE openmybot.timers ADD CONSTRAINT test_rollback CHECK (fired_count=0);
         INSERT INTO openmybot.channel_events(record_id,record_kind,channel_kind,source_key,event_key,event_type,accepted_at,disposition)
         VALUES(gen_random_uuid(),'event','telegram','1','platform-1','telegram.message','2020-01-01 00:00:00+00','rejected_malformed')",
    ).await.unwrap();
    assert_eq!(
        advance_due_timer(&mut session.client, deadline()).await,
        Err(omb_store::StoreError::TimerFailed)
    );
    assert_eq!(
        next_timer_at(&session.client).await.unwrap(),
        Some(OffsetDateTime::UNIX_EPOCH)
    );
    assert!(
        session
            .client
            .query_opt(
                "SELECT 1 FROM openmybot.channel_events WHERE event_type='timer.fired'",
                &[]
            )
            .await
            .unwrap()
            .is_none()
    );
    session
        .client
        .batch_execute("ALTER TABLE openmybot.timers DROP CONSTRAINT test_rollback")
        .await
        .unwrap();

    assert_eq!(
        advance_due_timer(&mut session.client, deadline())
            .await
            .unwrap(),
        TimerAdvance::Fired
    );
    let event = session
        .client
        .query_one(
            "SELECT record_id,channel_kind,source_key,event_key,sender_key,chat_key,disposition,
                text,text_sha256,run_id,thread_id,dispatch_status,binding_id
         FROM openmybot.channel_events WHERE event_type='timer.fired'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        event.get::<_, Uuid>(0).to_string(),
        "3420e2af-8060-5602-9cc0-d961d8a729bc"
    );
    assert_eq!(event.get::<_, &str>(1), "telegram");
    assert_eq!(event.get::<_, &str>(2), "1");
    assert_eq!(event.get::<_, String>(3), format!("timer:{id}:0"));
    assert_eq!(event.get::<_, &str>(4), "telegram:42");
    assert_eq!(event.get::<_, &str>(5), "telegram:42");
    assert_eq!(event.get::<_, &str>(6), "accepted_message");
    assert_eq!(event.get::<_, &str>(7), created.prompt);
    assert_eq!(
        event.get::<_, Vec<u8>>(8),
        <sha2::Sha256 as sha2::Digest>::digest(created.prompt.as_bytes()).to_vec()
    );
    assert_eq!(
        event.get::<_, &str>(9),
        "ff8166ef-c13e-5bbd-95a9-a4b00704e6b5"
    );
    assert_eq!(event.get::<_, &str>(10), "thread");
    assert_eq!(event.get::<_, &str>(11), "pending");
    assert_eq!(event.get::<_, Uuid>(12), binding);
    let (last_key, _) = omb_store::latest_event(
        &session.client,
        &omb_store::ChannelKind::from_static("telegram"),
        "1",
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(last_key, "platform-1");

    // Simulate a retried slot while keeping its committed event.
    session
        .client
        .execute(
            "UPDATE openmybot.timers SET status='active',next_fire_at=$1 WHERE timer_id=$2",
            &[&OffsetDateTime::UNIX_EPOCH, &id],
        )
        .await
        .unwrap();
    assert_eq!(
        advance_due_timer(&mut session.client, deadline())
            .await
            .unwrap(),
        TimerAdvance::Advanced
    );
    assert_eq!(
        advance_due_timer(&mut session.client, deadline())
            .await
            .unwrap(),
        TimerAdvance::Idle
    );
    let view = list_timers(&session.client, None).await.unwrap().remove(0);
    assert_eq!(view.fired_count, 1);
    assert_eq!(view.last_fired_at, Some(OffsetDateTime::UNIX_EPOCH));
    assert_eq!(view.status, TimerStatus::Completed);
    assert_eq!(view.next_fire_at, None);
    assert_eq!(
        session
            .client
            .query(
                "SELECT 1 FROM openmybot.channel_events WHERE event_type='timer.fired'",
                &[]
            )
            .await
            .unwrap()
            .len(),
        1
    );
    session.close().await;
    fixture.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn skip_discards_old_slots_and_max_runs_completes_cron() {
    let (fixture, mut session) = setup().await;
    let binding = insert_sender(&session.client, "telegram", "1", "telegram:42", "thread").await;
    let old = OffsetDateTime::UNIX_EPOCH;
    let mut stale_one_shot = timer(binding, TimerSchedule::OneShot(old));
    stale_one_shot.misfire_policy = MisfirePolicy::Skip;
    let stale = add_timer(&session.client, stale_one_shot, deadline())
        .await
        .unwrap();
    let mut skipped_cron = timer(binding, TimerSchedule::Cron("* * * * *".to_owned()));
    skipped_cron.misfire_policy = MisfirePolicy::Skip;
    let skipped = add_timer(&session.client, skipped_cron, deadline())
        .await
        .unwrap();
    let mut limited_cron = timer(binding, TimerSchedule::Cron("* * * * *".to_owned()));
    limited_cron.max_runs = Some(1);
    let limited = add_timer(&session.client, limited_cron, deadline())
        .await
        .unwrap();
    session
        .client
        .execute(
            "UPDATE openmybot.timers SET next_fire_at=$2 WHERE timer_id=$1",
            &[&skipped.timer_id, &(old + time::Duration::minutes(1))],
        )
        .await
        .unwrap();
    session
        .client
        .execute(
            "UPDATE openmybot.timers SET next_fire_at=$2 WHERE timer_id=$1",
            &[&limited.timer_id, &(old + time::Duration::minutes(2))],
        )
        .await
        .unwrap();

    let clock = db_time(&session.client, "SELECT statement_timestamp()").await;
    for outcome in [
        TimerAdvance::Advanced,
        TimerAdvance::Advanced,
        TimerAdvance::Fired,
    ] {
        assert_eq!(
            advance_due_timer(&mut session.client, deadline())
                .await
                .unwrap(),
            outcome
        );
    }
    let timers = list_timers(&session.client, None).await.unwrap();
    let one_shot = timers
        .iter()
        .find(|view| view.timer_id == stale.timer_id)
        .unwrap();
    assert_eq!(
        (one_shot.status, one_shot.fired_count, one_shot.next_fire_at),
        (TimerStatus::Completed, 0, None)
    );
    let cron = timers
        .iter()
        .find(|view| view.timer_id == skipped.timer_id)
        .unwrap();
    assert_eq!(
        (cron.status, cron.fired_count, cron.last_fired_at),
        (TimerStatus::Active, 0, None)
    );
    assert!(cron.next_fire_at.unwrap() > clock);
    let completed = timers
        .iter()
        .find(|view| view.timer_id == limited.timer_id)
        .unwrap();
    assert_eq!(
        (
            completed.status,
            completed.fired_count,
            completed.next_fire_at
        ),
        (TimerStatus::Completed, 1, None)
    );
    assert_eq!(
        session
            .client
            .query(
                "SELECT 1 FROM openmybot.channel_events WHERE event_type='timer.fired'",
                &[]
            )
            .await
            .unwrap()
            .len(),
        1
    );

    remove_timer(&session.client, skipped.timer_id, deadline())
        .await
        .unwrap();
    let mut recent = timer(
        binding,
        TimerSchedule::OneShot(
            db_time(
                &session.client,
                "SELECT statement_timestamp()-interval '1 second'",
            )
            .await,
        ),
    );
    recent.misfire_policy = MisfirePolicy::Skip;
    let recent = add_timer(&session.client, recent, deadline())
        .await
        .unwrap();
    assert_eq!(
        advance_due_timer(&mut session.client, deadline())
            .await
            .unwrap(),
        TimerAdvance::Fired
    );
    assert_eq!(
        list_timers(&session.client, None)
            .await
            .unwrap()
            .into_iter()
            .find(|timer| timer.timer_id == recent.timer_id)
            .unwrap()
            .fired_count,
        1
    );

    session.close().await;
    fixture.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn scan_skips_a_full_sender_and_a_locked_timer_without_exceeding_capacity() {
    let (mut fixture, mut session) = setup().await;
    let full = insert_sender(
        &session.client,
        "telegram",
        "1",
        "telegram:42",
        "thread-full",
    )
    .await;
    let locked = insert_sender(&session.client, "feishu", "2", "feishu:42", "thread-locked").await;
    let ready = insert_sender(
        &session.client,
        "fixture",
        "3",
        "fixture:42",
        "thread-ready",
    )
    .await;
    let epoch = OffsetDateTime::UNIX_EPOCH;
    let full_timer = add_timer(
        &session.client,
        timer(full, TimerSchedule::OneShot(epoch)),
        deadline(),
    )
    .await
    .unwrap();
    let locked_timer = add_timer(
        &session.client,
        timer(
            locked,
            TimerSchedule::OneShot(epoch + time::Duration::seconds(1)),
        ),
        deadline(),
    )
    .await
    .unwrap();
    add_timer(
        &session.client,
        timer(
            ready,
            TimerSchedule::OneShot(epoch + time::Duration::seconds(2)),
        ),
        deadline(),
    )
    .await
    .unwrap();
    let mut pending = None;
    for index in 0..DISPATCH_QUEUE_MAX {
        pending = Some(
            insert_event_for_run(
                &session.client,
                full,
                &format!("queued-{index}"),
                "thread-full",
                "pending",
            )
            .await,
        );
    }

    let mut holder = fixture.connect().await;
    let lock = holder.client.transaction().await.unwrap();
    lock.query_one(
        "SELECT 1 FROM openmybot.timers WHERE timer_id=$1 FOR UPDATE",
        &[&locked_timer.timer_id],
    )
    .await
    .unwrap();
    assert_eq!(
        advance_due_timer(&mut session.client, deadline())
            .await
            .unwrap(),
        TimerAdvance::Fired
    );
    let last = session
        .client
        .query_one(
            "SELECT binding_id FROM openmybot.channel_events WHERE event_type='timer.fired'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(last.get::<_, Uuid>(0), ready);
    assert_eq!(
        advance_due_timer(&mut session.client, deadline())
            .await
            .unwrap(),
        TimerAdvance::Idle
    );
    lock.commit().await.unwrap();

    let (first, second) = tokio::join!(
        advance_due_timer(&mut session.client, deadline()),
        advance_due_timer(&mut holder.client, deadline())
    );
    let first = first.unwrap();
    let second = second.unwrap();
    assert!(matches!(
        (first, second),
        (TimerAdvance::Fired, TimerAdvance::Idle) | (TimerAdvance::Idle, TimerAdvance::Fired)
    ));
    let held = list_timers(&session.client, None)
        .await
        .unwrap()
        .into_iter()
        .find(|view| view.timer_id == full_timer.timer_id)
        .unwrap();
    assert_eq!(held.status, TimerStatus::Active);
    assert_eq!(held.next_fire_at, Some(epoch));
    assert_eq!(held.fired_count, 0);

    session
        .client
        .execute(
            "UPDATE openmybot.channel_events SET dispatch_status='cancelled' WHERE record_id=$1",
            &[&pending.unwrap()],
        )
        .await
        .unwrap();
    assert_eq!(
        advance_due_timer(&mut session.client, deadline())
            .await
            .unwrap(),
        TimerAdvance::Fired
    );
    let count = session.client.query_one("SELECT count(*) FROM openmybot.channel_events WHERE binding_id=$1 AND dispatch_status='pending'", &[&full]).await.unwrap();
    assert_eq!(count.get::<_, i64>(0), DISPATCH_QUEUE_MAX);
    holder.close().await;
    session.close().await;
    fixture.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn crud_validates_timer_inputs_and_keeps_the_paused_slot() {
    let (fixture, mut session) = setup().await;
    let sender = insert_sender(&session.client, "telegram", "1", "telegram:42", "thread").await;
    let receiver = insert_receiver(&session.client, "telegram", "1").await;
    let host = insert_host_binding(&session.client, "/workspace").await;
    let missing = Uuid::now_v7();
    let epoch = OffsetDateTime::UNIX_EPOCH;
    for (id, error) in [
        (receiver, StoreError::BindingStateInvalid),
        (host, StoreError::BindingStateInvalid),
        (missing, StoreError::BindingNotFound),
    ] {
        assert_eq!(
            add_timer(
                &session.client,
                timer(id, TimerSchedule::OneShot(epoch)),
                deadline()
            )
            .await
            .unwrap_err(),
            error
        );
    }
    for (name, prompt, max_runs) in [
        ("é".repeat(65), "prompt".to_owned(), None),
        ("".to_owned(), "prompt".to_owned(), None),
        ("name".to_owned(), "".to_owned(), None),
        ("name".to_owned(), "hi\0there".to_owned(), None),
        ("name".to_owned(), "é".repeat(2049), None),
        ("name".to_owned(), "prompt".to_owned(), Some(0)),
    ] {
        let mut input = timer(sender, TimerSchedule::OneShot(epoch));
        input.name = name;
        input.prompt = prompt;
        input.max_runs = max_runs;
        assert_eq!(
            add_timer(&session.client, input, deadline())
                .await
                .unwrap_err(),
            StoreError::TimerInvalid
        );
    }
    let mut wrong_zone = timer(sender, TimerSchedule::OneShot(epoch));
    wrong_zone.timezone = "Mars/Olympus".to_owned();
    assert_eq!(
        add_timer(&session.client, wrong_zone, deadline())
            .await
            .unwrap_err(),
        StoreError::TimerTimezoneInvalid
    );
    assert_eq!(
        add_timer(
            &session.client,
            timer(sender, TimerSchedule::Cron("60 * * * *".into())),
            deadline()
        )
        .await
        .unwrap_err(),
        StoreError::TimerCronInvalid,
    );
    assert!(list_timers(&session.client, None).await.unwrap().is_empty());

    let mut valid = timer(sender, TimerSchedule::OneShot(epoch));
    valid.name = "é".repeat(64);
    valid.prompt = "é".repeat(2048);
    valid.notify_policy = NotifyPolicy::Silent;
    let created = add_timer(&session.client, valid, deadline()).await.unwrap();
    assert_eq!(created.notify_policy, NotifyPolicy::Silent);
    assert_eq!(created.status, TimerStatus::Active);
    let paused = pause_timer(&session.client, created.timer_id, deadline())
        .await
        .unwrap();
    assert_eq!(paused.status, TimerStatus::Paused);
    assert_eq!(paused.next_fire_at, Some(epoch));
    assert_eq!(next_timer_at(&session.client).await.unwrap(), None);
    assert_eq!(
        advance_due_timer(&mut session.client, deadline())
            .await
            .unwrap(),
        TimerAdvance::Idle
    );
    let resumed = resume_timer(&session.client, created.timer_id, deadline())
        .await
        .unwrap();
    assert_eq!(resumed.status, TimerStatus::Active);
    assert_eq!(resumed.next_fire_at, Some(epoch));
    assert_eq!(
        advance_due_timer(&mut session.client, deadline())
            .await
            .unwrap(),
        TimerAdvance::Fired
    );
    assert_eq!(
        pause_timer(&session.client, created.timer_id, deadline())
            .await
            .unwrap_err(),
        StoreError::TimerStateInvalid
    );
    assert_eq!(
        resume_timer(&session.client, created.timer_id, deadline())
            .await
            .unwrap_err(),
        StoreError::TimerStateInvalid
    );
    remove_timer(&session.client, created.timer_id, deadline())
        .await
        .unwrap();
    assert_eq!(
        remove_timer(&session.client, created.timer_id, deadline()).await,
        Err(StoreError::TimerNotFound)
    );
    assert_eq!(
        pause_timer(&session.client, created.timer_id, deadline())
            .await
            .unwrap_err(),
        StoreError::TimerNotFound
    );
    assert_eq!(
        resume_timer(&session.client, created.timer_id, deadline())
            .await
            .unwrap_err(),
        StoreError::TimerNotFound
    );
    assert!(list_timers(&session.client, None).await.unwrap().is_empty());
    session.close().await;
    fixture.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn inactive_revoked_and_restored_senders_pause_timers_and_completed_rows_age_out() {
    let (fixture, mut session) = setup().await;
    let telegram = insert_sender(&session.client, "telegram", "1", "telegram:42", "thread-a").await;
    let receiver = insert_receiver(&session.client, "telegram", "1").await;
    let feishu = insert_sender(&session.client, "feishu", "2", "feishu:42", "thread-b").await;
    let disconnected =
        insert_sender(&session.client, "fixture", "3", "fixture:42", "thread-c").await;
    let epoch = OffsetDateTime::UNIX_EPOCH;
    let future = db_time(
        &session.client,
        "SELECT statement_timestamp()+interval '1 day'",
    )
    .await;
    let completed = add_timer(
        &session.client,
        timer(telegram, TimerSchedule::OneShot(epoch)),
        deadline(),
    )
    .await
    .unwrap();
    assert_eq!(
        advance_due_timer(&mut session.client, deadline())
            .await
            .unwrap(),
        TimerAdvance::Fired
    );
    let revoked = add_timer(
        &session.client,
        timer(telegram, TimerSchedule::OneShot(future)),
        deadline(),
    )
    .await
    .unwrap();
    let restored = add_timer(
        &session.client,
        timer(feishu, TimerSchedule::OneShot(future)),
        deadline(),
    )
    .await
    .unwrap();
    let inactive = add_timer(
        &session.client,
        timer(disconnected, TimerSchedule::OneShot(epoch)),
        deadline(),
    )
    .await
    .unwrap();
    suspend_binding(&session.client, disconnected).await;
    assert_eq!(
        advance_due_timer(&mut session.client, deadline())
            .await
            .unwrap(),
        TimerAdvance::Advanced
    );
    let paused = list_timers(&session.client, None)
        .await
        .unwrap()
        .into_iter()
        .find(|view| view.timer_id == inactive.timer_id)
        .unwrap();
    assert_eq!(paused.fired_count, 0);
    assert_eq!(paused.status, TimerStatus::Paused);
    assert_eq!(
        add_timer(
            &session.client,
            timer(disconnected, TimerSchedule::OneShot(future)),
            deadline()
        )
        .await
        .unwrap_err(),
        StoreError::BindingStateInvalid
    );
    revoke_binding(&mut session.client, receiver, deadline())
        .await
        .unwrap();
    assert_eq!(
        resume_timer(&session.client, revoked.timer_id, deadline())
            .await
            .unwrap_err(),
        StoreError::BindingStateInvalid
    );
    let before_restore = list_timers(&session.client, None).await.unwrap();
    assert_eq!(
        before_restore
            .iter()
            .find(|view| view.timer_id == revoked.timer_id)
            .unwrap()
            .status,
        TimerStatus::Paused
    );
    assert_eq!(
        before_restore
            .iter()
            .find(|view| view.timer_id == restored.timer_id)
            .unwrap()
            .status,
        TimerStatus::Active
    );

    let token = |sequence| ControlTokenStart {
        token_id: Uuid::now_v7(),
        token_sha256: [sequence; 32],
        daemon_pid: 4321,
        engine_pin: "0123456789abcdef0123456789abcdef01234567",
        omb_version: "0.0.0",
    };
    assert!(
        !start_control_token(&mut session.client, token(1), deadline())
            .await
            .unwrap()
            .restore_detected
    );
    session
        .client
        .batch_execute("UPDATE openmybot.control_tokens SET pg_timeline_id=pg_timeline_id+1")
        .await
        .unwrap();
    assert!(
        start_control_token(&mut session.client, token(2), deadline())
            .await
            .unwrap()
            .restore_detected
    );
    assert_eq!(next_timer_at(&session.client).await.unwrap(), None);
    assert_eq!(
        resume_timer(&session.client, restored.timer_id, deadline())
            .await
            .unwrap_err(),
        StoreError::BindingStateInvalid
    );
    reconfirm_binding(&mut session.client, feishu, 2, deadline())
        .await
        .unwrap();
    assert_eq!(next_timer_at(&session.client).await.unwrap(), None);
    assert_eq!(
        resume_timer(&session.client, restored.timer_id, deadline())
            .await
            .unwrap()
            .next_fire_at,
        Some(future)
    );

    let retention = std::time::Duration::from_secs(30 * 24 * 3600);
    delete_expired(&session.client, retention).await.unwrap();
    assert!(
        list_timers(&session.client, None)
            .await
            .unwrap()
            .iter()
            .any(|view| view.timer_id == completed.timer_id)
    );
    session
        .client
        .batch_execute(
            "UPDATE openmybot.timers SET updated_at=statement_timestamp()-interval '31 days'",
        )
        .await
        .unwrap();
    delete_expired(&session.client, retention).await.unwrap();
    let retained = list_timers(&session.client, None).await.unwrap();
    assert_eq!(retained.len(), 3);
    assert!(
        !retained
            .iter()
            .any(|view| view.timer_id == completed.timer_id)
    );
    assert!(
        retained
            .iter()
            .any(|view| view.timer_id == revoked.timer_id && view.status == TimerStatus::Paused)
    );
    assert!(
        retained
            .iter()
            .any(|view| view.timer_id == restored.timer_id && view.status == TimerStatus::Active)
    );
    session.close().await;
    fixture.stop().await;
}
