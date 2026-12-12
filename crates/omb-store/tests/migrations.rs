use omb_store::testkit::{Fixture, deadline, insert_event_for_run, insert_sender};
use omb_store::{
    Claim, DispatchCoalescing, DispatchOutcome, MigrationReport, StoreError, claim_dispatch,
    lock_dispatch, migrate, record_dispatch,
};
use sha2::{Digest, Sha256};

const MIGRATIONS: &[(i32, &str, &[u8])] = &[
    (
        1,
        "omb_0001_initial.sql",
        include_bytes!("../migrations/omb_0001_initial.sql"),
    ),
    (
        2,
        "omb_0002_open_channel_kind.sql",
        include_bytes!("../migrations/omb_0002_open_channel_kind.sql"),
    ),
    (
        3,
        "omb_0003_hosts.sql",
        include_bytes!("../migrations/omb_0003_hosts.sql"),
    ),
    (
        4,
        "omb_0004_hosts_r7.sql",
        include_bytes!("../migrations/omb_0004_hosts_r7.sql"),
    ),
    (
        5,
        "omb_0005_event_coalescing.sql",
        include_bytes!("../migrations/omb_0005_event_coalescing.sql"),
    ),
    (
        6,
        "omb_0006_timers.sql",
        include_bytes!("../migrations/omb_0006_timers.sql"),
    ),
    (
        7,
        "omb_0007_outbox_policy.sql",
        include_bytes!("../migrations/omb_0007_outbox_policy.sql"),
    ),
];

async fn seed_version(client: &tokio_postgres::Client, version: usize) {
    client.batch_execute("CREATE SCHEMA openmybot; CREATE TABLE openmybot.omb_migrations(version integer PRIMARY KEY,name text NOT NULL,sha256 bytea NOT NULL CHECK(octet_length(sha256)=32),applied_at timestamptz NOT NULL)").await.unwrap();
    for &(version, name, sql) in &MIGRATIONS[..version] {
        client
            .batch_execute(std::str::from_utf8(sql).unwrap())
            .await
            .unwrap();
        client
            .execute(
                "INSERT INTO openmybot.omb_migrations VALUES($1,$2,$3,statement_timestamp())",
                &[&version, &name, &Sha256::digest(sql).to_vec()],
            )
            .await
            .unwrap();
    }
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn bootstrap_creates_exact_version_records() {
    let mut fixture = Fixture::new().await;
    let mut session = fixture.connect().await;
    let result = migrate(&mut session.client, deadline()).await.unwrap();
    assert_eq!(result.applied_count, 7);
    assert_eq!(result.current_version, 7);
    let rows=session.client.query("SELECT version,name,sha256,applied_at<=statement_timestamp() FROM openmybot.omb_migrations ORDER BY version",&[]).await.unwrap();
    assert_eq!(rows.len(), 7);
    for (row, &(version, name, sql)) in rows.iter().zip(MIGRATIONS) {
        assert_eq!(row.get::<_, i32>(0), version);
        assert_eq!(row.get::<_, String>(1), name);
        assert_eq!(row.get::<_, Vec<u8>>(2), Sha256::digest(sql).to_vec());
        assert!(row.get::<_, bool>(3));
    }
    session.close().await;
    fixture.stop().await;
}
#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn second_start_is_idempotent_without_new_migration_rows() {
    let mut fixture = Fixture::new().await;
    let mut session = fixture.connect().await;
    migrate(&mut session.client, deadline()).await.unwrap();
    let before = session
        .client
        .query_one(
            "SELECT json_agg(m ORDER BY m.version)::text FROM openmybot.omb_migrations m",
            &[],
        )
        .await
        .unwrap()
        .get::<_, String>(0);
    assert_eq!(
        migrate(&mut session.client, deadline())
            .await
            .unwrap()
            .applied_count,
        0
    );
    let after = session
        .client
        .query_one(
            "SELECT json_agg(m ORDER BY m.version)::text FROM openmybot.omb_migrations m",
            &[],
        )
        .await
        .unwrap()
        .get::<_, String>(0);
    assert_eq!(before, after);
    session.close().await;
    fixture.stop().await;
}
#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn modified_applied_digest_is_rejected_without_mutation() {
    let mut fixture = Fixture::new().await;
    let mut session = fixture.connect().await;
    migrate(&mut session.client, deadline()).await.unwrap();
    session
        .client
        .batch_execute("UPDATE openmybot.omb_migrations SET sha256=decode(repeat('00',32),'hex')")
        .await
        .unwrap();
    let before = session
        .client
        .query_one(
            "SELECT json_agg(m ORDER BY m.version)::text FROM openmybot.omb_migrations m",
            &[],
        )
        .await
        .unwrap()
        .get::<_, String>(0);
    assert_eq!(
        migrate(&mut session.client, deadline()).await.unwrap_err(),
        StoreError::MigrationDrift
    );
    let after = session
        .client
        .query_one(
            "SELECT json_agg(m ORDER BY m.version)::text FROM openmybot.omb_migrations m",
            &[],
        )
        .await
        .unwrap()
        .get::<_, String>(0);
    assert_eq!(before, after);
    session.close().await;
    fixture.stop().await;
}
#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn unknown_database_version_is_rejected_without_mutation() {
    let mut fixture = Fixture::new().await;
    let mut session = fixture.connect().await;
    migrate(&mut session.client, deadline()).await.unwrap();
    session.client.batch_execute("INSERT INTO openmybot.omb_migrations VALUES(8,'fixture-newer',decode(repeat('11',32),'hex'),statement_timestamp())").await.unwrap();
    assert_eq!(
        migrate(&mut session.client, deadline()).await.unwrap_err(),
        StoreError::SchemaNewer
    );
    assert_eq!(
        session
            .client
            .query_one("SELECT count(*)::bigint FROM openmybot.omb_migrations", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        8
    );
    session.close().await;
    fixture.stop().await;
}
#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn failed_migration_rolls_back_ddl_and_version_record() {
    let mut fixture = Fixture::new().await;
    let mut session = fixture.connect().await;
    session
        .client
        .batch_execute(
            "CREATE SCHEMA openmybot; CREATE TABLE openmybot.channel_bindings(sentinel text)",
        )
        .await
        .unwrap();
    assert_eq!(
        migrate(&mut session.client, deadline()).await.unwrap_err(),
        StoreError::MigrationFailed
    );
    let names: Vec<String> = session
        .client
        .query(
            "SELECT tablename FROM pg_tables WHERE schemaname='openmybot' ORDER BY tablename",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(names, ["channel_bindings", "omb_migrations"]);
    assert_eq!(
        session
            .client
            .query_one("SELECT count(*)::bigint FROM openmybot.omb_migrations", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        0
    );
    session
        .client
        .batch_execute("DROP TABLE openmybot.channel_bindings")
        .await
        .unwrap();
    assert_eq!(
        migrate(&mut session.client, deadline())
            .await
            .unwrap()
            .applied_count,
        7
    );
    session.close().await;
    fixture.stop().await;
}
#[tokio::test]
#[ignore = "own PG17.11; ten fresh clusters; serial"]
async fn concurrent_migrators_apply_once_under_transaction_lock() {
    let mut blocked = Fixture::new().await;
    let mut candidate = blocked.connect().await;
    let holder = blocked.connect().await;
    holder.client.batch_execute("BEGIN").await.unwrap();
    holder
        .client
        .query_one("SELECT pg_advisory_xact_lock(8752007243381909980)", &[])
        .await
        .unwrap();
    let limit = tokio::time::Instant::now() + std::time::Duration::from_millis(50);
    assert_eq!(
        migrate(&mut candidate.client, limit).await.unwrap_err(),
        StoreError::MigrationFailed
    );
    holder.client.batch_execute("ROLLBACK").await.unwrap();
    assert_eq!(
        candidate
            .client
            .query_one(
                "SELECT count(*)::bigint FROM pg_tables WHERE schemaname='openmybot'",
                &[]
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
        0
    );
    assert_eq!(
        migrate(&mut candidate.client, deadline())
            .await
            .unwrap()
            .applied_count,
        7
    );
    candidate.close().await;
    holder.close().await;
    blocked.stop().await;

    for _ in 0..10 {
        let mut fixture = Fixture::new().await;
        let mut a = fixture.connect().await;
        let mut b = fixture.connect().await;
        let (x, y) = tokio::join!(
            migrate(&mut a.client, deadline()),
            migrate(&mut b.client, deadline())
        );
        assert_eq!(x.unwrap().applied_count + y.unwrap().applied_count, 7);
        assert_eq!(
            a.client
                .query_one("SELECT count(*)::bigint FROM openmybot.omb_migrations", &[])
                .await
                .unwrap()
                .get::<_, i64>(0),
            7
        );
        a.close().await;
        b.close().await;
        fixture.stop().await;
    }
}
#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn upgrade_from_version_two_applies_the_third_and_fills_host_kind() {
    let mut fixture = Fixture::new().await;
    let mut session = fixture.connect().await;
    seed_version(&session.client, 2).await;
    // One binding of each kind as version 2 holds them.
    session.client.batch_execute("INSERT INTO openmybot.channel_bindings(binding_id,binding_kind,channel_kind,source_key,credential_envelope,status,created_at) VALUES('00000000-0000-0000-0000-000000000001','receiver','telegram','1','envelope','active',statement_timestamp()); INSERT INTO openmybot.channel_bindings(binding_id,binding_kind,channel_kind,source_key,sender_key,workspace_dir,granted_generation,status,created_at) VALUES('00000000-0000-0000-0000-000000000002','host','host','crabcode','host:crabcode','/workspace',1,'active',statement_timestamp()); INSERT INTO openmybot.channel_bindings(binding_id,binding_kind,channel_kind,source_key,pairing_code_hash,pairing_expires_at,workspace_dir,thread_id,granted_generation,status,created_at) VALUES('00000000-0000-0000-0000-000000000003','sender','telegram','1',decode(repeat('aa',32),'hex'),statement_timestamp(),'/workspace','thread',1,'pending',statement_timestamp())").await.unwrap();
    let result = migrate(&mut session.client, deadline()).await.unwrap();
    assert_eq!(result.applied_count, 5);
    assert_eq!(result.current_version, 7);
    let kinds: Vec<(String, Option<String>)> = session
        .client
        .query(
            "SELECT binding_kind,host_kind FROM openmybot.channel_bindings ORDER BY binding_id",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    assert_eq!(
        kinds,
        [
            ("receiver".to_owned(), None),
            ("host".to_owned(), Some("crabcode".to_owned())),
            ("sender".to_owned(), Some("crabcode".to_owned())),
        ]
    );
    session.close().await;
    fixture.stop().await;
}
#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn upgrade_from_version_three_settles_live_claude_and_pi_and_preserves_terminal_rows() {
    let mut fixture = Fixture::new().await;
    let mut session = fixture.connect().await;
    seed_version(&session.client, 3).await;
    // Seed live claude/pi bindings, historical terminal claude/pi bindings, and active crabcode/dsh bindings.
    session.client.batch_execute(
        "INSERT INTO openmybot.channel_bindings(binding_id,binding_kind,channel_kind,source_key,sender_key,host_kind,workspace_dir,granted_generation,revision,status,created_at,activated_at) VALUES
         ('00000000-0000-0000-0000-000000000001','host','host','claude','host:claude','claude','/ws/c',1,2,'active',statement_timestamp(),statement_timestamp()),
         ('00000000-0000-0000-0000-000000000002','host','host','pi','host:pi','pi','/ws/p',1,3,'suspended',statement_timestamp(),statement_timestamp()),
         ('00000000-0000-0000-0000-000000000003','host','host','crabcode','host:crabcode','crabcode','/ws/k',1,1,'active',statement_timestamp(),statement_timestamp()),
         ('00000000-0000-0000-0000-000000000004','host','host','dsh','host:dsh','dsh','/ws/d',1,1,'active',statement_timestamp(),statement_timestamp());
         INSERT INTO openmybot.channel_bindings(binding_id,binding_kind,channel_kind,source_key,host_kind,pairing_code_hash,pairing_expires_at,workspace_dir,thread_id,granted_generation,revision,status,created_at) VALUES
         ('00000000-0000-0000-0000-000000000005','sender','telegram','1','claude',decode(repeat('aa',32),'hex'),statement_timestamp()+interval '10 minutes','/ws/s','t-c',1,0,'pending',statement_timestamp());
         INSERT INTO openmybot.channel_bindings(binding_id,binding_kind,channel_kind,source_key,sender_key,chat_key,host_kind,workspace_dir,thread_id,granted_generation,revision,status,created_at,activated_at) VALUES
         ('00000000-0000-0000-0000-000000000006','sender','feishu','1','feishu:1','feishu:1','pi','/ws/s2','t-p',1,4,'active',statement_timestamp(),statement_timestamp());
         INSERT INTO openmybot.channel_bindings(binding_id,binding_kind,channel_kind,source_key,sender_key,host_kind,workspace_dir,granted_generation,revision,status,status_reason,created_at,ended_at) VALUES
         ('00000000-0000-0000-0000-000000000007','host','host','claude','host:claude','claude','/ws/hist-c',1,5,'revoked','owner_revoked',statement_timestamp()-interval '1 day',statement_timestamp()-interval '1 hour'),
         ('00000000-0000-0000-0000-000000000008','host','host','pi','host:pi','pi','/ws/hist-p',1,2,'revoked','owner_revoked',statement_timestamp()-interval '1 day',statement_timestamp()-interval '1 hour');
         INSERT INTO openmybot.channel_events(record_id,record_kind,channel_kind,source_key,event_key,accepted_at,binding_id,disposition,text,text_sha256,run_id,thread_id,dispatch_status) VALUES
         ('00000000-0000-0000-0000-000000000101','event','host','claude','op:c1',statement_timestamp(),'00000000-0000-0000-0000-000000000001','accepted_message','hi',decode(repeat('11',32),'hex'),'run-c1','t-c1','pending'),
         ('00000000-0000-0000-0000-000000000102','event','feishu','1','ev:p1',statement_timestamp(),'00000000-0000-0000-0000-000000000006','accepted_message','hi',decode(repeat('11',32),'hex'),'run-p1','t-p','pending'),
         ('00000000-0000-0000-0000-000000000103','event','host','crabcode','op:k1',statement_timestamp(),'00000000-0000-0000-0000-000000000003','accepted_message','hi',decode(repeat('11',32),'hex'),'run-k1','t-k1','pending');
         INSERT INTO openmybot.host_driver_sessions(record_id,record_kind,run_id,binding_id,host_kind,workspace_dir,started_at,resumable) VALUES
         ('00000000-0000-0000-0000-000000000201','session','run-c-open','00000000-0000-0000-0000-000000000001','claude','/ws/c',statement_timestamp(),true),
         ('00000000-0000-0000-0000-000000000202','session','run-p-orphan','00000000-0000-0000-0000-000000000008','pi','/ws/hist-p',statement_timestamp(),true),
         ('00000000-0000-0000-0000-000000000203','session','run-k-open','00000000-0000-0000-0000-000000000003','crabcode','/ws/k',statement_timestamp(),true);
         INSERT INTO openmybot.host_driver_sessions(record_id,record_kind,run_id,binding_id,host_kind,workspace_dir,started_at,ended_at,end_reason,resumable) VALUES
         ('00000000-0000-0000-0000-000000000204','session','run-c-hist','00000000-0000-0000-0000-000000000007','claude','/ws/hist-c',statement_timestamp()-interval '2 hours',statement_timestamp()-interval '1 hour','result_success',true);
         INSERT INTO openmybot.host_driver_sessions(record_id,record_kind,run_id,binding_id,permission_id,tool_name,requested_at,expires_at) VALUES
         ('00000000-0000-0000-0000-000000000301','permission','run-c-open','00000000-0000-0000-0000-000000000001','hp0000000001','Write',statement_timestamp(),statement_timestamp()+interval '10 minutes'),
         ('00000000-0000-0000-0000-000000000302','permission','run-k-open','00000000-0000-0000-0000-000000000003','hp0000000002','Write',statement_timestamp(),statement_timestamp()+interval '10 minutes');",
    ).await.unwrap();

    let result = migrate(&mut session.client, deadline()).await.unwrap();
    assert_eq!(result.applied_count, 4);
    assert_eq!(result.current_version, 7);

    // Every formerly live claude/pi binding is now revoked/owner_revoked with secrets cleared and revision incremented.
    for (id, expected_rev) in [
        ("00000000-0000-0000-0000-000000000001", 3_i64),
        ("00000000-0000-0000-0000-000000000002", 4_i64),
        ("00000000-0000-0000-0000-000000000005", 1_i64),
        ("00000000-0000-0000-0000-000000000006", 5_i64),
    ] {
        let row = session.client.query_one("SELECT status,status_reason,pairing_code_hash IS NULL,pairing_expires_at IS NULL,credential_envelope IS NULL,revision,ended_at IS NOT NULL FROM openmybot.channel_bindings WHERE binding_id=$1::text::uuid", &[&id]).await.unwrap();
        assert_eq!(row.get::<_, String>(0), "revoked", "{id}");
        assert_eq!(row.get::<_, String>(1), "owner_revoked", "{id}");
        assert!(row.get::<_, bool>(2), "{id}");
        assert!(row.get::<_, bool>(3), "{id}");
        assert!(row.get::<_, bool>(4), "{id}");
        assert_eq!(row.get::<_, i64>(5), expected_rev, "{id}");
        assert!(row.get::<_, bool>(6), "{id}");
    }
    // Historical revoked claude binding keeps its original revision and row.
    let hist = session.client.query_one("SELECT status,revision FROM openmybot.channel_bindings WHERE binding_id='00000000-0000-0000-0000-000000000007'", &[]).await.unwrap();
    assert_eq!(hist.get::<_, String>(0), "revoked");
    assert_eq!(hist.get::<_, i64>(1), 5);
    // Active crabcode and dsh bindings stay active.
    for id in [
        "00000000-0000-0000-0000-000000000003",
        "00000000-0000-0000-0000-000000000004",
    ] {
        let status: String = session
            .client
            .query_one(
                "SELECT status FROM openmybot.channel_bindings WHERE binding_id=$1::text::uuid",
                &[&id],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(status, "active", "{id}");
    }
    // Pending events of live claude/pi bindings are cancelled; crabcode pending event stays pending.
    for (id, expected) in [
        ("00000000-0000-0000-0000-000000000101", "cancelled"),
        ("00000000-0000-0000-0000-000000000102", "cancelled"),
        ("00000000-0000-0000-0000-000000000103", "pending"),
    ] {
        let status: String = session.client.query_one("SELECT dispatch_status FROM openmybot.channel_events WHERE record_id=$1::text::uuid", &[&id]).await.unwrap().get(0);
        assert_eq!(status, expected, "{id}");
    }
    // Unended claude/pi sessions are closed with stop_requested and resumable=false; historical ended claude session and live crabcode session stay intact.
    for id in [
        "00000000-0000-0000-0000-000000000201",
        "00000000-0000-0000-0000-000000000202",
    ] {
        let row = session.client.query_one("SELECT ended_at IS NOT NULL,end_reason,resumable FROM openmybot.host_driver_sessions WHERE record_id=$1::text::uuid", &[&id]).await.unwrap();
        assert!(row.get::<_, bool>(0), "{id}");
        assert_eq!(row.get::<_, String>(1), "stop_requested", "{id}");
        assert!(!row.get::<_, bool>(2), "{id}");
    }
    let hist_session = session.client.query_one("SELECT end_reason,resumable FROM openmybot.host_driver_sessions WHERE record_id='00000000-0000-0000-0000-000000000204'", &[]).await.unwrap();
    assert_eq!(hist_session.get::<_, String>(0), "result_success");
    assert!(hist_session.get::<_, bool>(1));
    let live_crab = session.client.query_one("SELECT ended_at IS NULL FROM openmybot.host_driver_sessions WHERE record_id='00000000-0000-0000-0000-000000000203'", &[]).await.unwrap();
    assert!(live_crab.get::<_, bool>(0));
    // Undecided claude permission is denied as run_stopped; crabcode permission remains undecided.
    let c_perm = session.client.query_one("SELECT decision,decided_via,decided_at IS NOT NULL FROM openmybot.host_driver_sessions WHERE record_id='00000000-0000-0000-0000-000000000301'", &[]).await.unwrap();
    assert_eq!(c_perm.get::<_, String>(0), "deny");
    assert_eq!(c_perm.get::<_, String>(1), "run_stopped");
    assert!(c_perm.get::<_, bool>(2));
    let k_perm = session.client.query_one("SELECT decision IS NULL FROM openmybot.host_driver_sessions WHERE record_id='00000000-0000-0000-0000-000000000302'", &[]).await.unwrap();
    assert!(k_perm.get::<_, bool>(0));

    // New live claude/pi rows are rejected, while new live agy rows succeed.
    for rejected_sql in [
        "INSERT INTO openmybot.channel_bindings(binding_id,binding_kind,channel_kind,source_key,sender_key,host_kind,workspace_dir,granted_generation,status,created_at) VALUES('00000000-0000-0000-0000-000000000401','host','host','claude','host:claude','claude','/ws/new',1,'active',statement_timestamp())",
        "INSERT INTO openmybot.channel_bindings(binding_id,binding_kind,channel_kind,source_key,sender_key,host_kind,workspace_dir,granted_generation,status,created_at) VALUES('00000000-0000-0000-0000-000000000402','host','host','pi','host:pi','pi','/ws/new',1,'active',statement_timestamp())",
        "INSERT INTO openmybot.channel_bindings(binding_id,binding_kind,channel_kind,source_key,host_kind,pairing_code_hash,pairing_expires_at,workspace_dir,thread_id,granted_generation,status,created_at) VALUES('00000000-0000-0000-0000-000000000403','sender','telegram','1','claude',decode(repeat('bb',32),'hex'),statement_timestamp(),'/ws/new','t-new',1,'pending',statement_timestamp())",
        "INSERT INTO openmybot.host_driver_sessions(record_id,record_kind,run_id,binding_id,host_kind,workspace_dir,started_at) VALUES('00000000-0000-0000-0000-000000000404','session','run-new-claude','00000000-0000-0000-0000-000000000001','claude','/ws/c',statement_timestamp())",
        "INSERT INTO openmybot.host_driver_sessions(record_id,record_kind,run_id,binding_id,host_kind,workspace_dir,started_at) VALUES('00000000-0000-0000-0000-000000000405','session','run-new-pi','00000000-0000-0000-0000-000000000002','pi','/ws/p',statement_timestamp())",
    ] {
        let err = session
            .client
            .batch_execute(rejected_sql)
            .await
            .unwrap_err();
        assert_eq!(err.code().unwrap().code(), "23514", "{rejected_sql}");
    }
    session.client.batch_execute(
        "INSERT INTO openmybot.channel_bindings(binding_id,binding_kind,channel_kind,source_key,sender_key,host_kind,workspace_dir,granted_generation,status,created_at) VALUES('00000000-0000-0000-0000-000000000406','host','host','agy','host:agy','agy','/ws/agy',1,'active',statement_timestamp());
         INSERT INTO openmybot.host_driver_sessions(record_id,record_kind,run_id,binding_id,host_kind,workspace_dir,started_at) VALUES('00000000-0000-0000-0000-000000000407','session','run-new-agy','00000000-0000-0000-0000-000000000406','agy','/ws/agy',statement_timestamp());",
    ).await.unwrap();
    session.close().await;
    fixture.stop().await;
}
#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn upgrade_from_version_four_preserves_history_and_replays_only_the_sender_head() {
    let mut fixture = Fixture::new().await;
    let mut session = fixture.connect().await;
    seed_version(&session.client, 4).await;
    session.client.batch_execute(
        "INSERT INTO openmybot.channel_bindings(binding_id,binding_kind,channel_kind,source_key,sender_key,chat_key,host_kind,workspace_dir,thread_id,granted_generation,status,created_at,activated_at) VALUES
         ('00000000-0000-0000-0000-000000000001','sender','telegram','1','telegram:42','telegram:42','crabcode','/ws','thread',1,'active',statement_timestamp(),statement_timestamp());
         INSERT INTO openmybot.channel_events(record_id,record_kind,channel_kind,source_key,event_key,accepted_at,binding_id,disposition,text,text_sha256,run_id,thread_id,dispatch_status,dispatch_attempts,dispatched_at,terminal_kind,terminal_at) VALUES
         ('00000000-0000-0000-0000-000000000011','event','telegram','1','11',statement_timestamp(),'00000000-0000-0000-0000-000000000001','accepted_message','queued',decode(repeat('11',32),'hex'),'run-11','thread','pending',0,NULL,NULL,NULL),
         ('00000000-0000-0000-0000-000000000012','event','telegram','1','12',statement_timestamp(),'00000000-0000-0000-0000-000000000001','accepted_message','done',decode(repeat('12',32),'hex'),'run-12','thread','dispatched',1,statement_timestamp(),'succeeded',statement_timestamp()),
         ('00000000-0000-0000-0000-000000000014','event','telegram','1','14',statement_timestamp(),'00000000-0000-0000-0000-000000000001','accepted_message','queued later',decode(repeat('14',32),'hex'),'run-14','thread','pending',0,NULL,NULL,NULL);
         INSERT INTO openmybot.channel_events(record_id,record_kind,channel_kind,source_key,event_key,accepted_at,binding_id,disposition,command) VALUES
         ('00000000-0000-0000-0000-000000000013','event','telegram','1','13',statement_timestamp(),'00000000-0000-0000-0000-000000000001','control_command','status');",
    ).await.unwrap();
    let snapshot = "SELECT jsonb_agg(to_jsonb(e) - 'batch_run_id' - 'notify_policy' ORDER BY record_id)::text FROM openmybot.channel_events e";
    let before: String = session
        .client
        .query_one(snapshot, &[])
        .await
        .unwrap()
        .get(0);

    assert_eq!(
        migrate(&mut session.client, deadline()).await.unwrap(),
        MigrationReport {
            applied_count: 3,
            current_version: 7
        },
    );
    let after: String = session
        .client
        .query_one(snapshot, &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(after, before);
    let marked = session.client.query_one(
        "SELECT run_id,batch_run_id FROM openmybot.channel_events WHERE batch_run_id IS NOT NULL",
        &[],
    ).await.unwrap();
    assert_eq!(marked.get::<_, &str>(0), "run-11");
    assert_eq!(marked.get::<_, &str>(1), "run-11");

    let binding = uuid::Uuid::from_u128(1);
    insert_event_for_run(&session.client, binding, "run-15", "thread", "pending").await;
    let coalescing = DispatchCoalescing::default();
    let Claim::Item(leader) = claim_dispatch(&session.client, coalescing).await.unwrap() else {
        panic!("v4 sender head is ready for replay");
    };
    assert_eq!(leader.run_id, "run-11");
    let locked = lock_dispatch(
        &mut session.client,
        leader.record_id,
        coalescing,
        deadline(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(locked.text, "queued");
    record_dispatch(locked, DispatchOutcome::Dispatched, deadline())
        .await
        .unwrap();
    let pending = session.client.query(
        "SELECT run_id,batch_run_id FROM openmybot.channel_events WHERE dispatch_status='pending' ORDER BY accepted_at,record_id",
        &[],
    ).await.unwrap();
    let pending: Vec<(&str, Option<&str>)> =
        pending.iter().map(|row| (row.get(0), row.get(1))).collect();
    assert_eq!(pending, [("run-14", None), ("run-15", None)]);
    session.close().await;
    fixture.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn upgrade_from_version_five_adds_empty_timers_without_touching_live_rows() {
    let mut fixture = Fixture::new().await;
    let mut session = fixture.connect().await;
    seed_version(&session.client, 5).await;
    let binding = insert_sender(&session.client, "telegram", "1", "telegram:42", "thread").await;
    insert_event_for_run(&session.client, binding, "run-5", "thread", "pending").await;
    let snapshot = "SELECT (SELECT to_jsonb(b) - '{quiet_hours_start,quiet_hours_end,quiet_timezone,min_notify_interval_seconds}'::text[] FROM openmybot.channel_bindings b)::text,
                           (SELECT to_jsonb(e) - 'notify_policy' FROM openmybot.channel_events e)::text";
    let before = session.client.query_one(snapshot, &[]).await.unwrap();
    assert_eq!(
        migrate(&mut session.client, deadline()).await.unwrap(),
        MigrationReport {
            applied_count: 2,
            current_version: 7
        },
    );
    let after = session.client.query_one(snapshot, &[]).await.unwrap();
    assert_eq!(after.get::<_, String>(0), before.get::<_, String>(0));
    assert_eq!(after.get::<_, String>(1), before.get::<_, String>(1));
    let count = session
        .client
        .query_one("SELECT count(*) FROM openmybot.timers", &[])
        .await
        .unwrap();
    assert_eq!(count.get::<_, i64>(0), 0);
    session.close().await;
    fixture.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn upgrade_from_version_six_preserves_timer_and_leaves_legacy_policy_unset() {
    let mut fixture = Fixture::new().await;
    let mut session = fixture.connect().await;
    seed_version(&session.client, 6).await;
    let binding = insert_sender(&session.client, "telegram", "1", "telegram:42", "thread").await;
    insert_event_for_run(&session.client, binding, "run-6", "thread", "dispatched").await;
    session.client.batch_execute(
        "INSERT INTO openmybot.timers(timer_id,binding_id,name,kind,cron_expr,timezone,next_fire_at,prompt,notify_policy,misfire_policy,fired_count,status,last_fired_at,created_at,updated_at)
         SELECT '00000000-0000-0000-0000-000000000006',binding_id,'watch','cron','0 0 * * *','UTC','2099-01-01T00:00:00Z','Look for alerts','on_signal','skip',1,'active','2026-01-01T00:00:00Z',now(),now()
         FROM openmybot.channel_bindings;
         UPDATE openmybot.channel_events SET event_type='timer.fired', event_key='timer:00000000-0000-0000-0000-000000000006:1767225600' WHERE run_id='run-6';",
    ).await.unwrap();
    let snapshot = "SELECT (SELECT to_jsonb(b) - '{quiet_hours_start,quiet_hours_end,quiet_timezone,min_notify_interval_seconds}'::text[] FROM openmybot.channel_bindings b)::text,
                           (SELECT to_jsonb(e) - 'notify_policy' FROM openmybot.channel_events e)::text,
                           (SELECT row_to_json(t) FROM openmybot.timers t)::text";
    let before = session.client.query_one(snapshot, &[]).await.unwrap();
    assert_eq!(
        migrate(&mut session.client, deadline()).await.unwrap(),
        MigrationReport {
            applied_count: 1,
            current_version: 7
        },
    );
    let after = session.client.query_one(snapshot, &[]).await.unwrap();
    for i in 0..3 {
        assert_eq!(after.get::<_, String>(i), before.get::<_, String>(i));
    }
    assert!(session.client.query_one(
        "SELECT num_nonnulls(b.quiet_hours_start,b.quiet_hours_end,b.quiet_timezone,b.min_notify_interval_seconds,e.notify_policy)=0
         FROM openmybot.channel_bindings b JOIN openmybot.channel_events e USING (binding_id)",
        &[],
    ).await.unwrap().get::<_, bool>(0));
    session.close().await;
    fixture.stop().await;
}

#[tokio::test]
#[ignore = "own PG17.11; explicit binary directory; serial"]
async fn migration_preserves_all_non_openmybot_catalog_objects() {
    let mut fixture = Fixture::new().await;
    let mut session = fixture.connect().await;
    session.client.batch_execute("CREATE SCHEMA engine_sentinel; CREATE TABLE engine_sentinel.keep(id integer PRIMARY KEY, payload text); INSERT INTO engine_sentinel.keep VALUES(1,'unchanged')").await.unwrap();
    let query = "SELECT c.oid::bigint,row_to_json(x)::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace CROSS JOIN LATERAL (SELECT c.relname,c.relkind,n.nspname,CASE WHEN c.relkind='i' THEN pg_get_indexdef(c.oid) ELSE NULL END AS index_definition) x ORDER BY c.oid";
    let before: std::collections::BTreeMap<i64, String> = session
        .client
        .query(query, &[])
        .await
        .unwrap()
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    migrate(&mut session.client, deadline()).await.unwrap();
    let after: std::collections::BTreeMap<i64, String> = session
        .client
        .query(query, &[])
        .await
        .unwrap()
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    for (oid, definition) in &before {
        assert_eq!(
            after.get(oid),
            Some(definition),
            "original catalog relation changed"
        );
    }
    for oid in after.keys().filter(|id| !before.contains_key(*id)) {
        let permitted:bool=session.client.query_one("SELECT n.nspname='openmybot' OR (n.nspname='pg_toast' AND (c.oid IN (SELECT b.reltoastrelid FROM pg_class b JOIN pg_namespace bn ON bn.oid=b.relnamespace WHERE bn.nspname='openmybot') OR c.oid IN (SELECT i.indexrelid FROM pg_index i JOIN pg_class t ON t.oid=i.indrelid JOIN pg_class b ON b.reltoastrelid=t.oid JOIN pg_namespace bn ON bn.oid=b.relnamespace WHERE bn.nspname='openmybot'))) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.oid=$1::bigint::oid",&[oid]).await.unwrap().get(0);
        assert!(permitted, "unrelated new catalog relation");
    }
    assert_eq!(
        session
            .client
            .query_one("SELECT payload FROM engine_sentinel.keep WHERE id=1", &[])
            .await
            .unwrap()
            .get::<_, String>(0),
        "unchanged"
    );
    session.close().await;
    fixture.stop().await;
}
