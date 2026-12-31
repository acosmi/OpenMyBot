#![cfg(feature = "server-runtime")]
//! Native 0057 account bridge schema, strict PostgreSQL/Vault authority, login attempt lifecycle,
//! durable refresh recovery, local disconnect, actor-generation cascade, and persisted model
//! catalog integration tests (`spec revision R486`).

mod harness;

use openmybot_application::PeopleAdministration;
use openmybot_contracts::auth::{AuthContext, AuthContextBuilder, AuthGeneration, Role};
use openmybot_contracts::ids::{ActorId, DeploymentId, TenantId};
use openmybot_domain::vault::{KeyVersion, SecretBytes, WrappingKey};
use openmybot_infra::account_bridge::{
    AccountBridgeAuthorityError, AccountBridgeCatalogInput, AccountBridgeCatalogQuery,
    AccountBridgeConnectionState, AccountBridgeConnector, AccountBridgeLoginAttemptState,
    CompleteBridgeLogin, MAX_ACCOUNT_BRIDGE_TOKEN_SET_BYTES, PostgresAccountBridgeStore,
    SensitiveAccountBridgeTokens,
};
use openmybot_infra::db::native::{self, ApplyOutcome};
use openmybot_infra::db::schema_facts::SchemaFacts;
use openmybot_infra::db::tables::{NATIVE_0057_TABLES, TableRow, run_model_selection_v2_snapshots};
use openmybot_infra::db::{
    baseline, custom_model_v2_schema, desktop_vault_canary, fresh, pool, schema_facts,
};
use openmybot_infra::repo::people_admin::PostgresPeopleAdministration;
use openmybot_infra::vault::CredentialRecordVault;
use serde_json::Value;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::time::Instant;
use tokio_postgres::Client;
use tokio_postgres::error::SqlState;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const DEPLOYMENT: &str = "dep-bridge-0057";
const TENANT: &str = "tenant-bridge-0057";
const AUDIT_KEY: &[u8] = b"account-bridge-0057-audit-key-32b";

fn assert_check_violation(err: &tokio_postgres::Error, expected_constraint: &str) {
    let db = err.as_db_error().expect("expected PostgreSQL DB error");
    assert_eq!(
        db.code(),
        &SqlState::CHECK_VIOLATION,
        "unexpected error: {db}"
    );
    assert_eq!(
        db.constraint(),
        Some(expected_constraint),
        "unexpected constraint for error: {db}"
    );
}

fn auth_ctx(actor: &str, generation: u64, role: Role) -> AuthContext {
    AuthContextBuilder::from_verified_session(
        DeploymentId::new(DEPLOYMENT),
        TenantId::new(TENANT),
        ActorId::new(actor),
        AuthGeneration::new(generation),
        false,
    )
    .with_role(role)
    .build()
}

fn test_vault() -> CredentialRecordVault {
    CredentialRecordVault::single_key(
        TenantId::new(TENANT),
        KeyVersion::new(1),
        WrappingKey::from_bytes(vec![0x57; 32]).unwrap(),
    )
}

fn make_store(db: pool::DatabasePool, vault: CredentialRecordVault) -> PostgresAccountBridgeStore {
    PostgresAccountBridgeStore::new(
        db,
        vault,
        DeploymentId::new(DEPLOYMENT),
        TenantId::new(TENANT),
        SecretBytes::new(AUDIT_KEY.to_vec()),
    )
    .expect("store construction")
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

async fn seed_user_and_run(client: &Client, user_id: &str, thread_id: &str, run_id: &str) {
    client
        .execute(
            "INSERT INTO public.users (id, email, name, auth_generation)
             VALUES ($1, $2, 'Bridge Owner', 1)
             ON CONFLICT (id) DO NOTHING",
            &[&user_id, &format!("{user_id}@example.test")],
        )
        .await
        .unwrap();
    client
        .execute(
            "INSERT INTO public.agents (id, name, type, configuration)
             VALUES ('bot-0057', 'Bot', 'built_in', '{}'::jsonb)
             ON CONFLICT (id) DO NOTHING",
            &[],
        )
        .await
        .unwrap();
    client
        .execute(
            "INSERT INTO public.threads
             (thread_id, deployment_id, tenant_id, created_by, anchor_kind, anchor_id, status)
             SELECT $1, $2, $3, $4, 'direct_bot', 'bot-0057', 'active'
             WHERE NOT EXISTS (SELECT 1 FROM public.threads WHERE thread_id = $1)",
            &[&thread_id, &DEPLOYMENT, &TENANT, &user_id],
        )
        .await
        .unwrap();
    client
        .execute(
            "INSERT INTO public.runs
             (run_id, thread_id, bot_id, actor_id, foreground, status, fencing_token, started_at)
             VALUES ($1, $2, 'bot-0057', $3, false, 'running', 1, clock_timestamp())",
            &[&run_id, &thread_id, &user_id],
        )
        .await
        .unwrap();
}

async fn insert_snapshot_row(
    client: &Client,
    row: &run_model_selection_v2_snapshots::Row,
) -> Result<u64, tokio_postgres::Error> {
    let placeholders = (1..=run_model_selection_v2_snapshots::COLUMNS.len())
        .map(|i| format!("${i}"))
        .collect::<Vec<_>>()
        .join(", ");
    client
        .execute(
            &format!(
                "INSERT INTO {} ({}) VALUES ({placeholders})",
                run_model_selection_v2_snapshots::TABLE_NAME,
                run_model_selection_v2_snapshots::COLUMNS.join(", ")
            ),
            &row.as_sql_params(),
        )
        .await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17; explicit include-ignored only"]
async fn native_0057_upgrades_from_0056_preserves_rows_and_matches_frozen_oracles() {
    let admin = harness::admin_config("native0057_upgrade");
    let expected_public: SchemaFacts =
        serde_json::from_str(include_str!("../../../fixtures/db/schema-0057.json"))
            .expect("schema-0057 fixture must parse");
    let expected_snapshot_oracle: Value = serde_json::from_str(include_str!(
        "../../../fixtures/db/custom-model-v2-snapshots-0057.json"
    ))
    .expect("custom-model-v2-snapshots-0057 fixture must parse");

    let expected_public_upgrade = expected_public.clone();
    let expected_snapshot_upgrade = expected_snapshot_oracle.clone();
    harness::with_temp_database(&admin, "bridge57upg", |config| async move {
        let pool = pool::connect(&config).await.map_err(|e| e.to_string())?;
        let mut client = pool.get().await.map_err(|e| e.to_string())?;
        baseline::apply(&client).await.map_err(|e| e.to_string())?;
        assert_eq!(
            native::apply_through(&mut client, native::NATIVE_0056_VERSION)
                .await
                .map_err(|e| e.to_string())?,
            ApplyOutcome::Applied
        );
        custom_model_v2_schema::verify(&client)
            .await
            .map_err(|e| e.to_string())?;
        drop(client);
        let pre = desktop_vault_canary::verify_pre_upgrade_layout(&pool)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(pre.native_version(), native::NATIVE_0056_VERSION);

        let mut client = pool.get().await.map_err(|e| e.to_string())?;
        seed_user_and_run(&client, "owner-56", "thread-56", "run-56-sdk").await;
        let conn_id = Uuid::parse_str("33333333-3333-4333-8333-333333333333").unwrap();
        let now = OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_760_000_000);
        let sdk_row = run_model_selection_v2_snapshots::Row {
            run_id: "run-56-sdk".to_owned(),
            deployment_id: DEPLOYMENT.to_owned(),
            tenant_id: TENANT.to_owned(),
            owner_user_id: "owner-56".to_owned(),
            auth_generation: 1,
            connection_id: conn_id,
            connection_revision: 1,
            secret_id: None,
            protocol: "anthropic_messages".to_owned(),
            endpoint: "https://gateway.example.test".to_owned(),
            model: "claude-sonnet-4".to_owned(),
            created_at: now,
            snapshot_schema: 2,
            source: "sdk_gateway".to_owned(),
            model_id: format!("sdk_gateway:{conn_id}:claude-sonnet-4"),
            catalog_revision: 1,
            dataset_id: "dataset-1".to_owned(),
            dataset_binding_schema: 1,
            dataset_initial_origin: "desktop_canary".to_owned(),
            dataset_binding_created_at: now,
            credential_policy: "sdk_gateway_strict_token_v1".to_owned(),
            account_subject: Some("acct-sdk-1".to_owned()),
        };
        insert_snapshot_row(&client, &sdk_row)
            .await
            .map_err(|e| e.to_string())?;

        // Upgrade 0056 -> 0057 and verify idempotent replay.
        assert_eq!(
            native::apply_through(&mut client, native::NATIVE_0057_VERSION)
                .await
                .map_err(|e| e.to_string())?,
            ApplyOutcome::Applied
        );
        assert_eq!(
            native::apply_through(&mut client, native::NATIVE_0057_VERSION)
                .await
                .map_err(|e| e.to_string())?,
            ApplyOutcome::AlreadyApplied
        );

        let pg_row = client
            .query_one(
                "SELECT * FROM openbot_internal.run_model_selection_v2_snapshots WHERE run_id=$1",
                &[&"run-56-sdk"],
            )
            .await
            .map_err(|e| e.to_string())?;
        let decoded =
            run_model_selection_v2_snapshots::Row::try_from(&pg_row).map_err(|e| e.to_string())?;
        assert_eq!(decoded.source, "sdk_gateway");
        assert_eq!(decoded.account_subject.as_deref(), Some("acct-sdk-1"));

        custom_model_v2_schema::verify(&client)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(
            custom_model_v2_schema::capture(&client)
                .await
                .map_err(|e| e.to_string())?["schema"],
            expected_snapshot_upgrade["schema"]
        );
        let actual_public = schema_facts::fetch(&client)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(actual_public, expected_public_upgrade);

        assert_eq!(NATIVE_0057_TABLES.len(), 5);
        for spec in NATIVE_0057_TABLES {
            let table = actual_public
                .table(spec.name)
                .unwrap_or_else(|| panic!("missing table {}", spec.name));
            assert_eq!(table.columns.len(), spec.columns.len());
            for (actual, expected) in table.columns.iter().zip(spec.column_specs.iter()) {
                assert_eq!(actual.name, expected.name);
                assert_eq!(actual.sql_type, expected.sql_type);
                assert_eq!(actual.notnull, expected.not_null);
            }
        }

        drop(client);
        let post57 = desktop_vault_canary::verify_pre_upgrade_layout(&pool)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(post57.native_version(), native::NATIVE_0057_VERSION);
        pool.close();
        Ok(())
    })
    .await;

    // Fresh install through 0057 matches identical 0057 frozen oracles.
    harness::with_temp_database(&admin, "bridge57fresh", |config| async move {
        let pool = pool::connect(&config).await.map_err(|e| e.to_string())?;
        let mut client = pool.get().await.map_err(|e| e.to_string())?;
        baseline::apply(&client).await.map_err(|e| e.to_string())?;
        native::apply_through(&mut client, native::NATIVE_0057_VERSION)
            .await
            .map_err(|e| e.to_string())?;
        custom_model_v2_schema::verify(&client)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(
            schema_facts::fetch(&client)
                .await
                .map_err(|e| e.to_string())?,
            expected_public
        );
        assert_eq!(
            custom_model_v2_schema::capture(&client)
                .await
                .map_err(|e| e.to_string())?["schema"],
            expected_snapshot_oracle["schema"]
        );
        drop(client);
        let fresh57 = desktop_vault_canary::verify_pre_upgrade_layout(&pool)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(fresh57.native_version(), native::NATIVE_0057_VERSION);
        pool.close();
        Ok(())
    })
    .await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17; explicit include-ignored only"]
async fn native_0057_enforces_account_bridge_snapshot_and_table_constraints() {
    let admin = harness::admin_config("native0057_constraints");
    harness::with_temp_database(&admin, "bridge57chk", |config| async move {
        let pool = pool::connect(&config).await.map_err(|e| e.to_string())?;
        let mut client = pool.get().await.map_err(|e| e.to_string())?;
        fresh::apply(&mut client)
            .await
            .map_err(|e| e.to_string())?;
        let conn_id = Uuid::now_v7();
        let now = OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_760_000_000);

        // All six closed first-release connectors succeed in run_model_selection_v2_snapshots.
        for (idx, connector) in AccountBridgeConnector::ALL.iter().enumerate() {
            let run_id = format!("run-ab-{idx}");
            seed_user_and_run(&client, "owner-chk", &format!("thr-ab-{idx}"), &run_id).await;
            let row = run_model_selection_v2_snapshots::Row {
                run_id,
                deployment_id: DEPLOYMENT.to_owned(),
                tenant_id: TENANT.to_owned(),
                owner_user_id: "owner-chk".to_owned(),
                auth_generation: 1,
                connection_id: conn_id,
                connection_revision: 1,
                secret_id: None,
                protocol: "anthropic_messages".to_owned(),
                endpoint: connector.as_str().to_owned(),
                model: "model-x".to_owned(),
                created_at: now,
                snapshot_schema: 2,
                source: "account_bridge".to_owned(),
                model_id: format!("account_bridge:{conn_id}:model-x"),
                catalog_revision: 1,
                dataset_id: "dataset-1".to_owned(),
                dataset_binding_schema: 1,
                dataset_initial_origin: "desktop_canary".to_owned(),
                dataset_binding_created_at: now,
                credential_policy: "account_bridge_strict_token_v1".to_owned(),
                account_subject: Some("acct-subject".to_owned()),
            };
            insert_snapshot_row(&client, &row)
                .await
                .map_err(|e| e.to_string())?;
        }

        // Reject google connector, non-anthropic protocol, non-null secret_id, null account_subject,
        // wrong credential_policy, and wrong model_id prefix.
        seed_user_and_run(&client, "owner-chk", "thr-ab-bad", "run-ab-bad").await;
        let base = run_model_selection_v2_snapshots::Row {
            run_id: "run-ab-bad".to_owned(),
            deployment_id: DEPLOYMENT.to_owned(),
            tenant_id: TENANT.to_owned(),
            owner_user_id: "owner-chk".to_owned(),
            auth_generation: 1,
            connection_id: conn_id,
            connection_revision: 1,
            secret_id: None,
            protocol: "anthropic_messages".to_owned(),
            endpoint: "openai".to_owned(),
            model: "gpt-5".to_owned(),
            created_at: now,
            snapshot_schema: 2,
            source: "account_bridge".to_owned(),
            model_id: format!("account_bridge:{conn_id}:gpt-5"),
            catalog_revision: 1,
            dataset_id: "dataset-1".to_owned(),
            dataset_binding_schema: 1,
            dataset_initial_origin: "desktop_canary".to_owned(),
            dataset_binding_created_at: now,
            credential_policy: "account_bridge_strict_token_v1".to_owned(),
            account_subject: Some("acct-subject".to_owned()),
        };

        let mut bad_connector = base.clone();
        bad_connector.endpoint = "google".to_owned();
        assert_check_violation(
            &insert_snapshot_row(&client, &bad_connector)
                .await
                .unwrap_err(),
            "run_model_selection_v2_snapshots_credential_policy_check",
        );

        let mut bad_protocol = base.clone();
        bad_protocol.protocol = "openai_chat_completions".to_owned();
        assert_check_violation(
            &insert_snapshot_row(&client, &bad_protocol)
                .await
                .unwrap_err(),
            "run_model_selection_v2_snapshots_credential_policy_check",
        );

        let mut bad_secret = base.clone();
        bad_secret.secret_id = Some(Uuid::now_v7());
        assert_check_violation(
            &insert_snapshot_row(&client, &bad_secret).await.unwrap_err(),
            "run_model_selection_v2_snapshots_credential_policy_check",
        );

        let mut bad_subject = base.clone();
        bad_subject.account_subject = None;
        assert_check_violation(
            &insert_snapshot_row(&client, &bad_subject)
                .await
                .unwrap_err(),
            "run_model_selection_v2_snapshots_credential_policy_check",
        );

        let mut bad_model_id = base.clone();
        bad_model_id.model_id = format!("sdk_gateway:{conn_id}:gpt-5");
        assert_check_violation(
            &insert_snapshot_row(&client, &bad_model_id)
                .await
                .unwrap_err(),
            "run_model_selection_v2_snapshots_model_id_shape",
        );

        // Enforce 10-minute expiry window on account_bridge_login_attempts.
        let bad_attempt_err = client
            .execute(
                "INSERT INTO public.account_bridge_login_attempts(\
                    id,deployment_id,tenant_id,owner_user_id,connector_id,connection_id,\
                    state,created_at,expires_at,completed_at,updated_at\
                 ) VALUES($1,$2,$3,'owner-chk','openai',NULL,'pending',$4,$5,NULL,$4)",
                &[
                    &Uuid::now_v7(),
                    &DEPLOYMENT,
                    &TENANT,
                    &now,
                    &(now + time::Duration::minutes(11)),
                ],
            )
            .await
            .unwrap_err();
        assert_check_violation(
            &bad_attempt_err,
            "account_bridge_login_attempts_expiry_window",
        );

        // Enforce closed connector set (google rejected) on account_bridge_connections.
        let bad_conn_err = client
            .execute(
                "INSERT INTO public.account_bridge_connections(\
                    id,deployment_id,tenant_id,owner_user_id,name,connector_id,account_id,\
                    enabled,revision,credential_generation,auth_generation,state,\
                    current_secret_id,pending_operation_id,created_at,updated_at\
                 ) VALUES($1,$2,$3,'owner-chk','Google','google','acct',true,1,1,1,'missing',NULL,NULL,$4,$4)",
                &[&Uuid::now_v7(), &DEPLOYMENT, &TENANT, &now],
            )
            .await
            .unwrap_err();
        assert_check_violation(&bad_conn_err, "account_bridge_connections_connector_id_check");

        pool.close();
        Ok(())
    })
    .await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17; explicit include-ignored only"]
async fn account_bridge_attempt_cancel_expiry_relogin_and_zero_plaintext_in_db_and_audit() {
    let admin = harness::admin_config("native0057_attempt_lifecycle");
    harness::with_temp_database(&admin, "bridge57att", |config| async move {
        let pool = pool::connect(&config.with_max_pool_size(8))
            .await
            .map_err(|e| e.to_string())?;
        let mut client = pool.get().await.map_err(|e| e.to_string())?;
        fresh::apply(&mut client)
            .await
            .map_err(|e| e.to_string())?;
        client
            .batch_execute(
                "INSERT INTO public.users(id,email,auth_generation) VALUES('alice','alice@example.test',7);\
                 INSERT INTO public.user_roles(user_id,role) VALUES('alice','user');",
            )
            .await
            .map_err(|e| e.to_string())?;
        drop(client);

        let vault = test_vault();
        let store = make_store(pool.clone(), vault.clone());
        let auth = auth_ctx("alice", 7, Role::User);
        let cancel = CancellationToken::new();

        // 1. Persisted attempt + cancel rejects late callback with AttemptClosed.
        let cancelled_attempt = store
            .begin_login_attempt(&auth, AccountBridgeConnector::Anthropic, None, &cancel, deadline())
            .await
            .unwrap();
        let summary = store
            .get_login_attempt(&auth, cancelled_attempt.attempt_id(), &cancel, deadline())
            .await
            .unwrap();
        assert_eq!(summary.state, AccountBridgeLoginAttemptState::Pending);
        assert_eq!(summary.expires_at - summary.created_at, time::Duration::minutes(10));

        store
            .cancel_login_attempt(&auth, cancelled_attempt.attempt_id(), &cancel, deadline())
            .await
            .unwrap();
        let sentinel = "OPAQUE-SECRET-SENTINEL-0057-NEVER-PLAINTEXT";
        let tokens_v1 = SensitiveAccountBridgeTokens::from_json_bytes(
            format!(r#"{{"access":"{sentinel}","refresh":"ref-1","opaque_vendor":true}}"#)
                .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            store
                .complete_login_attempt(
                    &auth,
                    cancelled_attempt,
                    CompleteBridgeLogin {
                        connection_name: "Anthropic Bridge",
                        account_id: "acct-anth-1",
                        tokens: &tokens_v1,
                        expires_at: 1_900_000_000,
                    },
                    &cancel,
                    deadline(),
                )
                .await
                .unwrap_err(),
            AccountBridgeAuthorityError::AttemptClosed
        );

        // 2. Expired attempt (>10 minutes) transitions to expired and rejects late callback.
        let expired_attempt = store
            .begin_login_attempt(&auth, AccountBridgeConnector::Anthropic, None, &cancel, deadline())
            .await
            .unwrap();
        let exp_id = expired_attempt.attempt_id();
        {
            let client = pool.get().await.unwrap();
            client
                .execute(
                    "UPDATE public.account_bridge_login_attempts \
                     SET created_at = created_at - interval '11 minutes', \
                         expires_at = expires_at - interval '11 minutes' \
                     WHERE id=$1",
                    &[&exp_id],
                )
                .await
                .unwrap();
        }
        assert_eq!(
            store
                .complete_login_attempt(
                    &auth,
                    expired_attempt,
                    CompleteBridgeLogin {
                        connection_name: "Anthropic Bridge",
                        account_id: "acct-anth-1",
                        tokens: &tokens_v1,
                        expires_at: 1_900_000_000,
                    },
                    &cancel,
                    deadline(),
                )
                .await
                .unwrap_err(),
            AccountBridgeAuthorityError::AttemptClosed
        );
        let expired_summary = store
            .get_login_attempt(&auth, exp_id, &cancel, deadline())
            .await
            .unwrap();
        assert_eq!(expired_summary.state, AccountBridgeLoginAttemptState::Expired);
        assert!(expired_summary.completed_at.is_some());

        // 3. Valid enrollment with exact 64 KiB opaque JSON object succeeds and never leaks plaintext.
        let valid_attempt = store
            .begin_login_attempt(&auth, AccountBridgeConnector::Anthropic, None, &cancel, deadline())
            .await
            .unwrap();
        let prefix = format!(r#"{{"sentinel":"{sentinel}","pad":""#);
        let suffix = r#""}"#;
        let mut exact_64k = Vec::with_capacity(MAX_ACCOUNT_BRIDGE_TOKEN_SET_BYTES);
        exact_64k.extend_from_slice(prefix.as_bytes());
        exact_64k.resize(MAX_ACCOUNT_BRIDGE_TOKEN_SET_BYTES - suffix.len(), b'x');
        exact_64k.extend_from_slice(suffix.as_bytes());
        let max_tokens = SensitiveAccountBridgeTokens::from_json_bytes(&exact_64k).unwrap();
        let conn = store
            .complete_login_attempt(
                &auth,
                valid_attempt,
                CompleteBridgeLogin {
                    connection_name: "Anthropic Bridge",
                    account_id: "acct-anth-1",
                    tokens: &max_tokens,
                    expires_at: 1_900_000_100,
                },
                &cancel,
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(conn.revision, 1);
        assert_eq!(conn.credential_generation, 1);
        assert_eq!(conn.state, AccountBridgeConnectionState::Ready);

        // Verify zero plaintext token bytes anywhere in secrets or audit_events.
        {
            let client = pool.get().await.unwrap();
            let secret_text: String = client
                .query_one(
                    "SELECT encrypted_value FROM public.account_bridge_secrets WHERE connection_id=$1",
                    &[&conn.id],
                )
                .await
                .unwrap()
                .get(0);
            assert!(!secret_text.contains(sentinel));
            let audit_rows = client
                .query(
                    "SELECT event_type, target_type, payload::text FROM public.audit_events",
                    &[],
                )
                .await
                .unwrap();
            assert!(!audit_rows.is_empty());
            for row in &audit_rows {
                let event_type: String = row.get(0);
                let payload_text: String = row.get(2);
                assert_eq!(event_type, "configuration.changed");
                assert!(!payload_text.contains(sentinel));
            }
        }

        // 4. Same-account re-login preserves revision (1) while bumping credential_generation (2).
        let same_acct_attempt = store
            .begin_login_attempt(
                &auth,
                AccountBridgeConnector::Anthropic,
                Some(conn.id),
                &cancel,
                deadline(),
            )
            .await
            .unwrap();
        let conn_same = store
            .complete_login_attempt(
                &auth,
                same_acct_attempt,
                CompleteBridgeLogin {
                    connection_name: "Anthropic Bridge",
                    account_id: "acct-anth-1",
                    tokens: &tokens_v1,
                    expires_at: 1_900_000_200,
                },
                &cancel,
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(conn_same.revision, 1);
        assert_eq!(conn_same.credential_generation, 2);

        // 5. Changed-account re-login bumps revision (2) and credential_generation (3).
        let changed_acct_attempt = store
            .begin_login_attempt(
                &auth,
                AccountBridgeConnector::Anthropic,
                Some(conn.id),
                &cancel,
                deadline(),
            )
            .await
            .unwrap();
        let conn_changed = store
            .complete_login_attempt(
                &auth,
                changed_acct_attempt,
                CompleteBridgeLogin {
                    connection_name: "Anthropic Bridge B",
                    account_id: "acct-anth-2",
                    tokens: &tokens_v1,
                    expires_at: 1_900_000_300,
                },
                &cancel,
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(conn_changed.revision, 2);
        assert_eq!(conn_changed.credential_generation, 3);
        assert_eq!(conn_changed.account_id, "acct-anth-2");

        pool.close();
        Ok(())
    })
    .await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17; explicit include-ignored only"]
async fn account_bridge_refresh_durable_begin_lost_result_and_disconnect_retires_without_fk_error()
{
    let admin = harness::admin_config("native0057_refresh_disconnect");
    harness::with_temp_database(&admin, "bridge57ref", |config| async move {
        let pool = pool::connect(&config.with_max_pool_size(8))
            .await
            .map_err(|e| e.to_string())?;
        let mut client = pool.get().await.map_err(|e| e.to_string())?;
        fresh::apply(&mut client)
            .await
            .map_err(|e| e.to_string())?;
        client
            .batch_execute(
                "INSERT INTO public.users(id,email,auth_generation) VALUES('alice','alice@example.test',7);\
                 INSERT INTO public.user_roles(user_id,role) VALUES('alice','user');",
            )
            .await
            .map_err(|e| e.to_string())?;
        drop(client);

        let vault = test_vault();
        let store = make_store(pool.clone(), vault.clone());
        let auth = auth_ctx("alice", 7, Role::User);
        let cancel = CancellationToken::new();

        let attempt = store
            .begin_login_attempt(&auth, AccountBridgeConnector::Xai, None, &cancel, deadline())
            .await
            .unwrap();
        let tok1 = SensitiveAccountBridgeTokens::from_json_bytes(br#"{"t":"gen1"}"#).unwrap();
        let conn = store
            .complete_login_attempt(
                &auth,
                attempt,
                CompleteBridgeLogin {
                    connection_name: "xAI Bridge",
                    account_id: "acct-xai-1",
                    tokens: &tok1,
                    expires_at: 1_900_001_000,
                },
                &cancel,
                deadline(),
            )
            .await
            .unwrap();

        // 1. Full durable refresh: begin -> admit -> commit advances generation 1 -> 2 and updates expires_at.
        let (mut refresh1, opened1) = store
            .begin_refresh(&auth, conn.id, 1, &cancel, deadline())
            .await
            .unwrap();
        assert_eq!(opened1.tokens.as_json_bytes(), tok1.as_json_bytes());
        assert_eq!(opened1.expires_at, 1_900_001_000);
        // Verify durable rotation_pending in PG BEFORE refresh frame is sent.
        {
            let client = pool.get().await.unwrap();
            let row = client
                .query_one(
                    "SELECT state, pending_operation_id FROM public.account_bridge_connections WHERE id=$1",
                    &[&conn.id],
                )
                .await
                .unwrap();
            assert_eq!(row.get::<_, String>(0), "rotation_pending");
            assert_eq!(row.get::<_, Option<Uuid>>(1), Some(refresh1.operation_id()));
        }
        refresh1.admit_refresh_send().await.unwrap();
        let tok2 = SensitiveAccountBridgeTokens::from_json_bytes(br#"{"t":"gen2"}"#).unwrap();
        let after_ref1 = refresh1.commit_refresh(&tok2, 1_900_002_000).await.unwrap();
        assert_eq!(after_ref1.state, AccountBridgeConnectionState::Ready);
        assert_eq!(after_ref1.credential_generation, 2);
        let (_, loaded2) = store
            .load_ready_credentials(&auth, conn.id, Some(1), &cancel, deadline())
            .await
            .unwrap();
        assert_eq!(loaded2.tokens.as_json_bytes(), tok2.as_json_bytes());
        assert_eq!(loaded2.expires_at, 1_900_002_000);

        // 2. Lost refresh_result: durable begin + admit, then drop session without commit.
        let (mut lost_refresh, _) = store
            .begin_refresh(&auth, conn.id, 1, &cancel, deadline())
            .await
            .unwrap();
        lost_refresh.admit_refresh_send().await.unwrap();
        drop(lost_refresh);

        // Connection stays rotation_pending; Run load and duplicate refresh both refuse
        // with RotationPending and never resend old refresh token.
        assert_eq!(
            store
                .load_ready_credentials(&auth, conn.id, Some(1), &cancel, deadline())
                .await
                .unwrap_err(),
            AccountBridgeAuthorityError::RotationPending
        );
        assert_eq!(
            store
                .begin_refresh(&auth, conn.id, 1, &cancel, deadline())
                .await
                .unwrap_err(),
            AccountBridgeAuthorityError::RotationPending
        );

        // 3. User re-logs in via fresh attempt to recover from rotation_pending:
        // credential_generation must advance past pending operation to_generation (3) -> 4!
        let recover_attempt = store
            .begin_login_attempt(
                &auth,
                AccountBridgeConnector::Xai,
                Some(conn.id),
                &cancel,
                deadline(),
            )
            .await
            .unwrap();
        let tok4 = SensitiveAccountBridgeTokens::from_json_bytes(br#"{"t":"gen4"}"#).unwrap();
        let recovered = store
            .complete_login_attempt(
                &auth,
                recover_attempt,
                CompleteBridgeLogin {
                    connection_name: "xAI Bridge",
                    account_id: "acct-xai-1",
                    tokens: &tok4,
                    expires_at: 1_900_004_000,
                },
                &cancel,
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(recovered.state, AccountBridgeConnectionState::Ready);
        assert_eq!(recovered.credential_generation, 4);

        // 4. Local disconnect cancels pending attempt for this connection, retires secrets
        // without DELETE (zero FK violation even after prior committed operations), returns
        // one-shot revoke_tokens, and immediately denies subsequent credential loads.
        let pending_relogin = store
            .begin_login_attempt(
                &auth,
                AccountBridgeConnector::Xai,
                Some(conn.id),
                &cancel,
                deadline(),
            )
            .await
            .unwrap();
        let pending_relogin_id = pending_relogin.attempt_id();

        // Wrong expected_revision returns Conflict without modifying the connection.
        assert_eq!(
            store
                .disconnect_local(&auth, conn.id, Some(99), &cancel, deadline())
                .await
                .unwrap_err(),
            AccountBridgeAuthorityError::Conflict
        );

        let disc = store
            .disconnect_local(&auth, conn.id, Some(1), &cancel, deadline())
            .await
            .unwrap();
        assert_eq!(disc.connection_id, conn.id);
        assert_eq!(disc.connector, AccountBridgeConnector::Xai);
        assert_eq!(disc.revision, 2);
        assert_eq!(disc.credential_generation, 5);
        assert_eq!(
            disc.revoke_tokens.as_ref().unwrap().as_json_bytes(),
            tok4.as_json_bytes()
        );

        // Immediate local deny.
        assert_eq!(
            store
                .load_ready_credentials(&auth, conn.id, None, &cancel, deadline())
                .await
                .unwrap_err(),
            AccountBridgeAuthorityError::NotVisible
        );
        assert!(store.list_connections(&auth, &cancel, deadline()).await.unwrap().is_empty());

        // Pending attempt for the disconnected connection was cancelled, and all secret rows remain
        // present with retired_at IS NOT NULL (no DELETE).
        let att_summary = store
            .get_login_attempt(&auth, pending_relogin_id, &cancel, deadline())
            .await
            .unwrap();
        assert_eq!(att_summary.state, AccountBridgeLoginAttemptState::Cancelled);
        {
            let client = pool.get().await.unwrap();
            let (total_secrets, active_secrets): (i64, i64) = {
                let row = client
                    .query_one(
                        "SELECT count(*), count(*) FILTER (WHERE retired_at IS NULL) \
                         FROM public.account_bridge_secrets WHERE connection_id=$1",
                        &[&conn.id],
                    )
                    .await
                    .unwrap();
                (row.get(0), row.get(1))
            };
            assert_eq!(total_secrets, 3);
            assert_eq!(active_secrets, 0);
        }

        pool.close();
        Ok(())
    })
    .await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17; explicit include-ignored only"]
async fn account_bridge_people_admin_cascade_and_persisted_model_catalog_revisions() {
    let admin = harness::admin_config("native0057_people_catalog");
    harness::with_temp_database(&admin, "bridge57cat", |config| async move {
        let pool = pool::connect(&config.with_max_pool_size(8))
            .await
            .map_err(|e| e.to_string())?;
        let mut client = pool.get().await.map_err(|e| e.to_string())?;
        fresh::apply(&mut client)
            .await
            .map_err(|e| e.to_string())?;
        client
            .batch_execute(
                "INSERT INTO public.users(id,email,auth_generation) VALUES\
                   ('alice','alice@example.test',7),('admin-1','admin-1@example.test',2);\
                 INSERT INTO public.user_roles(user_id,role) VALUES\
                   ('alice','user'),('admin-1','admin');",
            )
            .await
            .map_err(|e| e.to_string())?;
        drop(client);

        let vault = test_vault();
        let store = make_store(pool.clone(), vault.clone());
        let alice7 = auth_ctx("alice", 7, Role::User);
        let cancel = CancellationToken::new();

        let attempt = store
            .begin_login_attempt(&alice7, AccountBridgeConnector::Qwen, None, &cancel, deadline())
            .await
            .unwrap();
        let tok = SensitiveAccountBridgeTokens::from_json_bytes(br#"{"k":"v1"}"#).unwrap();
        let conn = store
            .complete_login_attempt(
                &alice7,
                attempt,
                CompleteBridgeLogin {
                    connection_name: "Qwen Bridge",
                    account_id: "acct-qwen-1",
                    tokens: &tok,
                    expires_at: 1_900_005_000,
                },
                &cancel,
                deadline(),
            )
            .await
            .unwrap();

        // 1. Model catalog refresh: insert (rev=1) -> display-name-only (rev=1) -> retire (rev=2) -> unretire (rev=3).
        // Non-positive expected_credential_generation must be rejected as InvalidInput, and a
        // mismatched generation must be rejected inside FOR SHARE tx as Conflict without writing.
        for bad_gen in [0_i64, -1_i64] {
            assert_eq!(
                store
                    .refresh_model_catalog(
                        &alice7,
                        conn.id,
                        1,
                        Some(bad_gen),
                        &[AccountBridgeCatalogInput {
                            model: "qwen3-invalid".to_owned(),
                            name: "Qwen3 Invalid".to_owned(),
                        }],
                        &cancel,
                        deadline(),
                    )
                    .await
                    .unwrap_err(),
                AccountBridgeAuthorityError::InvalidInput
            );
        }
        assert_eq!(
            store
                .refresh_model_catalog(
                    &alice7,
                    conn.id,
                    1,
                    Some(conn.credential_generation + 1),
                    &[AccountBridgeCatalogInput {
                        model: "qwen3-stale".to_owned(),
                        name: "Qwen3 Stale".to_owned(),
                    }],
                    &cancel,
                    deadline(),
                )
                .await
                .unwrap_err(),
            AccountBridgeAuthorityError::Conflict
        );
        let r1 = store
            .refresh_model_catalog(
                &alice7,
                conn.id,
                1,
                Some(conn.credential_generation),
                &[
                    AccountBridgeCatalogInput {
                        model: "qwen3-coder".to_owned(),
                        name: "Qwen3 Coder".to_owned(),
                    },
                    AccountBridgeCatalogInput {
                        model: "qwen3-max".to_owned(),
                        name: "Qwen3 Max".to_owned(),
                    },
                ],
                &cancel,
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(r1.active_count, 2);
        assert_eq!(r1.retired_count, 0);

        // Display-name-only update preserves catalog_revision=1.
        store
            .refresh_model_catalog(
                &alice7,
                conn.id,
                1,
                Some(conn.credential_generation),
                &[
                    AccountBridgeCatalogInput {
                        model: "qwen3-coder".to_owned(),
                        name: "Qwen3 Coder Renamed".to_owned(),
                    },
                    AccountBridgeCatalogInput {
                        model: "qwen3-max".to_owned(),
                        name: "Qwen3 Max".to_owned(),
                    },
                ],
                &cancel,
                deadline(),
            )
            .await
            .unwrap();
        let page1 = store
            .list_model_catalog(
                &alice7,
                AccountBridgeCatalogQuery {
                    connection_id: Some(conn.id),
                    include_retired: true,
                    after_model_id: None,
                    limit: 1,
                },
                &cancel,
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(page1.len(), 1);
        assert_eq!(page1[0].model, "qwen3-coder");
        assert_eq!(page1[0].name, "Qwen3 Coder Renamed");
        assert_eq!(page1[0].catalog_revision, 1);
        let page2 = store
            .list_model_catalog(
                &alice7,
                AccountBridgeCatalogQuery {
                    connection_id: Some(conn.id),
                    include_retired: true,
                    after_model_id: Some(&page1[0].model_id),
                    limit: 10,
                },
                &cancel,
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(page2.len(), 1);
        assert_eq!(page2[0].model, "qwen3-max");

        // Retiring qwen3-max bumps its catalog_revision to 2.
        let r3 = store
            .refresh_model_catalog(
                &alice7,
                conn.id,
                1,
                Some(conn.credential_generation),
                &[AccountBridgeCatalogInput {
                    model: "qwen3-coder".to_owned(),
                    name: "Qwen3 Coder Renamed".to_owned(),
                }],
                &cancel,
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(r3.active_count, 1);
        assert_eq!(r3.retired_count, 1);
        let active_only = store
            .list_model_catalog(
                &alice7,
                AccountBridgeCatalogQuery {
                    connection_id: Some(conn.id),
                    include_retired: false,
                    after_model_id: None,
                    limit: 10,
                },
                &cancel,
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(active_only.len(), 1);
        let all_entries = store
            .list_model_catalog(
                &alice7,
                AccountBridgeCatalogQuery {
                    connection_id: Some(conn.id),
                    include_retired: true,
                    after_model_id: None,
                    limit: 10,
                },
                &cancel,
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(all_entries.len(), 2);
        assert!(all_entries[1].retired);
        assert_eq!(all_entries[1].catalog_revision, 2);

        // Un-retiring qwen3-max bumps its catalog_revision to 3.
        store
            .refresh_model_catalog(
                &alice7,
                conn.id,
                1,
                Some(conn.credential_generation),
                &[
                    AccountBridgeCatalogInput {
                        model: "qwen3-coder".to_owned(),
                        name: "Qwen3 Coder Renamed".to_owned(),
                    },
                    AccountBridgeCatalogInput {
                        model: "qwen3-max".to_owned(),
                        name: "Qwen3 Max".to_owned(),
                    },
                ],
                &cancel,
                deadline(),
            )
            .await
            .unwrap();
        let unretired = store
            .list_model_catalog(
                &alice7,
                AccountBridgeCatalogQuery {
                    connection_id: Some(conn.id),
                    include_retired: false,
                    after_model_id: None,
                    limit: 10,
                },
                &cancel,
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(unretired.len(), 2);
        assert_eq!(unretired[1].catalog_revision, 3);
        assert!(!unretired[1].retired);

        // 2. Start a pending login attempt AND a pending refresh, then advance alice's
        // auth_generation via PostgresPeopleAdministration -> all 4 tables must cascade!
        let pending_att = store
            .begin_login_attempt(&alice7, AccountBridgeConnector::Kimi, None, &cancel, deadline())
            .await
            .unwrap();
        let pending_att_id = pending_att.attempt_id();
        let (refresh_sess, _) = store
            .begin_refresh(&alice7, conn.id, 1, &cancel, deadline())
            .await
            .unwrap();
        let pending_op_id = refresh_sess.operation_id();
        drop(refresh_sess);

        let people = PostgresPeopleAdministration::new(
            pool.clone(),
            None,
            AUDIT_KEY.to_vec(),
        )
        .unwrap();
        people
            .change_role(&ActorId::new("admin-1"), &ActorId::new("alice"), Role::Admin)
            .await
            .unwrap();

        // Check all 4 account_bridge tables cascaded atomically with auth_generation bump 7 -> 8.
        {
            let client = pool.get().await.unwrap();
            let att_state: String = client
                .query_one(
                    "SELECT state FROM public.account_bridge_login_attempts WHERE id=$1",
                    &[&pending_att_id],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(att_state, "cancelled");
            let op_state: String = client
                .query_one(
                    "SELECT state FROM public.account_bridge_operations WHERE id=$1",
                    &[&pending_op_id],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(op_state, "auth_required");
            let unretired_secrets: i64 = client
                .query_one(
                    "SELECT count(*) FROM public.account_bridge_secrets WHERE connection_id=$1 AND retired_at IS NULL",
                    &[&conn.id],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(unretired_secrets, 0);
            let conn_row = client
                .query_one(
                    "SELECT state, credential_generation, current_secret_id, pending_operation_id \
                     FROM public.account_bridge_connections WHERE id=$1",
                    &[&conn.id],
                )
                .await
                .unwrap();
            assert_eq!(conn_row.get::<_, String>(0), "auth_required");
            assert_eq!(conn_row.get::<_, i64>(1), 3); // max(conn=1, secret=1, op.to=2) + 1 = 3
            assert_eq!(conn_row.get::<_, Option<Uuid>>(2), None);
            assert_eq!(conn_row.get::<_, Option<Uuid>>(3), None);
        }

        let alice8 = auth_ctx("alice", 8, Role::Admin);
        assert_eq!(
            store
                .load_ready_credentials(&alice8, conn.id, Some(1), &cancel, deadline())
                .await
                .unwrap_err(),
            AccountBridgeAuthorityError::AuthRequired
        );

        // list_connections & list_model_catalog reflect auth_generation mismatch as auth_required / enabled=false.
        let listed_after = store
            .list_connections(&alice8, &cancel, deadline())
            .await
            .unwrap();
        assert_eq!(listed_after.len(), 1);
        assert_eq!(listed_after[0].state, AccountBridgeConnectionState::AuthRequired);
        let catalog_after = store
            .list_model_catalog(
                &alice8,
                AccountBridgeCatalogQuery {
                    connection_id: Some(conn.id),
                    include_retired: false,
                    after_model_id: None,
                    limit: 10,
                },
                &cancel,
                deadline(),
            )
            .await
            .unwrap();
        assert_eq!(catalog_after.len(), 2);
        assert!(catalog_after.iter().all(|entry| !entry.enabled));

        pool.close();
        Ok(())
    })
    .await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17; explicit include-ignored only"]
async fn account_bridge_coordinator_pg17_end_to_end_login_refresh_catalog_fold_and_disconnect() {
    use async_trait::async_trait;
    use openmybot_application::account_bridge::{
        AccountBridgeAdministration, AccountBridgeBrowserOpenError, AccountBridgeBrowserOpener,
        AccountBridgeCoordinator, AccountBridgeFetchedModel, AccountBridgePlugin,
        AccountBridgePluginChallenge, AccountBridgePluginError, AccountBridgePluginPoll,
        AccountBridgePluginRefreshed,
    };
    use openmybot_contracts::account_bridge::{
        AccountBridgeLoginChallenge, AccountBridgeModelCatalogPageRequest,
        AccountBridgeRemoteRevocation, BeginAccountBridgeLogin, DisconnectAccountBridgeConnection,
        RefreshAccountBridgeModelCatalog,
    };
    use openmybot_contracts::error::AppError;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    struct StubBrowser(Mutex<Vec<String>>);
    #[async_trait]
    impl AccountBridgeBrowserOpener for StubBrowser {
        async fn open_https_url(
            &self,
            https_url: &str,
        ) -> Result<(), AccountBridgeBrowserOpenError> {
            self.0.lock().unwrap().push(https_url.to_owned());
            Ok(())
        }
    }

    struct StubPlugin {
        polls: Mutex<VecDeque<Result<AccountBridgePluginPoll, AccountBridgePluginError>>>,
        models: Mutex<VecDeque<Result<Vec<AccountBridgeFetchedModel>, AccountBridgePluginError>>>,
        refresh: Mutex<Option<Result<AccountBridgePluginRefreshed, AccountBridgePluginError>>>,
        revoked: Mutex<usize>,
    }

    #[async_trait]
    impl AccountBridgePlugin for StubPlugin {
        async fn login_start(
            &self,
            _attempt_id: Uuid,
            _connector: AccountBridgeConnector,
        ) -> Result<AccountBridgePluginChallenge, AccountBridgePluginError> {
            Ok(AccountBridgePluginChallenge::Browser {
                authorization_url: "https://vendor.example/auth?state=TOP-SECRET".to_owned(),
            })
        }

        async fn login_poll(
            &self,
            _attempt_id: Uuid,
        ) -> Result<AccountBridgePluginPoll, AccountBridgePluginError> {
            self.polls
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Err(AccountBridgePluginError::Unavailable))
        }

        async fn login_cancel(&self, _attempt_id: Uuid) -> Result<(), AccountBridgePluginError> {
            Ok(())
        }

        async fn refresh(
            &self,
            _connection_id: Uuid,
            _connector: AccountBridgeConnector,
            _credential_generation: u64,
            _current_token_set: &SecretBytes,
        ) -> Result<AccountBridgePluginRefreshed, AccountBridgePluginError> {
            self.refresh
                .lock()
                .unwrap()
                .take()
                .unwrap_or(Err(AccountBridgePluginError::Unavailable))
        }

        async fn fetch_models(
            &self,
            _connection_id: Uuid,
            _connector: AccountBridgeConnector,
            _credential_generation: u64,
            _token_set: &SecretBytes,
        ) -> Result<Vec<AccountBridgeFetchedModel>, AccountBridgePluginError> {
            self.models
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Ok(Vec::new()))
        }

        async fn fetch_usage(
            &self,
            _connection_id: Uuid,
            _connector: AccountBridgeConnector,
            _credential_generation: u64,
            _token_set: &SecretBytes,
        ) -> Result<serde_json::Map<String, serde_json::Value>, AccountBridgePluginError> {
            Ok(serde_json::Map::new())
        }

        async fn revoke(
            &self,
            _connection_id: Uuid,
            _connector: AccountBridgeConnector,
            _token_set: &SecretBytes,
        ) -> AccountBridgeRemoteRevocation {
            *self.revoked.lock().unwrap() += 1;
            AccountBridgeRemoteRevocation::Revoked
        }
    }

    let admin = harness::admin_config("native0057_coordinator_e2e");
    harness::with_temp_database(&admin, "bridge57e2e", |config| async move {
        let pool = pool::connect(&config.with_max_pool_size(8))
            .await
            .map_err(|e| e.to_string())?;
        let mut client = pool.get().await.map_err(|e| e.to_string())?;
        fresh::apply(&mut client)
            .await
            .map_err(|e| e.to_string())?;
        client
            .batch_execute(
                "INSERT INTO public.users(id,email,auth_generation) VALUES('alice','alice@example.test',7);\
                 INSERT INTO public.user_roles(user_id,role) VALUES('alice','user');",
            )
            .await
            .map_err(|e| e.to_string())?;
        drop(client);

        let store = Arc::new(make_store(pool.clone(), test_vault()));
        let browser = Arc::new(StubBrowser(Mutex::new(Vec::new())));
        let plugin = Arc::new(StubPlugin {
            polls: Mutex::new(VecDeque::from([Ok(AccountBridgePluginPoll::Completed {
                account_id: "acct-e2e-1".to_owned(),
                token_set: SecretBytes::new(br#"{"access":"tok-v1"}"#.to_vec()),
                expires_at: 4_102_444_800,
            })])),
            models: Mutex::new(VecDeque::from([
                // 1st call is consumed by `get_login` initial catalog sync (must NOT trigger refresh);
                // 2nd + 3rd exercise explicit `refresh_model_catalog` strict refresh 1 -> 2.
                Err(AccountBridgePluginError::CredentialExpired),
                Err(AccountBridgePluginError::CredentialExpired),
                Ok(vec![
                    AccountBridgeFetchedModel {
                        id: "claude-sonnet".to_owned(),
                        display_name: "Claude Sonnet".to_owned(),
                    },
                    AccountBridgeFetchedModel {
                        id: "claude-opus".to_owned(),
                        display_name: "Claude Opus".to_owned(),
                    },
                ]),
            ])),
            refresh: Mutex::new(Some(Ok(AccountBridgePluginRefreshed {
                token_set: SecretBytes::new(br#"{"access":"tok-v2"}"#.to_vec()),
                expires_at: 4_102_448_400,
            }))),
            revoked: Mutex::new(0),
        });
        let coordinator = AccountBridgeCoordinator::new(store, plugin.clone(), browser.clone());
        let alice7 = auth_ctx("alice", 7, Role::User);

        let started = coordinator
            .begin_login(
                &alice7,
                BeginAccountBridgeLogin {
                    connector: AccountBridgeConnector::Anthropic,
                    connection_id: None,
                    name: Some("Anthropic Personal".to_owned()),
                },
            )
            .await
            .unwrap();
        assert_eq!(started.challenge, Some(AccountBridgeLoginChallenge::Browser));
        assert!(!serde_json::to_string(&started).unwrap().contains("TOP-SECRET"));
        assert_eq!(
            browser.0.lock().unwrap().as_slice(),
            &["https://vendor.example/auth?state=TOP-SECRET"]
        );

        let completed = coordinator
            .get_login(&alice7, started.attempt_id)
            .await
            .unwrap();
        assert_eq!(completed.state, AccountBridgeLoginAttemptState::Completed);
        let conn = completed.connection.unwrap();
        assert_eq!(conn.credential_generation, 1);

        // Catalog refresh hits CredentialExpired -> strict refresh advances gen 1 -> 2 -> stores 2 models.
        let refreshed = coordinator
            .refresh_model_catalog(
                &alice7,
                RefreshAccountBridgeModelCatalog {
                    connection_id: conn.id.clone(),
                    expected_connection_revision: conn.revision,
                },
            )
            .await
            .unwrap();
        assert_eq!(refreshed.active_count, 2);

        let list = coordinator.list_connections(&alice7).await.unwrap();
        assert_eq!(list.connections.len(), 1);
        assert_eq!(list.connections[0].credential_generation, 2);
        assert!(!list.connections[0].needs_login);

        let page = coordinator
            .list_model_catalog(&alice7, AccountBridgeModelCatalogPageRequest::default())
            .await
            .unwrap();
        assert_eq!(page.models.len(), 2);
        assert!(page.models.iter().all(|m| m.enabled && m.image_input.is_none()));

        // Simulate restore advancing users.auth_generation 7 -> 8 without touching account_bridge_connections:
        // list_connections must fold state -> auth_required (needs_login=true) and catalog entries -> enabled=false!
        {
            let client = pool.get().await.unwrap();
            client
                .execute(
                    "UPDATE public.users SET auth_generation=8 WHERE id='alice'",
                    &[],
                )
                .await
                .unwrap();
        }
        let alice8 = auth_ctx("alice", 8, Role::User);
        let folded = coordinator.list_connections(&alice8).await.unwrap();
        assert_eq!(
            folded.connections[0].state,
            AccountBridgeConnectionState::AuthRequired
        );
        assert!(folded.connections[0].needs_login);
        let folded_cat = coordinator
            .list_model_catalog(&alice8, AccountBridgeModelCatalogPageRequest::default())
            .await
            .unwrap();
        assert_eq!(folded_cat.models.len(), 2);
        assert!(folded_cat.models.iter().all(|m| !m.enabled));

        // Disconnect at gen 8 (not operable -> remote_revocation == NotAttempted, zero plugin revoke calls).
        assert_eq!(
            coordinator
                .disconnect_connection(
                    &alice8,
                    DisconnectAccountBridgeConnection {
                        connection_id: conn.id.clone(),
                        expected_connection_revision: 99,
                    },
                )
                .await
                .unwrap_err(),
            AppError::RequestConflict {
                resource: "account_bridge_connection"
            }
        );
        let disc = coordinator
            .disconnect_connection(
                &alice8,
                DisconnectAccountBridgeConnection {
                    connection_id: conn.id,
                    expected_connection_revision: 1,
                },
            )
            .await
            .unwrap();
        assert!(disc.local_disconnected);
        assert_eq!(
            disc.remote_revocation,
            AccountBridgeRemoteRevocation::NotAttempted
        );
        assert_eq!(*plugin.revoked.lock().unwrap(), 0);

        pool.close();
        Ok(())
    })
    .await;
}
