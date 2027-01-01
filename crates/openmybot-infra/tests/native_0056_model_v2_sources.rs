//! Native 0056 model V2 sources migration and SDK gateway model catalog tests (spec revision R489).

mod harness;

use openmybot_infra::db::native::{self, ApplyOutcome};
use openmybot_infra::db::schema_facts::SchemaFacts;
use openmybot_infra::db::tables::{
    NATIVE_0056_TABLES, TableRow, run_model_selection_v2_snapshots, sdk_gateway_model_catalogs,
};
use openmybot_infra::db::{
    baseline, custom_model_v2_schema, desktop_vault_canary, fresh, pool, schema_facts,
};
use serde_json::Value;
use time::OffsetDateTime;
use tokio_postgres::Client;
use tokio_postgres::error::SqlState;
use uuid::Uuid;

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

fn assert_fk_violation(err: &tokio_postgres::Error, expected_constraint: &str) {
    let db = err.as_db_error().expect("expected PostgreSQL DB error");
    assert_eq!(
        db.code(),
        &SqlState::FOREIGN_KEY_VIOLATION,
        "unexpected error: {db}"
    );
    assert_eq!(
        db.constraint(),
        Some(expected_constraint),
        "unexpected constraint for error: {db}"
    );
}

async fn seed_user_and_run(client: &Client, user_id: &str, thread_id: &str, run_id: &str) {
    client
        .execute(
            "INSERT INTO public.users (id, email, name, auth_generation)
             VALUES ($1, $2, 'Test Owner', 1)
             ON CONFLICT (id) DO NOTHING",
            &[&user_id, &format!("{user_id}@example.test")],
        )
        .await
        .unwrap();
    client
        .execute(
            "INSERT INTO public.agents (id, name, type, configuration)
             VALUES ('bot-0056', 'Bot', 'built_in', '{}'::jsonb)
             ON CONFLICT (id) DO NOTHING",
            &[],
        )
        .await
        .unwrap();
    client
        .execute(
            "INSERT INTO public.threads
             (thread_id, deployment_id, tenant_id, created_by, anchor_kind, anchor_id, status)
             SELECT $1, 'dep-1', 'tenant-1', $2, 'direct_bot', 'bot-0056', 'active'
             WHERE NOT EXISTS (SELECT 1 FROM public.threads WHERE thread_id = $1)",
            &[&thread_id, &user_id],
        )
        .await
        .unwrap();
    client
        .execute(
            "INSERT INTO public.runs
             (run_id, thread_id, bot_id, actor_id, foreground, status, fencing_token, started_at)
             VALUES ($1, $2, 'bot-0056', $3, false, 'running', 1, clock_timestamp())",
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

async fn insert_catalog_row(
    client: &Client,
    row: &sdk_gateway_model_catalogs::Row,
) -> Result<u64, tokio_postgres::Error> {
    let placeholders = (1..=sdk_gateway_model_catalogs::COLUMNS.len())
        .map(|i| format!("${i}"))
        .collect::<Vec<_>>()
        .join(", ");
    client
        .execute(
            &format!(
                "INSERT INTO public.{} ({}) VALUES ({placeholders})",
                sdk_gateway_model_catalogs::TABLE_NAME,
                sdk_gateway_model_catalogs::COLUMNS.join(", ")
            ),
            &row.as_sql_params(),
        )
        .await
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17; explicit include-ignored only"]
async fn native_0056_upgrades_from_0055_preserves_custom_row_and_matches_frozen_oracles() {
    let admin = harness::admin_config("native0056_upgrade");
    let expected_public: SchemaFacts =
        serde_json::from_str(include_str!("../../../fixtures/db/schema-0056.json"))
            .expect("schema-0056 fixture must parse");
    let expected_snapshot_oracle: Value = serde_json::from_str(include_str!(
        "../../../fixtures/db/custom-model-v2-snapshots-0056.json"
    ))
    .expect("custom-model-v2-snapshots-0056 fixture must parse");

    let expected_public_upgrade = expected_public.clone();
    let expected_snapshot_upgrade = expected_snapshot_oracle.clone();
    harness::with_temp_database(&admin, "v2sources56upg", |config| async move {
        let pool = pool::connect(&config).await.map_err(|e| e.to_string())?;
        let mut client = pool.get().await.map_err(|e| e.to_string())?;
        baseline::apply(&client).await.map_err(|e| e.to_string())?;
        assert_eq!(
            native::apply_through(&mut client, native::NATIVE_0055_VERSION)
                .await
                .map_err(|e| e.to_string())?,
            ApplyOutcome::Applied
        );
        // Pre-upgrade 0055 must pass legacy 0047 snapshot oracle and pre-upgrade canary check.
        custom_model_v2_schema::verify(&client)
            .await
            .map_err(|e| e.to_string())?;
        drop(client);
        let pre = desktop_vault_canary::verify_pre_upgrade_layout(&pool)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(pre.native_version(), native::NATIVE_0055_VERSION);

        let mut client = pool.get().await.map_err(|e| e.to_string())?;
        seed_user_and_run(&client, "owner-55", "thread-55", "run-55-custom").await;
        let conn_id = Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap();
        let secret_id = Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap();
        let now = OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_760_000_000);
        client
            .execute(
                "INSERT INTO openbot_internal.run_model_selection_v2_snapshots (
                    run_id, deployment_id, tenant_id, owner_user_id, auth_generation,
                    connection_id, connection_revision, secret_id, protocol, endpoint,
                    model, created_at, snapshot_schema, source, model_id,
                    catalog_revision, dataset_id, dataset_binding_schema,
                    dataset_initial_origin, dataset_binding_created_at, credential_policy
                 ) VALUES (
                    $1, 'dep-1', 'tenant-1', 'owner-55', 1,
                    $2, 1, $3, 'anthropic_messages', 'https://api.example.test',
                    'claude-sonnet', $4, 2, 'custom', $5,
                    1, 'dataset-1', 1, 'desktop_canary', $4, 'custom_fixed_secret_revision_v1'
                 )",
                &[
                    &"run-55-custom",
                    &conn_id,
                    &secret_id,
                    &now,
                    &format!("custom:{conn_id}"),
                ],
            )
            .await
            .map_err(|e| e.to_string())?;

        // Upgrade 0055 -> 0056 and verify idempotent replay.
        assert_eq!(
            native::apply_through(&mut client, native::NATIVE_0056_VERSION)
                .await
                .map_err(|e| e.to_string())?,
            ApplyOutcome::Applied
        );
        assert_eq!(
            native::apply_through(&mut client, native::NATIVE_0056_VERSION)
                .await
                .map_err(|e| e.to_string())?,
            ApplyOutcome::AlreadyApplied
        );

        // Existing custom row stays untouched and decodes with secret_id=Some, account_subject=None.
        let pg_row = client
            .query_one(
                "SELECT * FROM openbot_internal.run_model_selection_v2_snapshots WHERE run_id = $1",
                &[&"run-55-custom"],
            )
            .await
            .map_err(|e| e.to_string())?;
        let decoded =
            run_model_selection_v2_snapshots::Row::try_from(&pg_row).map_err(|e| e.to_string())?;
        assert_eq!(decoded.run_id, "run-55-custom");
        assert_eq!(decoded.source, "custom");
        assert_eq!(decoded.connection_id, conn_id);
        assert_eq!(decoded.secret_id, Some(secret_id));
        assert_eq!(decoded.account_subject, None);
        assert_eq!(decoded.credential_policy, "custom_fixed_secret_revision_v1");

        // Exact schema oracle and fixture checks on upgraded 0056 DB.
        custom_model_v2_schema::verify(&client)
            .await
            .map_err(|e| e.to_string())?;
        let obs = custom_model_v2_schema::capture(&client)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(obs["schema"], expected_snapshot_upgrade["schema"]);
        let actual_public = schema_facts::fetch(&client)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(actual_public, expected_public_upgrade);

        assert_eq!(NATIVE_0056_TABLES.len(), 1);
        let catalog_spec = &NATIVE_0056_TABLES[0];
        let catalog_table = actual_public
            .table(catalog_spec.name)
            .expect("sdk_gateway_model_catalogs present in public schema");
        // At version 0056, `sdk_gateway_model_catalogs` has its initial 15 columns
        // (`native_0059` appends column 16 `free_pool_eligible`).
        assert_eq!(catalog_table.columns.len(), 15);
        for (actual_col, expected_col) in catalog_table
            .columns
            .iter()
            .zip(catalog_spec.column_specs[..15].iter())
        {
            assert_eq!(actual_col.name, expected_col.name);
            assert_eq!(actual_col.sql_type, expected_col.sql_type);
            assert_eq!(actual_col.notnull, expected_col.not_null);
        }

        drop(client);
        let post56 = desktop_vault_canary::verify_pre_upgrade_layout(&pool)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(post56.native_version(), native::NATIVE_0056_VERSION);
        pool.close();
        Ok(())
    })
    .await;

    // Fresh install through 0056 produces identical 0056 oracles.
    harness::with_temp_database(&admin, "v2sources56fresh", |config| async move {
        let pool = pool::connect(&config).await.map_err(|e| e.to_string())?;
        let mut client = pool.get().await.map_err(|e| e.to_string())?;
        baseline::apply(&client).await.map_err(|e| e.to_string())?;
        native::apply_through(&mut client, native::NATIVE_0056_VERSION)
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
        let fresh56 = desktop_vault_canary::verify_pre_upgrade_layout(&pool)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(fresh56.native_version(), native::NATIVE_0056_VERSION);
        pool.close();
        Ok(())
    })
    .await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17; explicit include-ignored only"]
async fn native_0056_enforces_snapshot_pairing_and_catalog_constraints_on_pg17() {
    let admin = harness::admin_config("native0056_constraints");
    harness::with_temp_database(&admin, "v2sources56chk", |config| async move {
        let pool = pool::connect(&config).await.map_err(|e| e.to_string())?;
        let mut client = pool.get().await.map_err(|e| e.to_string())?;
        fresh::apply(&mut client).await.map_err(|e| e.to_string())?;

        let now = OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_760_000_000);
        let custom_conn = Uuid::parse_str("33333333-3333-4333-8333-333333333333").unwrap();
        let custom_secret = Uuid::parse_str("44444444-4444-4444-8444-444444444444").unwrap();
        let sdk_conn = Uuid::parse_str("55555555-5555-4555-8555-555555555555").unwrap();

        let make_custom = |run_id: &str, protocol: &str| run_model_selection_v2_snapshots::Row {
            run_id: run_id.to_owned(),
            deployment_id: "dep-1".to_owned(),
            tenant_id: "tenant-1".to_owned(),
            owner_user_id: "owner-1".to_owned(),
            auth_generation: 1,
            connection_id: custom_conn,
            connection_revision: 1,
            secret_id: Some(custom_secret),
            protocol: protocol.to_owned(),
            endpoint: "https://custom.example.test".to_owned(),
            model: "custom-model".to_owned(),
            created_at: now,
            snapshot_schema: 2,
            source: "custom".to_owned(),
            model_id: format!("custom:{custom_conn}"),
            catalog_revision: 1,
            dataset_id: "dataset-1".to_owned(),
            dataset_binding_schema: 1,
            dataset_initial_origin: "desktop_canary".to_owned(),
            dataset_binding_created_at: now,
            credential_policy: "custom_fixed_secret_revision_v1".to_owned(),
            account_subject: None,
        };

        let make_sdk = |run_id: &str, protocol: &str, model: &str| run_model_selection_v2_snapshots::Row {
            run_id: run_id.to_owned(),
            deployment_id: "dep-1".to_owned(),
            tenant_id: "tenant-1".to_owned(),
            owner_user_id: "owner-1".to_owned(),
            auth_generation: 1,
            connection_id: sdk_conn,
            connection_revision: 2,
            secret_id: None,
            protocol: protocol.to_owned(),
            endpoint: "https://gateway.example.test".to_owned(),
            model: model.to_owned(),
            created_at: now,
            snapshot_schema: 2,
            source: "sdk_gateway".to_owned(),
            model_id: format!("sdk_gateway:{sdk_conn}:{model}"),
            catalog_revision: 3,
            dataset_id: "dataset-1".to_owned(),
            dataset_binding_schema: 1,
            dataset_initial_origin: "desktop_canary".to_owned(),
            dataset_binding_created_at: now,
            credential_policy: "sdk_gateway_strict_token_v1".to_owned(),
            account_subject: Some("acct-subject-001".to_owned()),
        };

        // 1. Valid custom snapshots (all 3 protocols) & valid sdk_gateway snapshots (2 protocols + max 463-byte model).
        for (idx, proto) in [
            "openai_chat_completions",
            "openai_responses",
            "anthropic_messages",
        ]
        .iter()
        .enumerate()
        {
            let run_id = format!("run-custom-ok-{idx}");
            seed_user_and_run(&client, "owner-1", "thread-1", &run_id).await;
            let row = make_custom(&run_id, proto);
            insert_snapshot_row(&client, &row).await.unwrap();
            let got = client
                .query_one(
                    "SELECT * FROM openbot_internal.run_model_selection_v2_snapshots WHERE run_id = $1",
                    &[&run_id],
                )
                .await
                .unwrap();
            assert_eq!(
                run_model_selection_v2_snapshots::Row::try_from(&got).unwrap(),
                row
            );
        }

        let max_model = "m".repeat(463);
        for (idx, (proto, model)) in [
            ("openai_chat_completions", "gpt-5"),
            ("anthropic_messages", "claude-sonnet"),
            ("anthropic_messages", max_model.as_str()),
        ]
        .iter()
        .enumerate()
        {
            let run_id = format!("run-sdk-ok-{idx}");
            seed_user_and_run(&client, "owner-1", "thread-1", &run_id).await;
            let row = make_sdk(&run_id, proto, model);
            assert!(row.model_id.len() <= 512);
            insert_snapshot_row(&client, &row).await.unwrap();
            let got = client
                .query_one(
                    "SELECT * FROM openbot_internal.run_model_selection_v2_snapshots WHERE run_id = $1",
                    &[&run_id],
                )
                .await
                .unwrap();
            assert_eq!(
                run_model_selection_v2_snapshots::Row::try_from(&got).unwrap(),
                row
            );
        }

        // 2. Snapshot negative CHECK rejections.
        seed_user_and_run(&client, "owner-1", "thread-1", "run-neg").await;

        // PG evaluates CHECK constraints alphabetically; credential_policy_check also pins
        // source IN ('custom', 'sdk_gateway') and runs before source_check (whose exact
        // definition is locked by custom-model-v2-snapshots-0056.json).
        let mut bad_source = make_sdk("run-neg", "anthropic_messages", "m1");
        bad_source.source = "account_bridge".to_owned();
        assert_check_violation(
            &insert_snapshot_row(&client, &bad_source).await.unwrap_err(),
            "run_model_selection_v2_snapshots_credential_policy_check",
        );

        let mut custom_wrong_policy = make_custom("run-neg", "anthropic_messages");
        custom_wrong_policy.credential_policy = "sdk_gateway_strict_token_v1".to_owned();
        assert_check_violation(
            &insert_snapshot_row(&client, &custom_wrong_policy)
                .await
                .unwrap_err(),
            "run_model_selection_v2_snapshots_credential_policy_check",
        );

        let mut sdk_wrong_policy = make_sdk("run-neg", "anthropic_messages", "m1");
        sdk_wrong_policy.credential_policy = "custom_fixed_secret_revision_v1".to_owned();
        assert_check_violation(
            &insert_snapshot_row(&client, &sdk_wrong_policy)
                .await
                .unwrap_err(),
            "run_model_selection_v2_snapshots_credential_policy_check",
        );

        let mut custom_null_secret = make_custom("run-neg", "anthropic_messages");
        custom_null_secret.secret_id = None;
        assert_check_violation(
            &insert_snapshot_row(&client, &custom_null_secret)
                .await
                .unwrap_err(),
            "run_model_selection_v2_snapshots_credential_policy_check",
        );

        let mut sdk_non_null_secret = make_sdk("run-neg", "anthropic_messages", "m1");
        sdk_non_null_secret.secret_id = Some(custom_secret);
        assert_check_violation(
            &insert_snapshot_row(&client, &sdk_non_null_secret)
                .await
                .unwrap_err(),
            "run_model_selection_v2_snapshots_credential_policy_check",
        );

        let mut custom_with_subject = make_custom("run-neg", "anthropic_messages");
        custom_with_subject.account_subject = Some("acct-1".to_owned());
        assert_check_violation(
            &insert_snapshot_row(&client, &custom_with_subject)
                .await
                .unwrap_err(),
            "run_model_selection_v2_snapshots_credential_policy_check",
        );

        let mut sdk_null_subject = make_sdk("run-neg", "anthropic_messages", "m1");
        sdk_null_subject.account_subject = None;
        assert_check_violation(
            &insert_snapshot_row(&client, &sdk_null_subject)
                .await
                .unwrap_err(),
            "run_model_selection_v2_snapshots_credential_policy_check",
        );

        let mut sdk_responses_proto = make_sdk("run-neg", "openai_responses", "m1");
        sdk_responses_proto.protocol = "openai_responses".to_owned();
        assert_check_violation(
            &insert_snapshot_row(&client, &sdk_responses_proto)
                .await
                .unwrap_err(),
            "run_model_selection_v2_snapshots_credential_policy_check",
        );

        for bad_subj in ["".to_owned(), "a".repeat(257), "acct\x07x".to_owned(), "acct\u{0085}x".to_owned()] {
            let mut row = make_sdk("run-neg", "anthropic_messages", "m1");
            row.account_subject = Some(bad_subj);
            assert_check_violation(
                &insert_snapshot_row(&client, &row).await.unwrap_err(),
                "run_model_selection_v2_snapshots_account_subject_check",
            );
        }

        let mut sdk_bad_model_id = make_sdk("run-neg", "anthropic_messages", "m1");
        sdk_bad_model_id.model_id = format!("sdk_gateway:{sdk_conn}:other");
        assert_check_violation(
            &insert_snapshot_row(&client, &sdk_bad_model_id)
                .await
                .unwrap_err(),
            "run_model_selection_v2_snapshots_model_id_shape",
        );

        let too_long_model = "m".repeat(464);
        let sdk_over_512 = make_sdk("run-neg", "anthropic_messages", &too_long_model);
        assert_eq!(sdk_over_512.model_id.len(), 513);
        assert_check_violation(
            &insert_snapshot_row(&client, &sdk_over_512).await.unwrap_err(),
            "run_model_selection_v2_snapshots_model_id_shape",
        );

        // 3. public.sdk_gateway_model_catalogs positive tri-state image_input, request_betas & FK tests.
        client
            .execute(
                "INSERT INTO public.sdk_gateway_connections (
                    id, deployment_id, tenant_id, owner_user_id, name, issuer, client_id,
                    account_id, organization_id, auth_contract_version, error_contract_version,
                    enabled, revision, credential_generation, auth_generation, state,
                    current_secret_id, pending_operation_id, created_at, updated_at
                 ) VALUES (
                    $1, 'dep-1', 'tenant-1', 'owner-1', 'SDK Conn', 'https://gateway.example.test',
                    'client-1', 'acct-subject-001', NULL, 2, 1, true, 1, 1, 1, 'missing',
                    NULL, NULL, $2, $2
                 )",
                &[&sdk_conn, &now],
            )
            .await
            .unwrap();

        let make_cat = |model: &str, proto: &str, image_input: Option<bool>, betas: &str| {
            sdk_gateway_model_catalogs::Row {
                model_id: format!("sdk_gateway:{sdk_conn}:{model}"),
                connection_id: sdk_conn,
                deployment_id: "dep-1".to_owned(),
                tenant_id: "tenant-1".to_owned(),
                owner_user_id: "owner-1".to_owned(),
                model: model.to_owned(),
                protocol: proto.to_owned(),
                name: format!("Model {model}"),
                image_input,
                request_betas: betas.to_owned(),
                catalog_revision: 1,
                retired: false,
                refreshed_at: now,
                created_at: now,
                updated_at: now,
                free_pool_eligible: None,
                thinking_levels: None,
                vendor_provider: None,
            }
        };

        let max_betas = "b".repeat(1024);
        let cat_rows = [
            make_cat("m-true", "anthropic_messages", Some(true), "prompt-caching-2024-07-31"),
            make_cat("m-false", "openai_chat_completions", Some(false), ""),
            make_cat("m-unknown", "anthropic_messages", None, &max_betas),
        ];
        for row in &cat_rows {
            insert_catalog_row(&client, row).await.unwrap();
            let got = client
                .query_one(
                    "SELECT * FROM public.sdk_gateway_model_catalogs WHERE model_id = $1",
                    &[&row.model_id],
                )
                .await
                .unwrap();
            assert_eq!(sdk_gateway_model_catalogs::Row::try_from(&got).unwrap(), *row);
        }

        // Catalog CHECK negatives.
        let mut bad_cat_id = make_cat("m-bad-id", "anthropic_messages", None, "");
        bad_cat_id.model_id = format!("custom:{sdk_conn}");
        assert_check_violation(
            &insert_catalog_row(&client, &bad_cat_id).await.unwrap_err(),
            "sdk_gateway_model_catalogs_model_id_shape",
        );

        for bad_model in ["".to_owned(), "x".repeat(464), "bad\x1fmodel".to_owned()] {
            let row = make_cat(&bad_model, "anthropic_messages", None, "");
            assert_check_violation(
                &insert_catalog_row(&client, &row).await.unwrap_err(),
                "sdk_gateway_model_catalogs_model_check",
            );
        }

        let bad_proto = make_cat("m-bad-proto", "openai_responses", None, "");
        assert_check_violation(
            &insert_catalog_row(&client, &bad_proto).await.unwrap_err(),
            "sdk_gateway_model_catalogs_protocol_check",
        );

        for bad_name in ["".to_owned(), "n".repeat(201)] {
            let mut row = make_cat("m-bad-name", "anthropic_messages", None, "");
            row.name = bad_name;
            assert_check_violation(
                &insert_catalog_row(&client, &row).await.unwrap_err(),
                "sdk_gateway_model_catalogs_name_check",
            );
        }

        for bad_betas in ["b".repeat(1025), "beta\x01x".to_owned(), "beta\u{009f}x".to_owned()] {
            let row = make_cat("m-bad-betas", "anthropic_messages", None, &bad_betas);
            assert_check_violation(
                &insert_catalog_row(&client, &row).await.unwrap_err(),
                "sdk_gateway_model_catalogs_request_betas_check",
            );
        }

        let mut bad_rev = make_cat("m-bad-rev", "anthropic_messages", None, "");
        bad_rev.catalog_revision = 0;
        assert_check_violation(
            &insert_catalog_row(&client, &bad_rev).await.unwrap_err(),
            "sdk_gateway_model_catalogs_catalog_revision_positive",
        );

        // Composite FK scope mismatch, ON UPDATE RESTRICT, and ON DELETE CASCADE.
        let mut wrong_owner = make_cat("m-wrong-owner", "anthropic_messages", None, "");
        wrong_owner.owner_user_id = "other-owner".to_owned();
        assert_fk_violation(
            &insert_catalog_row(&client, &wrong_owner).await.unwrap_err(),
            "sdk_gateway_model_catalogs_connection_scope_fkey",
        );

        let update_err = client
            .execute(
                "UPDATE public.sdk_gateway_connections SET tenant_id = 'tenant-2' WHERE id = $1",
                &[&sdk_conn],
            )
            .await
            .unwrap_err();
        assert_fk_violation(&update_err, "sdk_gateway_model_catalogs_connection_scope_fkey");

        client
            .execute(
                "DELETE FROM public.sdk_gateway_connections WHERE id = $1",
                &[&sdk_conn],
            )
            .await
            .unwrap();
        let remaining: i64 = client
            .query_one(
                "SELECT count(*) FROM public.sdk_gateway_model_catalogs WHERE connection_id = $1",
                &[&sdk_conn],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(remaining, 0);

        drop(client);
        pool.close();
        Ok(())
    })
    .await;
}
