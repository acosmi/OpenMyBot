//! Native 0061 expand-only model metadata side table, run thinking efforts,
//! active-run sampling reasoning blocks, pending input thinking effort, SDK catalog
//! thinking/vendor columns, frozen oracle parity, and exhaustive CHECK constraints.

#![cfg(feature = "server-runtime")]

mod harness;

use openmybot_infra::db::{
    baseline, custom_model_catalog_schema, custom_model_v2_schema, desktop_vault_canary, fresh,
    fresh::FreshApplyOutcome,
    native::{self, ApplyOutcome},
    pool, schema_facts,
    schema_facts::SchemaFacts,
};
use serde_json::Value;
use time::OffsetDateTime;
use tokio_postgres::error::SqlState;
use uuid::Uuid;

fn assert_check_violation(err: &tokio_postgres::Error, constraint: &str) {
    assert_eq!(
        err.code(),
        Some(&SqlState::CHECK_VIOLATION),
        "expected CHECK violation on {constraint}, got: {err:?}"
    );
    let db = err.as_db_error().expect("db error expected");
    assert_eq!(
        db.constraint(),
        Some(constraint),
        "expected constraint {constraint}, got {:?} (message: {})",
        db.constraint(),
        db.message()
    );
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17; explicit include-ignored only"]
async fn native_0061_upgrades_from_0060_matches_oracles_and_enforces_constraints() {
    let admin = harness::admin_config("native0061_upgrade");
    let expected_0060: SchemaFacts =
        serde_json::from_str(include_str!("../../../fixtures/db/schema-0060.json"))
            .expect("schema-0060 fixture must parse");
    let expected_0061: SchemaFacts =
        serde_json::from_str(include_str!("../../../fixtures/db/schema-0061.json"))
            .expect("schema-0061 fixture must parse");
    let expected_snapshot_oracle: Value = serde_json::from_str(include_str!(
        "../../../fixtures/db/custom-model-v2-snapshots-0057.json"
    ))
    .expect("custom-model-v2-snapshots-0057 fixture must parse");
    let expected_0061_fresh = expected_0061.clone();
    let expected_snapshot_fresh = expected_snapshot_oracle.clone();

    harness::with_temp_database(&admin, "meta61upgrade", |config| async move {
        let pool = pool::connect(&config).await.map_err(|e| e.to_string())?;
        let mut client = pool.get().await.map_err(|e| e.to_string())?;
        baseline::apply(&client).await.map_err(|e| e.to_string())?;
        assert_eq!(
            native::apply_through(&mut client, native::NATIVE_0060_VERSION)
                .await
                .map_err(|e| e.to_string())?,
            ApplyOutcome::Applied
        );
        assert_eq!(
            schema_facts::fetch(&client)
                .await
                .map_err(|e| e.to_string())?,
            expected_0060
        );

        let ledger_before: Vec<(i32, String, String)> = client
            .query(
                "SELECT version, name, checksum FROM openbot_internal.schema_migrations ORDER BY version",
                &[],
            )
            .await
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|r| (r.get(0), r.get(1), r.get(2)))
            .collect();

        // Upgrade 0060 -> 0061 and verify idempotent replay.
        assert_eq!(
            native::apply(&mut client)
                .await
                .map_err(|e| e.to_string())?,
            ApplyOutcome::Applied
        );
        assert_eq!(
            native::apply(&mut client)
                .await
                .map_err(|e| e.to_string())?,
            ApplyOutcome::AlreadyApplied
        );

        let ledger_after: Vec<(i32, String, String)> = client
            .query(
                "SELECT version, name, checksum FROM openbot_internal.schema_migrations ORDER BY version",
                &[],
            )
            .await
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|r| (r.get(0), r.get(1), r.get(2)))
            .collect();
        assert_eq!(ledger_after.len(), native::NATIVE_MIGRATION_COUNT);
        assert_eq!(&ledger_after[..ledger_before.len()], ledger_before.as_slice());
        let last = ledger_after.last().expect("0061 row must exist");
        assert_eq!(last.0, native::NATIVE_0061_VERSION);
        assert_eq!(last.1, native::NATIVE_0061_NAME);
        assert_eq!(last.2, native::native_0061_checksum());

        assert_eq!(
            schema_facts::fetch(&client)
                .await
                .map_err(|e| e.to_string())?,
            expected_0061
        );
        custom_model_catalog_schema::verify(&client)
            .await
            .map_err(|e| format!("{e:?}"))?;
        custom_model_v2_schema::verify(&client)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(
            custom_model_v2_schema::capture(&client)
                .await
                .map_err(|e| e.to_string())?["schema"],
            expected_snapshot_oracle["schema"]
        );

        drop(client);
        desktop_vault_canary::verify_current_layout(&pool)
            .await
            .map_err(|e| e.to_string())?;
        let client = pool.get().await.map_err(|e| e.to_string())?;

        // PUBLIC must have zero privileges on internal scratch/side tables.
        for tbl in [
            "openbot_internal.run_thinking_efforts",
            "openbot_internal.run_sampling_reasoning_blocks",
        ] {
            let has_priv: bool = client
                .query_one(
                    "SELECT has_table_privilege('public', $1, 'SELECT')
                         OR has_table_privilege('public', $1, 'INSERT')
                         OR has_table_privilege('public', $1, 'UPDATE')
                         OR has_table_privilege('public', $1, 'DELETE')",
                    &[&tbl],
                )
                .await
                .map_err(|e| e.to_string())?
                .get(0);
            assert!(!has_priv, "PUBLIC must not hold privileges on {tbl}");
        }

        // Seed minimal FK parent rows (user, agent, thread, run, sdk_gateway_connection).
        let now = OffsetDateTime::now_utc();
        let conn_id = Uuid::from_u128(0x0196_ea23_0000_7000_8000_0000_0000_0061);
        let sdk_conn_id = Uuid::from_u128(0x0196_ea23_0000_7000_8000_0000_0000_0161);
        client
            .execute(
                "INSERT INTO public.users(id, email, name, auth_generation) VALUES ('owner-61', 'owner61@example.test', 'Owner 61', 1)",
                &[],
            )
            .await
            .map_err(|e| e.to_string())?;
        client
            .execute(
                "INSERT INTO public.agents (id, name, type, configuration) VALUES ('bot-61', 'Bot 61', 'built_in', '{}'::jsonb)",
                &[],
            )
            .await
            .map_err(|e| e.to_string())?;
        client
            .execute(
                "INSERT INTO public.threads (thread_id, deployment_id, tenant_id, created_by, anchor_kind, anchor_id, status)
                 VALUES ('thread-61', 'dep-61', 'ten-61', 'owner-61', 'direct_bot', 'bot-61', 'active')",
                &[],
            )
            .await
            .map_err(|e| e.to_string())?;
        client
            .execute(
                "INSERT INTO public.runs (run_id, thread_id, bot_id, actor_id, foreground, status, fencing_token, started_at)
                 VALUES ('run-61', 'thread-61', 'bot-61', 'owner-61', false, 'running', 1, clock_timestamp())",
                &[],
            )
            .await
            .map_err(|e| format!("insert run-61: {e:?}"))?;

        // 1. public.model_connection_metadata positives & negatives.
        client
            .execute(
                "INSERT INTO public.model_connection_metadata
                 (connection_id, deployment_id, tenant_id, owner_user_id, image_input, supported_thinking_efforts, default_thinking_effort, vendor_brand, updated_at)
                 VALUES ($1, 'dep-61', 'ten-61', 'owner-61', NULL, NULL, NULL, NULL, $2)",
                &[&conn_id, &now],
            )
            .await
            .map_err(|e| e.to_string())?;
        client
            .execute(
                "INSERT INTO public.model_connection_metadata
                 (connection_id, deployment_id, tenant_id, owner_user_id, image_input, supported_thinking_efforts, default_thinking_effort, vendor_brand, updated_at)
                 VALUES ($1, 'dep-61', 'ten-61', 'owner-61', true, '{}'::text[], NULL, 'anthropic', $2)",
                &[&Uuid::from_u128(2), &now],
            )
            .await
            .map_err(|e| e.to_string())?;
        client
            .execute(
                "INSERT INTO public.model_connection_metadata
                 (connection_id, deployment_id, tenant_id, owner_user_id, image_input, supported_thinking_efforts, default_thinking_effort, vendor_brand, updated_at)
                 VALUES ($1, 'dep-61', 'ten-61', 'owner-61', false, ARRAY['off','low','medium','high','xhigh','max']::text[], 'xhigh', 'openai', $2)",
                &[&Uuid::from_u128(3), &now],
            )
            .await
            .map_err(|e| e.to_string())?;

        let bad_meta_cases: &[(&str, &str)] = &[
            (
                "INSERT INTO public.model_connection_metadata VALUES ('00000000-0000-0000-0000-000000000010','dep-61','ten-61','owner-61',true,ARRAY['high',NULL]::text[],NULL,NULL,now())",
                "model_connection_metadata_efforts_shape_check",
            ),
            (
                "INSERT INTO public.model_connection_metadata VALUES ('00000000-0000-0000-0000-000000000011','dep-61','ten-61','owner-61',true,ARRAY[['high']]::text[],NULL,NULL,now())",
                "model_connection_metadata_efforts_shape_check",
            ),
            (
                "INSERT INTO public.model_connection_metadata VALUES ('00000000-0000-0000-0000-000000000012','dep-61','ten-61','owner-61',true,ARRAY['high','high']::text[],NULL,NULL,now())",
                "model_connection_metadata_efforts_shape_check",
            ),
            (
                "INSERT INTO public.model_connection_metadata VALUES ('00000000-0000-0000-0000-000000000013','dep-61','ten-61','owner-61',true,ARRAY['ultra']::text[],NULL,NULL,now())",
                "model_connection_metadata_efforts_shape_check",
            ),
            (
                "INSERT INTO public.model_connection_metadata VALUES ('00000000-0000-0000-0000-000000000014','dep-61','ten-61','owner-61',true,'{}'::text[],'high',NULL,now())",
                "model_connection_metadata_default_in_supported_check",
            ),
            (
                "INSERT INTO public.model_connection_metadata VALUES ('00000000-0000-0000-0000-000000000015','dep-61','ten-61','owner-61',true,ARRAY['low','high']::text[],'max',NULL,now())",
                "model_connection_metadata_default_in_supported_check",
            ),
            (
                "INSERT INTO public.model_connection_metadata VALUES ('00000000-0000-0000-0000-000000000016','dep-61','ten-61','owner-61',true,NULL,'ultra',NULL,now())",
                "model_connection_metadata_default_check",
            ),
            (
                "INSERT INTO public.model_connection_metadata VALUES ('00000000-0000-0000-0000-000000000017','dep-61','ten-61','owner-61',true,NULL,NULL,'unknown',now())",
                "model_connection_metadata_brand_check",
            ),
            (
                "INSERT INTO public.model_connection_metadata VALUES ('00000000-0000-0000-0000-000000000018','','ten-61','owner-61',true,NULL,NULL,NULL,now())",
                "model_connection_metadata_scope_check",
            ),
            (
                "INSERT INTO public.model_connection_metadata VALUES ('00000000-0000-0000-0000-000000000019','dep' || chr(31) || 'bad','ten-61','owner-61',true,NULL,NULL,NULL,now())",
                "model_connection_metadata_scope_check",
            ),
        ];
        for (sql, constraint) in bad_meta_cases {
            assert_check_violation(&client.execute(*sql, &[]).await.unwrap_err(), constraint);
        }

        // 2. openbot_internal.run_thinking_efforts positives & negatives.
        client
            .execute(
                "INSERT INTO openbot_internal.run_thinking_efforts (run_id, deployment_id, tenant_id, thinking_effort, created_at)
                 VALUES ('run-61', 'dep-61', 'ten-61', 'xhigh', $1)",
                &[&now],
            )
            .await
            .map_err(|e| e.to_string())?;
        assert_check_violation(
            &client
                .execute(
                    "INSERT INTO openbot_internal.run_thinking_efforts VALUES ('run-61', 'dep-61', 'ten-61', 'ultra', now())",
                    &[],
                )
                .await
                .unwrap_err(),
            "run_thinking_efforts_thinking_effort_check",
        );
        assert_check_violation(
            &client
                .execute(
                    "INSERT INTO openbot_internal.run_thinking_efforts VALUES ('run-61', '', 'ten-61', 'high', now())",
                    &[],
                )
                .await
                .unwrap_err(),
            "run_thinking_efforts_scope_check",
        );

        // 3. openbot_internal.run_sampling_reasoning_blocks positives & negatives.
        client
            .execute(
                "INSERT INTO openbot_internal.run_sampling_reasoning_blocks
                 (run_id, deployment_id, tenant_id, sampling_index, block_order, provider_protocol, model_id, block_kind, thinking_text, signature_or_data, created_at)
                 VALUES ('run-61', 'dep-61', 'ten-61', 0, 0, 'anthropic_messages', 'claude-sonnet-4-5', 'thinking', 'step', 'sig-1', $1),
                        ('run-61', 'dep-61', 'ten-61', 0, 1, 'anthropic_messages', 'claude-sonnet-4-5', 'redacted_thinking', NULL, 'opaque-data', $1)",
                &[&now],
            )
            .await
            .map_err(|e| e.to_string())?;
        let bad_block_cases: &[(&str, &str)] = &[
            (
                "INSERT INTO openbot_internal.run_sampling_reasoning_blocks VALUES ('run-61','dep-61','ten-61',1,0,'openai_chat_completions','m','thinking','t','s',now())",
                "run_sampling_reasoning_blocks_provider_protocol_check",
            ),
            (
                "INSERT INTO openbot_internal.run_sampling_reasoning_blocks VALUES ('run-61','dep-61','ten-61',1,0,'anthropic_messages','m','thinking',NULL,'s',now())",
                "run_sampling_reasoning_blocks_shape_check",
            ),
            (
                "INSERT INTO openbot_internal.run_sampling_reasoning_blocks VALUES ('run-61','dep-61','ten-61',1,0,'anthropic_messages','m','thinking','t','',now())",
                "run_sampling_reasoning_blocks_shape_check",
            ),
            (
                "INSERT INTO openbot_internal.run_sampling_reasoning_blocks VALUES ('run-61','dep-61','ten-61',1,0,'anthropic_messages','m','redacted_thinking','t','d',now())",
                "run_sampling_reasoning_blocks_shape_check",
            ),
            (
                "INSERT INTO openbot_internal.run_sampling_reasoning_blocks VALUES ('run-61','dep-61','ten-61',-1,0,'anthropic_messages','m','thinking','t','s',now())",
                "run_sampling_reasoning_blocks_sampling_index_check",
            ),
            (
                "INSERT INTO openbot_internal.run_sampling_reasoning_blocks VALUES ('run-61','dep-61','ten-61',1,-1,'anthropic_messages','m','thinking','t','s',now())",
                "run_sampling_reasoning_blocks_block_order_check",
            ),
            (
                "INSERT INTO openbot_internal.run_sampling_reasoning_blocks VALUES ('run-61','dep-61','ten-61',1,0,'anthropic_messages','bad' || chr(31) || 'model','thinking','t','s',now())",
                "run_sampling_reasoning_blocks_scope_check",
            ),
            (
                "INSERT INTO openbot_internal.run_sampling_reasoning_blocks VALUES ('run-61','dep-61','ten-61',1,0,'anthropic_messages','m','thinking',repeat('x',262145),'s',now())",
                "run_sampling_reasoning_blocks_shape_check",
            ),
            (
                "INSERT INTO openbot_internal.run_sampling_reasoning_blocks VALUES ('run-61','dep-61','ten-61',1,0,'anthropic_messages','m','thinking','t',repeat('s',65537),now())",
                "run_sampling_reasoning_blocks_shape_check",
            ),
        ];
        for (sql, constraint) in bad_block_cases {
            assert_check_violation(&client.execute(*sql, &[]).await.unwrap_err(), constraint);
        }

        // ON DELETE CASCADE from public.runs clears both internal side tables.
        client
            .execute("DELETE FROM public.runs WHERE run_id = 'run-61'", &[])
            .await
            .map_err(|e| e.to_string())?;
        let left_eff: i64 = client
            .query_one("SELECT count(*) FROM openbot_internal.run_thinking_efforts", &[])
            .await
            .map_err(|e| e.to_string())?
            .get(0);
        let left_blk: i64 = client
            .query_one(
                "SELECT count(*) FROM openbot_internal.run_sampling_reasoning_blocks",
                &[],
            )
            .await
            .map_err(|e| e.to_string())?
            .get(0);
        assert_eq!((left_eff, left_blk), (0, 0));

        // 4. openbot_internal.thread_pending_inputs.thinking_effort CHECK.
        client
            .execute(
                "INSERT INTO openbot_internal.thread_pending_inputs
                 (run_id, thread_id, actor_id, auth_generation, bot_id, anchor_kind, message, selected_skill_slugs, model_selection, artifact_refs, state, submitted_at, queued_at, state_changed_at, thinking_effort)
                 VALUES ('pin-61-ok', 'thread-61', 'owner-61', 1, 'bot-61', 'direct_bot', 'hi', '{}', '{}'::jsonb, '{}', 'pending', $1, $1, $1, 'max')",
                &[&now],
            )
            .await
            .map_err(|e| e.to_string())?;
        assert_check_violation(
            &client
                .execute(
                    "INSERT INTO openbot_internal.thread_pending_inputs
                     (run_id, thread_id, actor_id, auth_generation, bot_id, anchor_kind, message, selected_skill_slugs, model_selection, artifact_refs, state, submitted_at, queued_at, state_changed_at, thinking_effort)
                     VALUES ('pin-61-bad', 'thread-61', 'owner-61', 1, 'bot-61', 'direct_bot', 'hi', '{}', '{}'::jsonb, '{}', 'pending', now(), now(), now(), 'ultra')",
                    &[],
                )
                .await
                .unwrap_err(),
            "thread_pending_inputs_thinking_effort_check",
        );

        // 5. public.sdk_gateway_model_catalogs.{thinking_levels, vendor_provider} CHECK.
        client
            .execute(
                "INSERT INTO public.sdk_gateway_connections (
                    id, deployment_id, tenant_id, owner_user_id, name, issuer, client_id,
                    account_id, organization_id, auth_contract_version, error_contract_version,
                    enabled, revision, credential_generation, auth_generation, state,
                    current_secret_id, pending_operation_id, created_at, updated_at
                 ) VALUES (
                    $1, 'dep-61', 'ten-61', 'owner-61', 'SDK 61', 'https://gateway.example.test',
                    'client-61', 'acct-61', NULL, 2, 1, true, 1, 1, 1, 'missing',
                    NULL, NULL, $2, $2
                 )",
                &[&sdk_conn_id, &now],
            )
            .await
            .map_err(|e| e.to_string())?;
        let model_ok = format!("sdk_gateway:{sdk_conn_id}:m-ok");
        client
            .execute(
                "INSERT INTO public.sdk_gateway_model_catalogs
                 (model_id, connection_id, deployment_id, tenant_id, owner_user_id, model, protocol, name, image_input, request_betas, catalog_revision, retired, refreshed_at, created_at, updated_at, free_pool_eligible, thinking_levels, vendor_provider)
                 VALUES ($1, $2, 'dep-61', 'ten-61', 'owner-61', 'm-ok', 'anthropic_messages', 'Model OK', true, '', 1, false, $3, $3, $3, NULL, ARRAY['off','low','medium','high','xhigh','max','extra1','extra2']::text[], 'anthropic')",
                &[&model_ok, &sdk_conn_id, &now],
            )
            .await
            .map_err(|e| e.to_string())?;
        let bad_sdk_cases: &[(&str, &str)] = &[
            (
                "NULL element",
                "ARRAY['high',NULL]::text[]",
            ),
            (
                "9 elements",
                "ARRAY['1','2','3','4','5','6','7','8','9']::text[]",
            ),
            (
                "2D array",
                "ARRAY[['high']]::text[]",
            ),
        ];
        for (idx, (_label, arr_expr)) in bad_sdk_cases.iter().enumerate() {
            let mid = format!("sdk_gateway:{sdk_conn_id}:bad-arr-{idx}");
            let m = format!("bad-arr-{idx}");
            let sql = format!(
                "INSERT INTO public.sdk_gateway_model_catalogs
                 (model_id, connection_id, deployment_id, tenant_id, owner_user_id, model, protocol, name, image_input, request_betas, catalog_revision, retired, refreshed_at, created_at, updated_at, thinking_levels)
                 VALUES ($1, $2, 'dep-61', 'ten-61', 'owner-61', $3, 'anthropic_messages', 'Bad', NULL, '', 1, false, now(), now(), now(), {arr_expr})"
            );
            assert_check_violation(
                &client
                    .execute(&sql, &[&mid, &sdk_conn_id, &m])
                    .await
                    .unwrap_err(),
                "sdk_gateway_model_catalogs_thinking_levels_check",
            );
        }
        for (idx, bad_vendor) in ["".to_owned(), "v".repeat(65), "bad\x1fvendor".to_owned()]
            .into_iter()
            .enumerate()
        {
            let mid = format!("sdk_gateway:{sdk_conn_id}:bad-v-{idx}");
            let m = format!("bad-v-{idx}");
            assert_check_violation(
                &client
                    .execute(
                        "INSERT INTO public.sdk_gateway_model_catalogs
                         (model_id, connection_id, deployment_id, tenant_id, owner_user_id, model, protocol, name, image_input, request_betas, catalog_revision, retired, refreshed_at, created_at, updated_at, vendor_provider)
                         VALUES ($1, $2, 'dep-61', 'ten-61', 'owner-61', $3, 'anthropic_messages', 'Bad', NULL, '', 1, false, now(), now(), now(), $4)",
                        &[&mid, &sdk_conn_id, &m, &bad_vendor],
                    )
                    .await
                    .unwrap_err(),
                "sdk_gateway_model_catalogs_vendor_provider_check",
            );
        }

        drop(client);
        pool.close();
        Ok(())
    })
    .await;

    // Fresh install at 0061 matches identical frozen oracles.
    harness::with_temp_database(&admin, "meta61fresh", |config| async move {
        let pool = pool::connect(&config).await.map_err(|e| e.to_string())?;
        let mut client = pool.get().await.map_err(|e| e.to_string())?;
        assert_eq!(
            fresh::apply(&mut client).await.map_err(|e| e.to_string())?,
            FreshApplyOutcome::Applied(ApplyOutcome::Applied)
        );
        assert_eq!(
            fresh::apply(&mut client).await.map_err(|e| e.to_string())?,
            FreshApplyOutcome::AlreadyInitialized
        );
        assert_eq!(
            schema_facts::fetch(&client)
                .await
                .map_err(|e| e.to_string())?,
            expected_0061_fresh
        );
        custom_model_catalog_schema::verify(&client)
            .await
            .map_err(|e| format!("{e:?}"))?;
        custom_model_v2_schema::verify(&client)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(
            custom_model_v2_schema::capture(&client)
                .await
                .map_err(|e| e.to_string())?["schema"],
            expected_snapshot_fresh["schema"]
        );
        drop(client);
        desktop_vault_canary::verify_current_layout(&pool)
            .await
            .map_err(|e| e.to_string())?;
        pool.close();
        Ok(())
    })
    .await;
}
