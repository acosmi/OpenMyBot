//! Native 0059 expand-only `free_pool_eligible` migration, frozen oracle parity,
//! pre-upgrade catalog row preservation (`NULL` readback), and tri-state write tests (`spec revision R492`).

#![cfg(feature = "server-runtime")]

mod harness;

use openmybot_infra::db::native::{self, ApplyOutcome};
use openmybot_infra::db::schema_facts::SchemaFacts;
use openmybot_infra::db::{
    baseline, custom_model_v2_schema, desktop_vault_canary, pool, schema_facts,
};
use serde_json::Value;
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17; explicit include-ignored only"]
async fn native_0059_upgrades_from_0058_preserves_catalog_rows_as_null_and_matches_frozen_oracles()
{
    let admin = harness::admin_config("native0059_upgrade");
    let expected_0058: SchemaFacts =
        serde_json::from_str(include_str!("../../../fixtures/db/schema-0058.json"))
            .expect("schema-0058 fixture must parse");
    let expected_0059: SchemaFacts =
        serde_json::from_str(include_str!("../../../fixtures/db/schema-0059.json"))
            .expect("schema-0059 fixture must parse");
    let expected_snapshot_oracle: Value = serde_json::from_str(include_str!(
        "../../../fixtures/db/custom-model-v2-snapshots-0057.json"
    ))
    .expect("custom-model-v2-snapshots-0057 fixture must parse");

    let expected_0059_fresh = expected_0059.clone();
    let expected_snapshot_fresh = expected_snapshot_oracle.clone();

    harness::with_temp_database(&admin, "sdk59upgrade", |config| async move {
        let pool = pool::connect(&config).await.map_err(|e| e.to_string())?;
        let mut client = pool.get().await.map_err(|e| e.to_string())?;
        baseline::apply(&client).await.map_err(|e| e.to_string())?;
        assert_eq!(
            native::apply_through(&mut client, native::NATIVE_0058_VERSION)
                .await
                .map_err(|e| e.to_string())?,
            ApplyOutcome::Applied
        );
        assert_eq!(
            schema_facts::fetch(&client)
                .await
                .map_err(|e| e.to_string())?,
            expected_0058
        );

        let conn_id = Uuid::now_v7();
        let model_id = format!("sdk_gateway:{conn_id}:claude-sonnet-4");
        client
            .batch_execute(
                "INSERT INTO public.users (id, email, auth_generation) VALUES
                   ('u-59', 'u-59@sdk59.test', 1);",
            )
            .await
            .map_err(|e| e.to_string())?;
        client
            .execute(
                "INSERT INTO public.sdk_gateway_connections (
                    id, deployment_id, tenant_id, owner_user_id, name, issuer, client_id,
                    account_id, organization_id, auth_contract_version, error_contract_version,
                    enabled, revision, credential_generation, auth_generation, state,
                    current_secret_id, pending_operation_id, created_at, updated_at, deleted_at
                 ) VALUES (
                    $1, 'dep-59', 'ten-59', 'u-59', 'SDK 59', 'https://gw.example.test', 'cid-59',
                    'acct-59', NULL, 2, 1, true, 1, 1, 1, 'missing',
                    NULL, NULL, clock_timestamp(), clock_timestamp(), NULL
                 )",
                &[&conn_id],
            )
            .await
            .map_err(|e| format!("insert sdk_gateway_connections failed: {e:?}"))?;
        client
            .execute(
                "INSERT INTO public.sdk_gateway_model_catalogs (
                    model_id, connection_id, deployment_id, tenant_id, owner_user_id,
                    model, protocol, name, image_input, request_betas,
                    catalog_revision, retired, refreshed_at, created_at, updated_at
                 ) VALUES (
                    $1, $2, 'dep-59', 'ten-59', 'u-59',
                    'claude-sonnet-4', 'anthropic_messages', 'Claude Sonnet 4', true, '',
                    3, false, clock_timestamp(), clock_timestamp(), clock_timestamp()
                 )",
                &[&model_id, &conn_id],
            )
            .await
            .map_err(|e| e.to_string())?;

        let ledger_before: Vec<(i32, String, String, String)> = client
            .query(
                "SELECT version, name, checksum, applied_at::text
                 FROM openbot_internal.schema_migrations
                 ORDER BY version",
                &[],
            )
            .await
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)))
            .collect();
        assert_eq!(ledger_before.len(), 46);

        drop(client);
        let pre59 = desktop_vault_canary::verify_pre_upgrade_layout(&pool)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(pre59.native_version(), native::NATIVE_0058_VERSION);

        let mut client = pool.get().await.map_err(|e| e.to_string())?;
        assert_eq!(
            native::apply_through(&mut client, native::NATIVE_0059_VERSION)
                .await
                .map_err(|e| e.to_string())?,
            ApplyOutcome::Applied
        );
        assert_eq!(
            native::apply_through(&mut client, native::NATIVE_0059_VERSION)
                .await
                .map_err(|e| e.to_string())?,
            ApplyOutcome::AlreadyApplied
        );

        let ledger_after: Vec<(i32, String, String, String)> = client
            .query(
                "SELECT version, name, checksum, applied_at::text
                 FROM openbot_internal.schema_migrations
                 ORDER BY version",
                &[],
            )
            .await
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)))
            .collect();
        assert_eq!(ledger_after.len(), 47);
        assert_eq!(&ledger_after[..ledger_before.len()], ledger_before.as_slice());
        let last = ledger_after.last().expect("0059 row must exist");
        assert_eq!(last.0, native::NATIVE_0059_VERSION);
        assert_eq!(last.1, native::NATIVE_0059_NAME);
        assert_eq!(last.2, native::native_0059_checksum());

        // Pre-existing row reads back free_pool_eligible IS NULL without touching catalog_revision.
        let row = client
            .query_one(
                "SELECT catalog_revision, free_pool_eligible
                 FROM public.sdk_gateway_model_catalogs
                 WHERE model_id = $1",
                &[&model_id],
            )
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(row.get::<_, i64>(0), 3);
        assert_eq!(row.get::<_, Option<bool>>(1), None);

        // Tri-state updates (true -> false -> NULL) work without altering constraints.
        for state in [Some(true), Some(false), None] {
            client
                .execute(
                    "UPDATE public.sdk_gateway_model_catalogs
                     SET free_pool_eligible = $2
                     WHERE model_id = $1",
                    &[&model_id, &state],
                )
                .await
                .map_err(|e| e.to_string())?;
            let readback: Option<bool> = client
                .query_one(
                    "SELECT free_pool_eligible FROM public.sdk_gateway_model_catalogs WHERE model_id = $1",
                    &[&model_id],
                )
                .await
                .map_err(|e| e.to_string())?
                .get(0);
            assert_eq!(readback, state);
        }

        assert_eq!(
            schema_facts::fetch(&client)
                .await
                .map_err(|e| e.to_string())?,
            expected_0059
        );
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
        let post59 = desktop_vault_canary::verify_pre_upgrade_layout(&pool)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(post59.native_version(), native::NATIVE_0059_VERSION);
        pool.close();
        Ok(())
    })
    .await;

    // Fresh install through 0059 matches identical frozen oracles.
    harness::with_temp_database(&admin, "sdk59fresh", |config| async move {
        let pool = pool::connect(&config).await.map_err(|e| e.to_string())?;
        let mut client = pool.get().await.map_err(|e| e.to_string())?;
        baseline::apply(&client).await.map_err(|e| e.to_string())?;
        assert_eq!(
            native::apply_through(&mut client, native::NATIVE_0059_VERSION)
                .await
                .map_err(|e| e.to_string())?,
            ApplyOutcome::Applied
        );
        assert_eq!(
            native::apply_through(&mut client, native::NATIVE_0059_VERSION)
                .await
                .map_err(|e| e.to_string())?,
            ApplyOutcome::AlreadyApplied
        );
        assert_eq!(
            schema_facts::fetch(&client)
                .await
                .map_err(|e| e.to_string())?,
            expected_0059_fresh
        );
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
        let fresh59 = desktop_vault_canary::verify_pre_upgrade_layout(&pool)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(fresh59.native_version(), native::NATIVE_0059_VERSION);
        pool.close();
        Ok(())
    })
    .await;
}
