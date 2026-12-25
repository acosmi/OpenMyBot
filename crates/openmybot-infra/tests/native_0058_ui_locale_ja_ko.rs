//! Native 0058 expand-only UI locale (`ja`/`ko`) migration, frozen oracle parity,
//! pre-upgrade row preservation, and CHECK constraint enforcement tests.

#![cfg(feature = "server-runtime")]

mod harness;

use openmybot_infra::db::native::{self, ApplyOutcome};
use openmybot_infra::db::schema_facts::SchemaFacts;
use openmybot_infra::db::{
    baseline, custom_model_v2_schema, desktop_vault_canary, fresh, pool, schema_facts,
};
use serde_json::Value;
use tokio_postgres::error::SqlState;

const DEPLOYMENT: &str = "dep-ui-locale-0058";
const TENANT: &str = "tenant-ui-locale-0058";

fn assert_check_violation(err: &tokio_postgres::Error, expected_constraint: &str) {
    let db = err.as_db_error().expect("expected PostgreSQL DB error");
    assert_eq!(
        db.code(),
        &SqlState::CHECK_VIOLATION,
        "unexpected SQLSTATE: {db}"
    );
    assert_eq!(
        db.constraint(),
        Some(expected_constraint),
        "unexpected constraint name: {db}"
    );
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17; explicit include-ignored only"]
async fn native_0058_upgrades_from_0057_preserves_rows_and_matches_frozen_oracles() {
    let admin = harness::admin_config("native0058_upgrade");
    let expected_0057: SchemaFacts =
        serde_json::from_str(include_str!("../../../fixtures/db/schema-0057.json"))
            .expect("schema-0057 fixture must parse");
    let expected_0058: SchemaFacts =
        serde_json::from_str(include_str!("../../../fixtures/db/schema-0058.json"))
            .expect("schema-0058 fixture must parse");
    let expected_snapshot_oracle: Value = serde_json::from_str(include_str!(
        "../../../fixtures/db/custom-model-v2-snapshots-0057.json"
    ))
    .expect("custom-model-v2-snapshots-0057 fixture must parse");

    let expected_0058_fresh = expected_0058.clone();
    let expected_snapshot_fresh = expected_snapshot_oracle.clone();

    harness::with_temp_database(&admin, "locale58upgrade", |config| async move {
        let pool = pool::connect(&config).await.map_err(|e| e.to_string())?;
        let mut client = pool.get().await.map_err(|e| e.to_string())?;
        baseline::apply(&client).await.map_err(|e| e.to_string())?;
        assert_eq!(
            native::apply_through(&mut client, native::NATIVE_0057_VERSION)
                .await
                .map_err(|e| e.to_string())?,
            ApplyOutcome::Applied
        );
        assert_eq!(
            schema_facts::fetch(&client)
                .await
                .map_err(|e| e.to_string())?,
            expected_0057
        );

        // Seed pre-upgrade rows covering every 0057 valid locale state (en, zh-CN, NULL).
        client
            .batch_execute(
                "INSERT INTO public.users (id, email, auth_generation) VALUES
                   ('u-en', 'u-en@locale58.test', 0),
                   ('u-zh', 'u-zh@locale58.test', 0),
                   ('u-null', 'u-null@locale58.test', 0),
                   ('u-pre-ja', 'u-pre-ja@locale58.test', 0),
                   ('u-pre-ko', 'u-pre-ko@locale58.test', 0);
                 INSERT INTO public.user_ui_preferences (deployment_id, tenant_id, actor_user_id, theme, locale) VALUES
                   ('dep-ui-locale-0058', 'tenant-ui-locale-0058', 'u-en', 'light', 'en'),
                   ('dep-ui-locale-0058', 'tenant-ui-locale-0058', 'u-zh', 'dark', 'zh-CN'),
                   ('dep-ui-locale-0058', 'tenant-ui-locale-0058', 'u-null', 'dark', NULL);",
            )
            .await
            .map_err(|e| e.to_string())?;

        // Before 0058, 'ja' and 'ko' must be rejected by the 0057 CHECK constraint.
        for (actor, locale) in [("u-pre-ja", "ja"), ("u-pre-ko", "ko")] {
            let err = client
                .execute(
                    "INSERT INTO public.user_ui_preferences (deployment_id, tenant_id, actor_user_id, locale)
                     VALUES ($1, $2, $3, $4)",
                    &[&DEPLOYMENT, &TENANT, &actor, &locale],
                )
                .await
                .expect_err("0057 must reject ja/ko before 0058");
            assert_check_violation(&err, "user_ui_preferences_locale_known");
        }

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
        assert_eq!(ledger_before.len(), 45);

        drop(client);
        let pre58 = desktop_vault_canary::verify_pre_upgrade_layout(&pool)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(pre58.native_version(), native::NATIVE_0057_VERSION);

        // Upgrade 0057 -> 0058 and verify idempotent replay.
        let mut client = pool.get().await.map_err(|e| e.to_string())?;
        assert_eq!(
            native::apply_through(&mut client, native::NATIVE_0058_VERSION)
                .await
                .map_err(|e| e.to_string())?,
            ApplyOutcome::Applied
        );
        assert_eq!(
            native::apply_through(&mut client, native::NATIVE_0058_VERSION)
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
        assert_eq!(ledger_after.len(), 46);
        assert_eq!(&ledger_after[..ledger_before.len()], ledger_before.as_slice());
        let last = ledger_after.last().expect("0058 row must exist");
        assert_eq!(last.0, native::NATIVE_0058_VERSION);
        assert_eq!(last.1, native::NATIVE_0058_NAME);
        assert_eq!(last.2, native::native_0058_checksum());

        assert_eq!(
            schema_facts::fetch(&client)
                .await
                .map_err(|e| e.to_string())?,
            expected_0058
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

        // Pre-upgrade rows survive losslessly.
        let preserved: Vec<(String, Option<String>, Option<String>)> = client
            .query(
                "SELECT actor_user_id, theme, locale
                 FROM public.user_ui_preferences
                 ORDER BY actor_user_id",
                &[],
            )
            .await
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|r| (r.get(0), r.get(1), r.get(2)))
            .collect();
        assert_eq!(
            preserved,
            vec![
                ("u-en".to_owned(), Some("light".to_owned()), Some("en".to_owned())),
                ("u-null".to_owned(), Some("dark".to_owned()), None),
                ("u-zh".to_owned(), Some("dark".to_owned()), Some("zh-CN".to_owned())),
            ]
        );

        drop(client);
        let post58 = desktop_vault_canary::verify_pre_upgrade_layout(&pool)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(post58.native_version(), native::NATIVE_0058_VERSION);
        pool.close();
        Ok(())
    })
    .await;

    // Fresh install through 0058 matches identical frozen oracles.
    harness::with_temp_database(&admin, "locale58fresh", |config| async move {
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
            native::apply_through(&mut client, native::NATIVE_0058_VERSION)
                .await
                .map_err(|e| e.to_string())?,
            ApplyOutcome::AlreadyApplied
        );
        assert_eq!(
            schema_facts::fetch(&client)
                .await
                .map_err(|e| e.to_string())?,
            expected_0058_fresh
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
        let fresh58 = desktop_vault_canary::verify_pre_upgrade_layout(&pool)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(fresh58.native_version(), native::NATIVE_0058_VERSION);
        pool.close();
        Ok(())
    })
    .await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17; explicit include-ignored only"]
async fn native_0058_enforces_ui_locale_ja_ko_and_preserves_nonempty_constraint() {
    let admin = harness::admin_config("native0058_constraints");
    harness::with_temp_database(&admin, "locale58check", |config| async move {
        let pool = pool::connect(&config).await.map_err(|e| e.to_string())?;
        let mut client = pool.get().await.map_err(|e| e.to_string())?;
        fresh::apply(&mut client).await.map_err(|e| e.to_string())?;

        client
            .batch_execute(
                "INSERT INTO public.users (id, email, auth_generation) VALUES
                   ('u-en', 'en@check58.test', 0),
                   ('u-zh', 'zh@check58.test', 0),
                   ('u-ja', 'ja@check58.test', 0),
                   ('u-ko', 'ko@check58.test', 0),
                   ('u-null', 'null@check58.test', 0),
                   ('u-empty', 'empty@check58.test', 0),
                   ('u-bad', 'bad@check58.test', 0);",
            )
            .await
            .map_err(|e| e.to_string())?;

        // All four closed-set locales and NULL (with non-null theme) succeed.
        for (actor, theme, locale) in [
            ("u-en", None, Some("en")),
            ("u-zh", None, Some("zh-CN")),
            ("u-ja", Some("light"), Some("ja")),
            ("u-ko", Some("dark"), Some("ko")),
            ("u-null", Some("system"), None),
        ] {
            client
                .execute(
                    "INSERT INTO public.user_ui_preferences (deployment_id, tenant_id, actor_user_id, theme, locale)
                     VALUES ($1, $2, $3, $4, $5)",
                    &[&DEPLOYMENT, &TENANT, &actor, &theme, &locale],
                )
                .await
                .map_err(|e| e.to_string())?;
        }

        // Transitions between ja, ko, and NULL succeed.
        client
            .execute(
                "UPDATE public.user_ui_preferences SET locale = 'ko' WHERE actor_user_id = 'u-ja'",
                &[],
            )
            .await
            .map_err(|e| e.to_string())?;
        client
            .execute(
                "UPDATE public.user_ui_preferences SET locale = NULL WHERE actor_user_id = 'u-ja'",
                &[],
            )
            .await
            .map_err(|e| e.to_string())?;
        client
            .execute(
                "UPDATE public.user_ui_preferences SET locale = 'ja' WHERE actor_user_id = 'u-null'",
                &[],
            )
            .await
            .map_err(|e| e.to_string())?;

        let stored: Vec<(String, Option<String>)> = client
            .query(
                "SELECT actor_user_id, locale FROM public.user_ui_preferences ORDER BY actor_user_id",
                &[],
            )
            .await
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|r| (r.get(0), r.get(1)))
            .collect();
        assert_eq!(
            stored,
            vec![
                ("u-en".to_owned(), Some("en".to_owned())),
                ("u-ja".to_owned(), None),
                ("u-ko".to_owned(), Some("ko".to_owned())),
                ("u-null".to_owned(), Some("ja".to_owned())),
                ("u-zh".to_owned(), Some("zh-CN".to_owned())),
            ]
        );

        // Both theme and locale NULL still fails user_ui_preferences_nonempty.
        let empty_err = client
            .execute(
                "INSERT INTO public.user_ui_preferences (deployment_id, tenant_id, actor_user_id, theme, locale)
                 VALUES ($1, $2, 'u-empty', NULL, NULL)",
                &[&DEPLOYMENT, &TENANT],
            )
            .await
            .expect_err("theme NULL and locale NULL must fail nonempty CHECK");
        assert_check_violation(&empty_err, "user_ui_preferences_nonempty");

        // Any value outside the exact closed set {'en', 'zh-CN', 'ja', 'ko'} fails locale CHECK.
        for bad_locale in ["fr", "zh", "ja-JP", "ko-KR", "JA", "KO", "", "ja ", "ja\n"] {
            let err = client
                .execute(
                    "INSERT INTO public.user_ui_preferences (deployment_id, tenant_id, actor_user_id, theme, locale)
                     VALUES ($1, $2, 'u-bad', 'light', $3)",
                    &[&DEPLOYMENT, &TENANT, &bad_locale],
                )
                .await
                .expect_err("unknown locale must fail CHECK");
            assert_check_violation(&err, "user_ui_preferences_locale_known");
        }

        let count: i64 = client
            .query_one("SELECT count(*)::bigint FROM public.user_ui_preferences", &[])
            .await
            .map_err(|e| e.to_string())?
            .get(0);
        assert_eq!(count, 5);

        drop(client);
        pool.close();
        Ok(())
    })
    .await;
}
