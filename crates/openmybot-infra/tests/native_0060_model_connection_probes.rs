//! Native 0060 expand-only `public.model_connection_probes` side table, frozen oracle parity,
//! zero modification to `public.model_connections`, and probe persistence/fingerprint invalidation tests.

#![cfg(feature = "server-runtime")]

mod harness;
#[path = "support/recovery_admission.rs"]
mod recovery_admission;

use openmybot_application::model_connections::{
    ModelConnectionAdministration, ModelConnectionError,
};
use openmybot_contracts::{
    auth::{AuthContext, AuthContextBuilder, AuthGeneration, Role},
    ids::{ActorId, DeploymentId, TenantId},
    model_connections::{
        CreateModelConnection, CustomModelProtocol, DeleteModelConnection, MetadataPatch,
        ModelApiKey, ModelConnectionPageRequest, ModelConnectionProbeOutcome, TestModelConnection,
        UpdateModelConnection,
    },
};
use openmybot_domain::vault::{KeyVersion, SecretBytes, WrappingKey};
use openmybot_infra::{
    db::{
        baseline, custom_model_catalog_schema, custom_model_v2_schema, desktop_vault_canary,
        native::{self, ApplyOutcome},
        pool, schema_facts,
        schema_facts::SchemaFacts,
    },
    model_connections::PostgresModelConnections,
    net::safe_http::{CidrAllowlist, EgressPolicy, SafeDialer},
    vault::CredentialRecordVault,
};
use serde_json::Value;
use std::time::Duration;
use zeroize::Zeroizing;

const AUDIT_KEY: [u8; 32] = [0x51; 32];

fn vault() -> CredentialRecordVault {
    CredentialRecordVault::single_key(
        TenantId::new("ten-60"),
        KeyVersion::new(1),
        WrappingKey::from_bytes(vec![0x33; 32]).unwrap(),
    )
}

fn owner() -> AuthContext {
    recovery_admission::outside_domain(
        AuthContextBuilder::from_verified_session(
            DeploymentId::new("dep-60"),
            TenantId::new("ten-60"),
            ActorId::new("owner-60"),
            AuthGeneration::new(1),
            false,
        )
        .with_roles([Role::User])
        .build(),
    )
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17; explicit include-ignored only"]
async fn native_0060_upgrades_from_0059_matches_frozen_oracles_and_persists_probe_without_revision_bump()
 {
    let admin = harness::admin_config("native0060_upgrade");
    let expected_0059: SchemaFacts =
        serde_json::from_str(include_str!("../../../fixtures/db/schema-0059.json"))
            .expect("schema-0059 fixture must parse");
    let expected_0060: SchemaFacts =
        serde_json::from_str(include_str!("../../../fixtures/db/schema-0060.json"))
            .expect("schema-0060 fixture must parse");
    let expected_snapshot_oracle: Value = serde_json::from_str(include_str!(
        "../../../fixtures/db/custom-model-v2-snapshots-0057.json"
    ))
    .expect("custom-model-v2-snapshots-0057 fixture must parse");
    let expected_0060_fresh = expected_0060.clone();
    let expected_snapshot_fresh = expected_snapshot_oracle.clone();

    harness::with_temp_database(&admin, "probe60upgrade", |config| async move {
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
            schema_facts::fetch(&client)
                .await
                .map_err(|e| e.to_string())?,
            expected_0059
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

        // Upgrade 0059 -> 0060 and verify idempotent replay.
        assert_eq!(
            native::apply_through(&mut client, native::NATIVE_0060_VERSION)
                .await
                .map_err(|e| e.to_string())?,
            ApplyOutcome::Applied
        );
        assert_eq!(
            native::apply_through(&mut client, native::NATIVE_0060_VERSION)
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
        assert_eq!(ledger_after.len(), ledger_before.len() + 1);
        assert_eq!(&ledger_after[..ledger_before.len()], ledger_before.as_slice());
        let last = ledger_after.last().expect("0060 row must exist");
        assert_eq!(last.0, native::NATIVE_0060_VERSION);
        assert_eq!(last.1, native::NATIVE_0060_NAME);
        assert_eq!(last.2, native::native_0060_checksum());

        assert_eq!(
            schema_facts::fetch(&client)
                .await
                .map_err(|e| e.to_string())?,
            expected_0060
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

        // Seed owner user for probe persistence check.
        client
            .execute(
                "INSERT INTO public.users(id, email, name, auth_generation) VALUES ('owner-60', 'owner60@example.test', 'Owner 60', 1)",
                &[],
            )
            .await
            .map_err(|e| e.to_string())?;
        client
            .execute(
                "INSERT INTO public.user_roles(user_id, role) VALUES ('owner-60', 'user')",
                &[],
            )
            .await
            .map_err(|e| e.to_string())?;
        drop(client);

        let pre60 = desktop_vault_canary::verify_pre_upgrade_layout(&pool)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(pre60.native_version(), native::NATIVE_0060_VERSION);

        // Probe a DISABLED connection against a blocked private IP (127.0.0.1) via default SafeDialer:
        // must classify as network_blocked, persist to side table, NOT increment revision,
        // project via list/get, invalidate when model changes, and clean up on delete.
        let port = PostgresModelConnections::new(
            pool.clone(),
            vault(),
            DeploymentId::new("dep-60"),
            TenantId::new("ten-60"),
            SecretBytes::new(AUDIT_KEY.to_vec()),
        )
        .map_err(|e| e.to_string())?
        .with_probe_dialer(SafeDialer::new(EgressPolicy::new(CidrAllowlist::default())))
        .with_probe_cooldown_for_test(Duration::ZERO);

        let auth = owner();
        let created = port
            .create(
                &auth,
                &CreateModelConnection {
                    name: "Disabled Probe Target".to_owned(),
                    protocol: CustomModelProtocol::OpenaiChatCompletions,
                    endpoint: "https://127.0.0.1:443/v1".to_owned(),
                    model: "gpt-4o-mini".to_owned(),
                    enabled: false,
                    api_key: ModelApiKey::new(Zeroizing::new("sk-test-probe-key".to_owned()))
                        .unwrap(),
                    image_input: None,
                    supported_thinking_efforts: None,
                    default_thinking_effort: None,
                    vendor_brand: None,
                },
            )
            .await
            .map_err(|e| e.to_string())?;
        assert!(!created.enabled);
        assert_eq!(created.revision, 1);
        assert!(created.last_probe.is_none());

        // Wrong revision is rejected with StaleSnapshot.
        assert!(matches!(
            port.test_connection(&auth, &created.id, &TestModelConnection { expected_revision: 99 })
                .await,
            Err(ModelConnectionError::StaleSnapshot(_))
        ));

        let probe = port
            .test_connection(&auth, &created.id, &TestModelConnection { expected_revision: 1 })
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(probe.id, created.id);
        assert_eq!(probe.revision, 1);
        assert_eq!(probe.outcome, ModelConnectionProbeOutcome::NetworkBlocked);
        assert_eq!(probe.http_status, None);

        // Readback confirms revision stayed at 1 and last_probe matches.
        let fetched = port.get(&auth, &created.id).await.map_err(|e| e.to_string())?;
        assert_eq!(fetched.revision, 1);
        let summary = fetched.last_probe.as_ref().expect("last_probe must be projected");
        assert_eq!(summary.outcome, ModelConnectionProbeOutcome::NetworkBlocked);
        assert_eq!(summary.tested_at, probe.tested_at);

        let listed = port
            .list(&auth, &ModelConnectionPageRequest::default())
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(listed.connections.len(), 1);
        assert_eq!(listed.connections[0].last_probe, fetched.last_probe);

        // Renaming / enabling keeps the valid probe (same protocol/endpoint/model/secret).
        let enabled_row = port
            .update(
                &auth,
                &created.id,
                &UpdateModelConnection {
                    expected_revision: 1,
                    name: "Renamed Probe Target".to_owned(),
                    protocol: CustomModelProtocol::OpenaiChatCompletions,
                    endpoint: "https://127.0.0.1:443/v1/chat/completions".to_owned(),
                    model: "gpt-4o-mini".to_owned(),
                    enabled: true,
                    api_key: None,
                    image_input: MetadataPatch::Preserve,
                    supported_thinking_efforts: MetadataPatch::Preserve,
                    default_thinking_effort: MetadataPatch::Preserve,
                    vendor_brand: MetadataPatch::Preserve,
                },
            )
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(enabled_row.revision, 2);
        assert!(enabled_row.last_probe.is_some());

        // Changing model invalidates fingerprint so last_probe hides automatically.
        let mutated_row = port
            .update(
                &auth,
                &created.id,
                &UpdateModelConnection {
                    expected_revision: 2,
                    name: "Renamed Probe Target".to_owned(),
                    protocol: CustomModelProtocol::OpenaiChatCompletions,
                    endpoint: "https://127.0.0.1:443/v1/chat/completions".to_owned(),
                    model: "gpt-4.1".to_owned(),
                    enabled: true,
                    api_key: None,
                    image_input: MetadataPatch::Preserve,
                    supported_thinking_efforts: MetadataPatch::Preserve,
                    default_thinking_effort: MetadataPatch::Preserve,
                    vendor_brand: MetadataPatch::Preserve,
                },
            )
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(mutated_row.revision, 3);
        assert!(mutated_row.last_probe.is_none());

        // Deleting removes side-table probe row cleanly.
        port.delete(
            &auth,
            &created.id,
            &DeleteModelConnection {
                expected_revision: 3,
            },
        )
        .await
        .map_err(|e| e.to_string())?;
        let client = pool.get().await.map_err(|e| e.to_string())?;
        let remaining: i64 = client
            .query_one("SELECT count(*) FROM public.model_connection_probes", &[])
            .await
            .map_err(|e| e.to_string())?
            .get(0);
        assert_eq!(remaining, 0);
        drop(client);
        pool.close();
        Ok(())
    })
    .await;

    // Fresh install through 0060 matches identical frozen oracles.
    harness::with_temp_database(&admin, "probe60fresh", |config| async move {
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
            native::apply_through(&mut client, native::NATIVE_0060_VERSION)
                .await
                .map_err(|e| e.to_string())?,
            ApplyOutcome::AlreadyApplied
        );
        assert_eq!(
            schema_facts::fetch(&client)
                .await
                .map_err(|e| e.to_string())?,
            expected_0060_fresh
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
        let fresh60 = desktop_vault_canary::verify_pre_upgrade_layout(&pool)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(fresh60.native_version(), native::NATIVE_0060_VERSION);
        pool.close();
        Ok(())
    })
    .await;
}
