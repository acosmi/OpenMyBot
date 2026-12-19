//! Real PostgreSQL 17.11 + Vault + owned TLS acceptance for `PostgresSdkGatewayProvider` and `ProviderRouter::with_sdk_gateway` (`spec revision R489`).
#![cfg(feature = "server-runtime")]
#![allow(dead_code)]

#[path = "harness/mod.rs"]
mod harness;
#[path = "support/recovery_admission.rs"]
mod recovery_admission;
include!("sdk_gateway_provider/support.rs");

use openmybot_application::{
    ProviderBillingFamily, ProviderRateCard, ProviderRateCardInput, RunCostCap,
    SdkGatewayRunBinding, StopOutcome,
};
use std::collections::BTreeSet;

fn fast_retry(max_retries: u8) -> RetryingProviderConfig {
    RetryingProviderConfig {
        max_retries,
        base_delay: Duration::from_millis(5),
        max_delay: Duration::from_millis(20),
        jitter: false,
    }
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17.11 and owned TLS; explicit include-ignored only"]
async fn sdk_gateway_both_protocols_stream_text_tools_usage_match_custom_bodies_and_survive_process_rebuild()
 {
    let admin = harness::admin_config("sdk_gateway_provider_protocols");
    harness::with_temp_database(&admin, "sdkgwproviderproto", |config| async move {
        let f = SdkProviderFixture::new(config).await;

        let catalog_payload = catalog_json(vec![
            model_entry("claude-betas", "anthropic", prompt_cache_caps()),
            model_entry("claude-nobetas", "anthropic", base_caps()),
            model_entry("gpt-chat", "openai", prompt_cache_caps()),
        ]);

        let mut anthropic_betas_sse = ResponsePlan::ok(anthropic_text_and_tool_sse(
            "msg-sdk-1",
            "hello anthropic",
            "tool-anth-1",
            true,
        ));
        anthropic_betas_sse.extra_headers =
            "X-Acosmi-Request-Id: req-1\r\nX-Token-Remaining: 99999\r\n".to_owned();

        let mut plans = enroll_token_owner_plans("P1");
        plans.extend([
            // Catalog refresh (1 GET)
            json_plan(200, catalog_payload.clone()),
            // Custom Anthropic POST (1 POST)
            ResponsePlan::ok(anthropic_text_and_tool_sse(
                "msg-custom-1",
                "hello anthropic",
                "tool-anth-1",
                false,
            )),
            // Custom OpenAI POST (1 POST)
            ResponsePlan::ok(openai_text_and_tool_sse(
                "chat-custom-1",
                "hello openai",
                "tool-oai-1",
            )),
            // SDK claude-betas: ensure_model_cached GET + model POST
            json_plan(200, catalog_payload.clone()),
            anthropic_betas_sse,
            // SDK claude-nobetas: ensure_model_cached GET + model POST
            json_plan(200, catalog_payload.clone()),
            ResponsePlan::ok(anthropic_text_only_sse("msg-sdk-nobeta", "no beta ok")),
            // SDK gpt-chat: ensure_model_cached GET + model POST
            json_plan(200, catalog_payload.clone()),
            ResponsePlan::ok(openai_text_and_tool_sse(
                "chat-sdk-1",
                "hello openai",
                "tool-oai-1",
            )),
            // Process rebuild re-run on same persisted claude-betas snapshot: ensure_model_cached GET + model POST
            json_plan(200, catalog_payload),
            ResponsePlan::ok(anthropic_text_only_sse("msg-sdk-rebuilt", "rebuilt ok")),
        ]);

        let tls = TlsFixture::new(plans).await;
        let origin = tls.endpoint();
        let accounts = f.accounts(&tls, &origin);
        let receipt = enroll_via_journal_enroll_token_owner(&f.pool, &tls, &accounts).await;
        let conn_id = receipt.id();
        assert_eq!(tls.count(), 5);

        let catalog = f.catalog(accounts.clone(), &origin);
        refresh_catalog(&catalog, conn_id, 1).await;
        assert_eq!(tls.count(), 6);

        let rows = read_catalog_rows(&f.pool, conn_id).await;
        let expected_betas = rows["claude-betas"].request_betas.clone();
        assert!(
            !expected_betas.is_empty(),
            "supports_prompt_cache must populate non-empty request_betas"
        );
        assert_eq!(rows["claude-nobetas"].request_betas, "");
        assert_eq!(rows["gpt-chat"].request_betas, "");

        let directory = f.directory(accounts.clone(), &origin);
        let custom_adapter = Arc::new(f.custom_provider(&tls, Duration::from_secs(10)));
        let sdk_adapter = Arc::new(f.sdk_provider(
            accounts.clone(),
            &origin,
            Duration::from_secs(30),
            Duration::from_secs(5),
        ));
        let legacy = Arc::new(NoFallback::default());
        let router = ProviderRouter::new(legacy.clone(), None)
            .with_custom(custom_adapter)
            .with_sdk_gateway(sdk_adapter);

        let shared_prompt = "Summarize status and notify.";

        // 1) Baseline custom Anthropic & custom OpenAI wire bodies for the exact same prompt & tool catalog.
        let (_, _, _, mut custom_anth_req) = f
            .begin_custom_run(
                &directory,
                1,
                CustomModelProtocol::AnthropicMessages,
                &format!("{origin}/v1/messages"),
                "claude-betas",
                shared_prompt,
            )
            .await;
        custom_anth_req.max_output_tokens = Some(512);
        let custom_anth_events = collect_events(router.start(custom_anth_req).await.unwrap()).await;
        assert_eq!(custom_anth_events.last(), Some(&ProviderEvent::Completed));

        let (_, _, _, mut custom_oai_req) = f
            .begin_custom_run(
                &directory,
                2,
                CustomModelProtocol::OpenaiChatCompletions,
                &format!("{origin}/v1/chat/completions"),
                "gpt-chat",
                shared_prompt,
            )
            .await;
        custom_oai_req.max_output_tokens = Some(512);
        let custom_oai_events = collect_events(router.start(custom_oai_req).await.unwrap()).await;
        assert_eq!(custom_oai_events.last(), Some(&ProviderEvent::Completed));
        assert_eq!(tls.count(), 8);

        // 2) SDK Anthropic (`claude-betas`, non-empty `request_betas`): text + tool + single usage + body parity.
        let (_, sdk_anth_lease, mut sdk_anth_req) = f
            .begin_sdk_run(&directory, 1, conn_id, 1, "claude-betas", 1, shared_prompt)
            .await;
        sdk_anth_req.max_output_tokens = Some(512);
        let sdk_anth_events = collect_events(router.start(sdk_anth_req).await.unwrap()).await;
        assert!(sdk_anth_events.iter().any(|e| matches!(
            e,
            ProviderEvent::TextDelta { delta, .. } if delta == "hello anthropic"
        )));
        assert!(sdk_anth_events.iter().any(|e| matches!(
            e,
            ProviderEvent::ToolCallCompleted { call_id, name, .. }
                if call_id == "tool-anth-1" && name == "showNotice"
        )));
        let anth_usages: Vec<_> = sdk_anth_events
            .iter()
            .filter_map(|e| match e {
                ProviderEvent::Usage(u) => Some(*u),
                _ => None,
            })
            .collect();
        assert_eq!(anth_usages.len(), 1, "must emit exactly one Usage event");
        assert_eq!(anth_usages[0].input_tokens, 11);
        assert_eq!(anth_usages[0].output_tokens, 7);
        assert_eq!(anth_usages[0].total_tokens, 18);
        assert_eq!(sdk_anth_events.last(), Some(&ProviderEvent::Completed));
        assert_eq!(tls.count(), 10);

        // 3) SDK Anthropic (`claude-nobetas`, `request_betas == ""`): no `betas` key in request body.
        let (_, _, mut sdk_nobeta_req) = f
            .begin_sdk_run(
                &directory,
                2,
                conn_id,
                1,
                "claude-nobetas",
                1,
                shared_prompt,
            )
            .await;
        sdk_nobeta_req.max_output_tokens = Some(512);
        let sdk_nobeta_events = collect_events(router.start(sdk_nobeta_req).await.unwrap()).await;
        assert_eq!(sdk_nobeta_events.last(), Some(&ProviderEvent::Completed));
        assert_eq!(tls.count(), 12);

        // 4) SDK OpenAI (`gpt-chat`): text + tool + single usage + body parity with zero extra optional keys.
        let (_, _, mut sdk_oai_req) = f
            .begin_sdk_run(&directory, 3, conn_id, 1, "gpt-chat", 1, shared_prompt)
            .await;
        sdk_oai_req.max_output_tokens = Some(512);
        let sdk_oai_events = collect_events(router.start(sdk_oai_req).await.unwrap()).await;
        assert!(sdk_oai_events.iter().any(|e| matches!(
            e,
            ProviderEvent::TextDelta { delta, .. } if delta == "hello openai"
        )));
        assert!(sdk_oai_events.iter().any(|e| matches!(
            e,
            ProviderEvent::ToolCallCompleted { call_id, name, .. }
                if call_id == "tool-oai-1" && name == "showNotice"
        )));
        let oai_usages: Vec<_> = sdk_oai_events
            .iter()
            .filter_map(|e| match e {
                ProviderEvent::Usage(u) => Some(*u),
                _ => None,
            })
            .collect();
        assert_eq!(oai_usages.len(), 1, "must emit exactly one Usage event");
        assert_eq!(oai_usages[0].input_tokens, 9);
        assert_eq!(oai_usages[0].output_tokens, 5);
        assert_eq!(oai_usages[0].total_tokens, 14);
        assert_eq!(sdk_oai_events.last(), Some(&ProviderEvent::Completed));
        assert_eq!(tls.count(), 14);

        // Compare captured wire JSON bodies!
        {
            let captures = tls.captures.lock().unwrap().clone();
            let custom_anth_body: Value = serde_json::from_slice(&captures[6].body).unwrap();
            let custom_oai_body: Value = serde_json::from_slice(&captures[7].body).unwrap();

            assert_eq!(captures[8].method, "GET");
            assert_eq!(captures[8].path, "/api/v4/managed-models");
            assert_eq!(captures[9].method, "POST");
            assert_eq!(
                captures[9].path,
                "/api/v4/managed-models/claude-betas/anthropic"
            );
            let sdk_anth_body: Value = serde_json::from_slice(&captures[9].body).unwrap();
            assert_eq!(sdk_anth_body["messages"], custom_anth_body["messages"]);
            assert_eq!(sdk_anth_body["tools"], custom_anth_body["tools"]);
            assert_eq!(sdk_anth_body["system"], custom_anth_body["system"]);
            assert_eq!(sdk_anth_body["max_tokens"], custom_anth_body["max_tokens"]);

            let mut expected_anth_keys: BTreeSet<String> = custom_anth_body
                .as_object()
                .unwrap()
                .keys()
                .filter(|k| k.as_str() != "model")
                .cloned()
                .collect();
            expected_anth_keys.insert("betas".to_owned());
            let actual_anth_keys: BTreeSet<String> = sdk_anth_body
                .as_object()
                .unwrap()
                .keys()
                .filter(|k| k.as_str() != "model")
                .cloned()
                .collect();
            assert_eq!(
                actual_anth_keys, expected_anth_keys,
                "Anthropic SDK body may only add `betas` beyond custom request keys"
            );
            let wire_betas: Vec<&str> = sdk_anth_body["betas"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            assert_eq!(wire_betas.join(","), expected_betas);

            assert_eq!(
                captures[11].path,
                "/api/v4/managed-models/claude-nobetas/anthropic"
            );
            let sdk_nobeta_body: Value = serde_json::from_slice(&captures[11].body).unwrap();
            assert!(
                !sdk_nobeta_body.as_object().unwrap().contains_key("betas"),
                "empty request_betas must omit `betas` key completely"
            );
            assert_eq!(sdk_nobeta_body["messages"], custom_anth_body["messages"]);
            assert_eq!(sdk_nobeta_body["tools"], custom_anth_body["tools"]);
            assert_eq!(sdk_nobeta_body["system"], custom_anth_body["system"]);
            assert_eq!(
                sdk_nobeta_body["max_tokens"],
                custom_anth_body["max_tokens"]
            );

            assert_eq!(captures[13].path, "/api/v4/managed-models/gpt-chat/chat");
            let sdk_oai_body: Value = serde_json::from_slice(&captures[13].body).unwrap();
            assert_eq!(sdk_oai_body["messages"], custom_oai_body["messages"]);
            assert_eq!(sdk_oai_body["tools"], custom_oai_body["tools"]);
            assert_eq!(sdk_oai_body["max_tokens"], custom_oai_body["max_tokens"]);
            let expected_oai_keys: BTreeSet<String> = custom_oai_body
                .as_object()
                .unwrap()
                .keys()
                .filter(|k| k.as_str() != "model")
                .cloned()
                .collect();
            let actual_oai_keys: BTreeSet<String> = sdk_oai_body
                .as_object()
                .unwrap()
                .keys()
                .filter(|k| k.as_str() != "model")
                .cloned()
                .collect();
            assert_eq!(
                actual_oai_keys, expected_oai_keys,
                "OpenAI SDK body must contain zero extra optional keys"
            );
        }

        // 5) Simulate process restart: drop router/accounts/context, rebuild fresh instances, recheck & run same persisted snapshot.
        drop(router);
        drop(accounts);
        let rebuilt_accounts = f.accounts(&tls, &origin);
        let rebuilt_context = f.context();
        let rebuilt_provider = f.sdk_provider(
            rebuilt_accounts,
            &origin,
            Duration::from_secs(30),
            Duration::from_secs(5),
        );
        let reloaded_req = rebuilt_context.load(&sdk_anth_lease).await.unwrap();
        let rebuilt_events =
            collect_events(rebuilt_provider.start(reloaded_req).await.unwrap()).await;
        assert!(rebuilt_events.iter().any(|e| matches!(
            e,
            ProviderEvent::TextDelta { delta, .. } if delta == "rebuilt ok"
        )));
        assert_eq!(rebuilt_events.last(), Some(&ProviderEvent::Completed));
        assert_eq!(tls.count(), 16);
        assert_eq!(legacy.0.load(Ordering::SeqCst), 0);

        tls.stop().await;
        f.pool.close();
        Ok(())
    })
    .await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17.11 and owned TLS; explicit include-ignored only"]
async fn sdk_gateway_start_rechecks_capability_drift_missing_model_and_db_invariants_with_zero_model_posts()
 {
    let admin = harness::admin_config("sdk_gateway_provider_recheck");
    harness::with_temp_database(&admin, "sdkgwproviderrecheck", |config| async move {
        let f = SdkProviderFixture::new(config).await;

        let initial_catalog = catalog_json(vec![
            model_entry("claude-betas", "anthropic", prompt_cache_caps()),
            model_entry("gpt-chat", "openai", base_caps()),
        ]);
        // Live gateway flips prompt_cache off without a local catalog refresh -> `build_betas` != `request_betas`.
        let drifted_caps_catalog = catalog_json(vec![
            model_entry("claude-betas", "anthropic", base_caps()),
            model_entry("gpt-chat", "openai", base_caps()),
        ]);
        // Live gateway drops `claude-betas` completely -> `ensure_model_cached` returns `ModelNotFound`.
        let missing_model_catalog =
            catalog_json(vec![model_entry("gpt-chat", "openai", base_caps())]);

        let mut plans = enroll_token_owner_plans("P2");
        plans.extend([
            // 6: initial catalog refresh
            json_plan(200, initial_catalog),
            // 7: start #1 catalogue GET sees drifted capabilities -> rejected before model POST
            json_plan(200, drifted_caps_catalog.clone()),
            // 8: start #2 catalogue GET sees missing model -> rejected before model POST
            json_plan(200, missing_model_catalog),
            // 9: explicit catalog refresh with drifted capabilities bumps catalog_revision 1 -> 2
            json_plan(200, drifted_caps_catalog),
        ]);

        let tls = TlsFixture::new(plans).await;
        let origin = tls.endpoint();
        let accounts = f.accounts(&tls, &origin);
        let receipt = enroll_via_journal_enroll_token_owner(&f.pool, &tls, &accounts).await;
        let conn_id = receipt.id();

        let catalog = f.catalog(accounts.clone(), &origin);
        refresh_catalog(&catalog, conn_id, 1).await;
        assert_eq!(tls.count(), 6);

        let directory = f.directory(accounts.clone(), &origin);
        let provider = Arc::new(f.sdk_provider(
            accounts.clone(),
            &origin,
            Duration::from_secs(30),
            Duration::from_secs(5),
        ));
        let retrying = RetryingProvider::new(provider.clone(), fast_retry(2)).unwrap();

        let (_, _, base_req) = f
            .begin_sdk_run(&directory, 10, conn_id, 1, "claude-betas", 1, "Recheck invariants")
            .await;

        // 1) Fast entry checks: wrong route, wrong scope, non-empty rate_card, non-empty cost_cap (0 HTTP requests).
        let mut wrong_route = base_req.clone();
        wrong_route.route = ProviderRoute::Managed;
        assert_eq!(
            provider.start(wrong_route).await.err(),
            Some(ProviderPortError::InvalidRequest {
                field: "sdk_gateway_route"
            })
        );

        let ProviderRoute::SdkGatewayModel(ref valid_binding) = base_req.route else {
            panic!("expected SdkGatewayModel route");
        };
        let wrong_scope_provider = PostgresSdkGatewayProvider::new(
            f.pool.clone(),
            DeploymentId::new("other-dep"),
            TenantId::new(TENANT),
            accounts.clone(),
            &origin,
            Duration::from_secs(30),
            Duration::from_secs(5),
            openmybot_infra::recovery_control::RecoveryReadGate::outside_recovery_domain(
                &f.pool,
                &DeploymentId::new("other-dep"),
                &TenantId::new(TENANT),
            ),
        )
        .unwrap();
        assert_eq!(
            wrong_scope_provider.start(base_req.clone()).await.err(),
            Some(ProviderPortError::InvalidRequest {
                field: "sdk_gateway_scope"
            })
        );

        let rate = ProviderRateCard::new(ProviderRateCardInput {
            family: ProviderBillingFamily::OpenAiCompatible,
            model: "claude-betas".into(),
            currency: "USD".into(),
            max_input_micro_units_per_million_tokens: 1,
            max_output_micro_units_per_million_tokens: 2,
            source_url: "https://prices.example.test/owned".into(),
            source_sha256: "a".repeat(64),
            observed_at: time::macros::datetime!(2026-08-30 12:00 UTC),
        })
        .unwrap();
        let mut with_rate = base_req.clone();
        with_rate.rate_card = Some(rate);
        assert_eq!(
            provider.start(with_rate).await.err(),
            Some(ProviderPortError::InvalidRequest {
                field: "sdk_gateway_unpriced"
            })
        );

        let mut with_cap = base_req.clone();
        with_cap.cost_cap = Some(RunCostCap::new("USD".into(), 1000).unwrap());
        assert_eq!(
            provider.start(with_cap).await.err(),
            Some(ProviderPortError::InvalidRequest {
                field: "sdk_gateway_unpriced"
            })
        );
        assert_eq!(tls.count(), 6);

        // 2) Route `SdkGatewayRunBinding` inequality vs persisted snapshot -> `sdk_gateway_binding` (0 HTTP requests).
        let lease = valid_binding.identity_lease().unwrap();
        let tampered_binding = SdkGatewayRunBinding::from_verified_v2_snapshot(
            &lease,
            DeploymentId::new(DEP),
            TenantId::new(TENANT),
            AuthGeneration::new(7),
            valid_binding.v2_snapshot().clone(),
            "tampered-account-subject".to_owned(),
            SdkGatewayModelProtocol::AnthropicMessages,
            origin.clone(),
            "claude-betas".to_owned(),
        )
        .unwrap();
        let mut tampered_req = base_req.clone();
        tampered_req.route = ProviderRoute::SdkGatewayModel(tampered_binding);
        assert_eq!(
            provider.start(tampered_req).await.err(),
            Some(ProviderPortError::InvalidRequest {
                field: "sdk_gateway_binding"
            })
        );
        assert_eq!(tls.count(), 6);

        // 3) Live gateway capability drift without refreshing catalog -> `sdk_gateway_binding`, 0 model POSTs.
        assert_eq!(
            provider.start(base_req.clone()).await.err(),
            Some(ProviderPortError::InvalidRequest {
                field: "sdk_gateway_binding"
            })
        );
        assert_eq!(tls.count(), 7);

        // 4) Live gateway removed model (`ModelNotFound`) -> `sdk_gateway_binding`, 0 model POSTs.
        assert_eq!(
            provider.start(base_req.clone()).await.err(),
            Some(ProviderPortError::InvalidRequest {
                field: "sdk_gateway_binding"
            })
        );
        assert_eq!(tls.count(), 8);
        assert_eq!(
            tls.captures
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c.path.contains("/managed-models/") && c.method == "POST")
                .count(),
            0,
            "zero model POSTs may be sent when live capabilities drift or model is missing"
        );

        // 5) DB-level start rechecks (all must reject before any network call: `tls.count()` stays 8 -> 9 after catalog refresh).
        let db = f.pool.get().await.unwrap();

        // 5a) `state = 'auth_required'` -> `sdk_gateway_credential`
        db.execute(
            "UPDATE public.sdk_gateway_connections
             SET state = 'auth_required', current_secret_id = NULL, pending_operation_id = NULL
             WHERE id = $1",
            &[&conn_id],
        )
        .await
        .unwrap();
        assert_eq!(
            provider.start(base_req.clone()).await.err(),
            Some(ProviderPortError::InvalidRequest {
                field: "sdk_gateway_credential"
            })
        );
        assert_eq!(tls.count(), 8);

        // Restore `state = 'ready'` with original secret id for subsequent checks.
        let secret_id: uuid::Uuid = db
            .query_one(
                "SELECT id FROM public.sdk_gateway_secrets WHERE connection_id = $1 ORDER BY credential_generation DESC LIMIT 1",
                &[&conn_id],
            )
            .await
            .unwrap()
            .get(0);
        db.execute(
            "UPDATE public.sdk_gateway_connections
             SET state = 'ready', current_secret_id = $2
             WHERE id = $1",
            &[&conn_id, &secret_id],
        )
        .await
        .unwrap();

        // 5b) `state = 'ready'` while `auth_generation` lags behind `users.auth_generation` -> `sdk_gateway_credential`
        db.execute(
            "UPDATE public.users SET auth_generation = 8 WHERE id = $1",
            &[&ACTOR],
        )
        .await
        .unwrap();
        assert_eq!(
            provider.start(base_req.clone()).await.err(),
            Some(ProviderPortError::InvalidRequest {
                field: "sdk_gateway_credential"
            })
        );
        assert_eq!(tls.count(), 8);

        // 5c) `state = 'rotation_pending'` while `auth_generation` lags behind `users.auth_generation` ->
        // MUST return `sdk_gateway_credential` (NOT `Unavailable`) and MUST NOT retry in `RetryingProvider`!
        let op_id = uuid::Uuid::now_v7();
        db.execute(
            "INSERT INTO public.sdk_gateway_operations(
                id, connection_id, deployment_id, tenant_id, owner_user_id,
                expected_revision, auth_generation, from_generation, to_generation,
                state, created_at, updated_at
             ) VALUES ($1, $2, $3, $4, $5, 1, 7, 1, 2, 'pending', now(), now())",
            &[&op_id, &conn_id, &DEP, &TENANT, &ACTOR],
        )
        .await
        .unwrap();
        db.execute(
            "UPDATE public.sdk_gateway_connections
             SET state = 'rotation_pending', pending_operation_id = $2
             WHERE id = $1",
            &[&conn_id, &op_id],
        )
        .await
        .unwrap();
        assert_eq!(
            retrying.start(base_req.clone()).await.err(),
            Some(ProviderPortError::InvalidRequest {
                field: "sdk_gateway_credential"
            }),
            "rotation_pending with lagging auth_generation must fail immediately with sdk_gateway_credential, not Unavailable"
        );
        assert_eq!(tls.count(), 8);

        // Restore `state = 'ready'` and `users.auth_generation = 7`.
        db.execute(
            "UPDATE public.sdk_gateway_connections
             SET state = 'ready', pending_operation_id = NULL
             WHERE id = $1",
            &[&conn_id],
        )
        .await
        .unwrap();
        db.execute(
            "DELETE FROM public.sdk_gateway_operations WHERE id = $1",
            &[&op_id],
        )
        .await
        .unwrap();
        db.execute(
            "UPDATE public.users SET auth_generation = 7 WHERE id = $1",
            &[&ACTOR],
        )
        .await
        .unwrap();

        // 5d) Catalog row `retired = true` -> `sdk_gateway_binding`
        db.execute(
            "UPDATE public.sdk_gateway_model_catalogs SET retired = true WHERE connection_id = $1 AND model = 'claude-betas'",
            &[&conn_id],
        )
        .await
        .unwrap();
        assert_eq!(
            provider.start(base_req.clone()).await.err(),
            Some(ProviderPortError::InvalidRequest {
                field: "sdk_gateway_binding"
            })
        );
        db.execute(
            "UPDATE public.sdk_gateway_model_catalogs SET retired = false WHERE connection_id = $1 AND model = 'claude-betas'",
            &[&conn_id],
        )
        .await
        .unwrap();
        assert_eq!(tls.count(), 8);

        // 5e) Connection `account_id` change -> `sdk_gateway_binding`
        db.execute(
            "UPDATE public.sdk_gateway_connections SET account_id = 'different-account' WHERE id = $1",
            &[&conn_id],
        )
        .await
        .unwrap();
        assert_eq!(
            provider.start(base_req.clone()).await.err(),
            Some(ProviderPortError::InvalidRequest {
                field: "sdk_gateway_binding"
            })
        );
        db.execute(
            "UPDATE public.sdk_gateway_connections SET account_id = $2 WHERE id = $1",
            &[&conn_id, &ACCOUNT_ID],
        )
        .await
        .unwrap();
        assert_eq!(tls.count(), 8);

        // 5f) Refreshing catalog with changed capabilities bumps `catalog_revision` (1 -> 2), so old snapshot fails DB recheck with 0 network calls.
        refresh_catalog(&catalog, conn_id, 1).await;
        assert_eq!(tls.count(), 9);
        assert_eq!(
            provider.start(base_req.clone()).await.err(),
            Some(ProviderPortError::InvalidRequest {
                field: "sdk_gateway_binding"
            })
        );
        assert_eq!(tls.count(), 9);

        // 5g) Connection `revision` drift -> `sdk_gateway_binding` with 0 network calls.
        let (_, _, rev2_req) = f
            .begin_sdk_run(&directory, 11, conn_id, 1, "claude-betas", 2, "Check conn rev drift")
            .await;
        db.execute(
            "UPDATE public.sdk_gateway_connections SET revision = 2 WHERE id = $1",
            &[&conn_id],
        )
        .await
        .unwrap();
        assert_eq!(
            provider.start(rev2_req).await.err(),
            Some(ProviderPortError::InvalidRequest {
                field: "sdk_gateway_binding"
            })
        );
        assert_eq!(tls.count(), 9);

        drop(db);
        tls.stop().await;
        f.pool.close();
        Ok(())
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires isolated PostgreSQL 17.11 and owned TLS; explicit include-ignored only"]
async fn sdk_gateway_401_refresh_preserves_betas_single_usage_single_sampling_and_matches_custom_tool_step_cap()
 {
    let admin = harness::admin_config("sdk_gateway_provider_401_and_cap");
    harness::with_temp_database(&admin, "sdkgwprovider401cap", |config| async move {
        let f = SdkProviderFixture::new(config).await;

        let catalog_payload = catalog_json(vec![
            model_entry("claude-betas", "anthropic", prompt_cache_caps()),
            model_entry("gpt-loop", "openai", base_caps()),
        ]);

        let mut plans = enroll_token_owner_plans("P3");
        // 6: initial catalog refresh
        plans.push(json_plan(200, catalog_payload.clone()));

        // Part A (BuiltInAgentRuntime Run on `claude-betas` encountering first-POST 401 -> refresh -> single retry):
        // 7: ensure_model_cached GET
        plans.push(json_plan(200, catalog_payload.clone()));
        // 8: first streaming model POST -> 401
        plans.push(json_plan(401, json!({"error":{"message":"expired"}}).to_string()));
        // 9-12: SDK refresh rotation (metadata + token + metadata + profile)
        plans.extend(refresh_rotation_plans("P3_R1"));
        // 13: single retried streaming model POST -> 200 Anthropic SSE
        plans.push(ResponsePlan::ok(anthropic_text_only_sse(
            "msg-after-401",
            "completed after single 401 refresh",
        )));

        // Part B1 (BuiltInAgentRuntime continuous tool-call Run on SDK `gpt-loop` -> 9 samplings, each: 1 catalogue GET + 1 model POST):
        for step in 0..9 {
            plans.push(json_plan(200, catalog_payload.clone()));
            plans.push(ResponsePlan::ok(openai_tool_only_sse(step)));
        }

        // Part B2 (BuiltInAgentRuntime continuous tool-call Run on Custom `gpt-loop` -> 9 samplings, each: 1 model POST):
        for step in 0..9 {
            plans.push(ResponsePlan::ok(openai_tool_only_sse(100 + step)));
        }

        let tls = TlsFixture::new(plans).await;
        let origin = tls.endpoint();
        let accounts = f.accounts(&tls, &origin);
        let receipt = enroll_via_journal_enroll_token_owner(&f.pool, &tls, &accounts).await;
        let conn_id = receipt.id();

        let catalog = f.catalog(accounts.clone(), &origin);
        refresh_catalog(&catalog, conn_id, 1).await;
        let rows = read_catalog_rows(&f.pool, conn_id).await;
        let expected_betas = rows["claude-betas"].request_betas.clone();
        assert!(!expected_betas.is_empty());

        let directory = f.directory(accounts.clone(), &origin);
        let sdk_provider: Arc<dyn ProviderAdapter> = Arc::new(f.sdk_provider(
            accounts.clone(),
            &origin,
            Duration::from_secs(30),
            Duration::from_secs(5),
        ));
        let custom_provider: Arc<dyn ProviderAdapter> =
            Arc::new(f.custom_provider(&tls, Duration::from_secs(10)));

        let running = RunningSdkAgent::start(
            &f,
            Some(sdk_provider),
            Some(custom_provider),
            f.tool_gateway(),
            Some(Duration::from_secs(90)),
            fast_retry(2),
        );

        // --- Part A: 401 refresh -> single retry -> same `betas`, single Usage, single sampling ---
        let (run_401, _, _) = f
            .begin_sdk_run(
                &directory,
                20,
                conn_id,
                1,
                "claude-betas",
                1,
                "Answer after token refresh.",
            )
            .await;
        let status_401 = wait_run_terminal(&f.pool, &run_401.run_id).await;
        assert_eq!(status_401, ("completed".to_owned(), None));
        assert_eq!(tls.count(), 13);

        {
            let captures = tls.captures.lock().unwrap().clone();
            let anth_posts: Vec<&Capture> = captures
                .iter()
                .filter(|c| {
                    c.method == "POST"
                        && c.path == "/api/v4/managed-models/claude-betas/anthropic"
                })
                .collect();
            assert_eq!(
                anth_posts.len(),
                2,
                "must send initial 401 POST and exactly one retried POST"
            );
            let first_body: Value = serde_json::from_slice(&anth_posts[0].body).unwrap();
            let retry_body: Value = serde_json::from_slice(&anth_posts[1].body).unwrap();
            assert_eq!(
                first_body["betas"], retry_body["betas"],
                "401 retry POST must carry the exact same `betas` as the first POST"
            );
            let retry_betas: Vec<&str> = retry_body["betas"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            assert_eq!(retry_betas.join(","), expected_betas);
            assert!(anth_posts[0].headers["authorization"].contains("QA_SDK_ACCESS_P3"));
            assert!(anth_posts[1].headers["authorization"].contains("QA_SDK_ROTATED_ACCESS_P3_R1"));
        }

        let db = f.pool.get().await.unwrap();
        let assistant_msgs: i64 = db
            .query_one(
                "SELECT count(*) FROM public.messages WHERE run_id = $1 AND role = 'assistant'",
                &[&run_401.run_id.as_str()],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(assistant_msgs, 1, "401 retry must count as a single sampling");
        let usage_checkpoints: i64 = db
            .query_one(
                "SELECT count(*) FROM public.run_events WHERE run_id = $1 AND payload->'usage' IS NOT NULL",
                &[&run_401.run_id.as_str()],
            )
            .await
            .unwrap()
            .get(0);
        assert!(usage_checkpoints <= 1);
        drop(db);

        // --- Part B: Continuous tool-call fixture terminates at identical sampling cap as custom route ---
        let before_sdk_loop = tls.count();
        let (sdk_loop_run, _, _) = f
            .begin_sdk_run(
                &directory,
                21,
                conn_id,
                1,
                "gpt-loop",
                1,
                "Loop tool calls until cap.",
            )
            .await;
        let sdk_loop_terminal = wait_run_terminal(&f.pool, &sdk_loop_run.run_id).await;
        let after_sdk_loop = tls.count();

        let (_, custom_loop_run, _, _) = f
            .begin_custom_run(
                &directory,
                22,
                CustomModelProtocol::OpenaiChatCompletions,
                &format!("{origin}/v1/chat/completions"),
                "gpt-loop",
                "Loop tool calls until cap.",
            )
            .await;
        let custom_loop_terminal =
            wait_run_terminal(&f.pool, &custom_loop_run.run_id).await;
        let after_custom_loop = tls.count();

        running.stop().await;

        assert_eq!(
            sdk_loop_terminal,
            ("failed".to_owned(), Some("tool_step_limit".to_owned())),
            "SDK continuous tool loop must durably fail with tool_step_limit"
        );
        assert_eq!(
            sdk_loop_terminal, custom_loop_terminal,
            "SDK route must terminate with the exact same terminal status/error_code as custom route"
        );

        let captures = tls.captures.lock().unwrap().clone();
        let sdk_sampling_posts = captures[before_sdk_loop..after_sdk_loop]
            .iter()
            .filter(|c| c.method == "POST" && c.path == "/api/v4/managed-models/gpt-loop/chat")
            .count();
        let custom_sampling_posts = captures[after_sdk_loop..after_custom_loop]
            .iter()
            .filter(|c| c.method == "POST" && c.path == "/v1/chat/completions")
            .count();
        assert_eq!(sdk_sampling_posts, 9, "TOOL_STEP_CAP (8) + initial = 9 samplings");
        assert_eq!(
            sdk_sampling_posts, custom_sampling_posts,
            "SDK per-Run sampling cap count must equal custom route"
        );

        tls.stop().await;
        f.pool.close();
        Ok(())
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires isolated PostgreSQL 17.11 and owned TLS; explicit include-ignored only"]
async fn sdk_gateway_cancellation_deadlines_rotation_pending_and_error_mappings() {
    let admin = harness::admin_config("sdk_gateway_provider_errors_deadlines");
    harness::with_temp_database(&admin, "sdkgwprovidererrdl", |config| async move {
        let f = SdkProviderFixture::new(config).await;

        let catalog_payload = catalog_json(vec![
            model_entry("gpt-chat", "openai", base_caps()),
            model_entry("claude-msg", "anthropic", base_caps()),
        ]);

        // Gates for deterministic stall and deadline tests:
        let stall_body_gate = Arc::new(Semaphore::new(0));
        let token_mid_rotation_gate = Arc::new(Semaphore::new(0));
        let retry_post_deadline_gate = Arc::new(Semaphore::new(0));

        let mut cancel_stream_plan = ResponsePlan::ok(format!(
            "data: {}\n\n",
            json!({
                "id": "chat-cancel-1",
                "object": "chat.completion.chunk",
                "choices": [{"index": 0, "delta": {"role": "assistant", "content": "partial before cancel"}, "finish_reason": null}]
            })
        ));
        cancel_stream_plan.delayed_chunks = vec![(
            Duration::from_secs(30),
            "data: [DONE]\n\n".to_owned(),
        )];

        // Gateway `failed` SSE frame on Anthropic & OpenAI wires:
        let anthropic_failed_sse =
            "event: started\ndata: {}\n\nevent: failed\ndata: {\"code\":\"upstream_error\",\"message\":\"model failed\"}\n\n"
                .to_owned();
        let openai_failed_sse =
            "event: failed\ndata: {\"code\":\"upstream_error\",\"message\":\"openai failed\"}\n\n"
                .to_owned();

        // `max_tokens` followed by trailing `message_stop` (must stay GenerationFailed, not InvalidResponse):
        let anthropic_max_tokens_sse = [
            format!(
                "event: message_start\ndata: {}\n\n",
                json!({
                    "type": "message_start",
                    "message": {
                        "id": "msg-max-tok",
                        "type": "message",
                        "role": "assistant",
                        "content": [],
                        "usage": {"input_tokens": 5, "output_tokens": 1}
                    }
                })
            ),
            format!(
                "event: message_delta\ndata: {}\n\n",
                json!({
                    "type": "message_delta",
                    "delta": {"stop_reason": "max_tokens"},
                    "usage": {"output_tokens": 10}
                })
            ),
            format!(
                "event: message_stop\ndata: {}\n\n",
                json!({"type": "message_stop"})
            ),
        ]
        .concat();

        // Missing usage at `message_stop`:
        let anthropic_missing_usage_sse = [
            format!(
                "event: message_start\ndata: {}\n\n",
                json!({
                    "type": "message_start",
                    "message": {
                        "id": "msg-no-usage",
                        "type": "message",
                        "role": "assistant",
                        "content": []
                    }
                })
            ),
            format!(
                "event: message_delta\ndata: {}\n\n",
                json!({
                    "type": "message_delta",
                    "delta": {"stop_reason": "end_turn"}
                })
            ),
            format!(
                "event: message_stop\ndata: {}\n\n",
                json!({"type": "message_stop"})
            ),
        ]
        .concat();

        // Read-stall plan: headers sent immediately, body held indefinitely on `stall_body_gate`:
        let mut stalled_plan = ResponsePlan::ok("data: [DONE]\n\n".to_owned());
        stalled_plan.body_gate = Some(stall_body_gate.clone());

        // Mid-rotation token POST held on `header_gate` (after `begin_rotation` commits `rotation_pending`, before `commit_rotation`):
        let mut gated_token_plan = json_plan(
            200,
            json!({
                "access_token": "QA_NEVER_DELIVERED",
                "refresh_token": "QA_NEVER_DELIVERED_REF",
                "token_type": "Bearer",
                "expires_in": 3600,
                "scope": "ai account"
            })
            .to_string(),
        );
        gated_token_plan.header_gate = Some(token_mid_rotation_gate.clone());

        // Retried model POST held on `header_gate` so Run absolute deadline fires during 401 retry:
        let mut gated_retry_post = ResponsePlan::ok(anthropic_text_only_sse("msg-never", "never"));
        gated_retry_post.header_gate = Some(retry_post_deadline_gate.clone());

        let mut plans = enroll_token_owner_plans("C1");
        plans.extend([
            // Catalog refresh for Conn 1
            json_plan(200, catalog_payload.clone()),
            // Case 1: Active stream cancellation (`request_stop` + drop)
            json_plan(200, catalog_payload.clone()),
            cancel_stream_plan,
            // Case 2a: Gateway `failed` frame on Anthropic
            json_plan(200, catalog_payload.clone()),
            ResponsePlan::ok(anthropic_failed_sse),
            // Case 2b: Gateway `failed` frame on OpenAI
            json_plan(200, catalog_payload.clone()),
            ResponsePlan::ok(openai_failed_sse),
            // Case 2c: `max_tokens` stop + trailing `message_stop` -> `GenerationFailed`
            json_plan(200, catalog_payload.clone()),
            ResponsePlan::ok(anthropic_max_tokens_sse),
            // Case 3: Missing usage -> `InvalidResponse`
            json_plan(200, catalog_payload.clone()),
            ResponsePlan::ok(anthropic_missing_usage_sse),
            // Case 4: Transport read-stall timeout -> `StreamStalled`
            json_plan(200, catalog_payload.clone()),
            stalled_plan,
            // Case 5: 401 -> token refresh fails (400) -> `Authentication`, leaving Conn 1 in `rotation_pending`
            json_plan(200, catalog_payload.clone()),
            json_plan(401, json!({"error":{"message":"expired"}}).to_string()),
            json_plan(200, metadata_json()),
            json_plan(400, json!({"error":"invalid_grant"}).to_string()),
            // Conn 2 enrollment (direct, 2 plans: metadata + profile) + catalog refresh (1 plan) for mid-rotation deadline:
            json_plan(200, metadata_json()),
            json_plan(200, profile_json()),
            json_plan(200, catalog_payload.clone()),
            // Case 6a (Conn 2): Run deadline arrives between `begin_rotation` and `commit_rotation`:
            json_plan(200, catalog_payload.clone()),
            json_plan(401, json!({"error":{"message":"expired"}}).to_string()),
            json_plan(200, metadata_json()),
            gated_token_plan,
            // Conn 3 enrollment (direct, 2 plans) + catalog refresh (1 plan) for deadline during 401 retry POST:
            json_plan(200, metadata_json()),
            json_plan(200, profile_json()),
            json_plan(200, catalog_payload.clone()),
            // Case 6b (Conn 3): 401 -> refresh completes -> Run deadline arrives during retried model POST:
            json_plan(200, catalog_payload),
            json_plan(401, json!({"error":{"message":"expired"}}).to_string()),
        ]);
        plans.extend(refresh_rotation_plans("C3_R1"));
        plans.push(gated_retry_post);

        let tls = TlsFixture::new(plans).await;
        let origin = tls.endpoint();
        let accounts = f.accounts(&tls, &origin);
        let conn1 = enroll_via_journal_enroll_token_owner(&f.pool, &tls, &accounts)
            .await
            .id();
        let catalog = f.catalog(accounts.clone(), &origin);
        refresh_catalog(&catalog, conn1, 1).await;

        let directory = f.directory(accounts.clone(), &origin);
        let provider = Arc::new(f.sdk_provider(
            accounts.clone(),
            &origin,
            Duration::from_secs(30),
            Duration::from_millis(250),
        ));

        let (_, _, gpt_req) = f
            .begin_sdk_run(&directory, 30, conn1, 1, "gpt-chat", 1, "Stream checks")
            .await;
        let (_, _, claude_req) = f
            .begin_sdk_run(&directory, 31, conn1, 1, "claude-msg", 1, "Anthropic checks")
            .await;

        // --- Case 1: Active stream cancellation (`request_stop` + drop) -> zero subsequent requests ---
        let mut session = provider.start(gpt_req.clone()).await.unwrap();
        let ev1 = session.next_event().await.unwrap();
        assert!(matches!(ev1, Some(ProviderEvent::ResponseStarted { .. })));
        let ev2 = session.next_event().await.unwrap();
        assert!(matches!(ev2, Some(ProviderEvent::OutputItemAdded { .. })));
        let ev3 = session.next_event().await.unwrap();
        assert!(matches!(
            ev3,
            Some(ProviderEvent::TextDelta { ref delta, .. }) if delta == "partial before cancel"
        ));
        let count_at_cancel = tls.count();
        assert_eq!(session.request_stop().await.unwrap(), StopOutcome::Unsupported);
        assert_eq!(session.next_event().await.unwrap(), None);
        drop(session);
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            tls.count(),
            count_at_cancel,
            "zero subsequent requests may occur after cancellation"
        );

        // --- Case 2a & 2b: Gateway `failed` frame -> `ProviderFailure::GenerationFailed` ---
        let failed_anth = collect_events(provider.start(claude_req.clone()).await.unwrap()).await;
        assert_eq!(
            failed_anth,
            vec![ProviderEvent::Failed(ProviderFailure::GenerationFailed)]
        );
        let failed_oai = collect_events(provider.start(gpt_req.clone()).await.unwrap()).await;
        assert_eq!(
            failed_oai,
            vec![ProviderEvent::Failed(ProviderFailure::GenerationFailed)]
        );

        // --- Case 2c: `max_tokens` stop + trailing `message_stop` -> `GenerationFailed` ---
        let max_tok_events = collect_events(provider.start(claude_req.clone()).await.unwrap()).await;
        assert_eq!(
            max_tok_events.last(),
            Some(&ProviderEvent::Failed(ProviderFailure::GenerationFailed))
        );

        // --- Case 3: Missing usage -> `ProviderFailure::InvalidResponse` ---
        let missing_usage_events =
            collect_events(provider.start(claude_req.clone()).await.unwrap()).await;
        assert_eq!(
            missing_usage_events.last(),
            Some(&ProviderEvent::Failed(ProviderFailure::InvalidResponse))
        );

        // --- Case 4: Transport read-stall timeout -> `ProviderFailure::StreamStalled` ---
        let stalled_events = collect_events(provider.start(gpt_req.clone()).await.unwrap()).await;
        assert_eq!(
            stalled_events,
            vec![ProviderEvent::Failed(ProviderFailure::StreamStalled)]
        );

        // --- Case 5: 401 -> refresh fails -> stream error maps to `Authentication`; subsequent `RetryingProvider::start` exhausts retries and fails with `Unavailable` (0 model requests) ---
        let retrying = RetryingProvider::new(provider.clone(), fast_retry(2)).unwrap();
        let auth_fail_events =
            collect_events(retrying.start(claude_req.clone()).await.unwrap()).await;
        assert_eq!(
            auth_fail_events,
            vec![ProviderEvent::Failed(ProviderFailure::Authentication)]
        );
        let db = f.pool.get().await.unwrap();
        let state_after_refresh_fail: String = db
            .query_one(
                "SELECT state FROM public.sdk_gateway_connections WHERE id = $1",
                &[&conn1],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(state_after_refresh_fail, "rotation_pending");
        drop(db);

        let count_before_retry_exhaust = tls.count();
        assert_eq!(
            retrying.start(claude_req).await.err(),
            Some(ProviderPortError::Unavailable),
            "subsequent start on rotation_pending (same auth_generation) must exhaust retries and fail with Unavailable"
        );
        assert_eq!(
            tls.count(),
            count_before_retry_exhaust,
            "zero HTTP requests while connection is rotation_pending"
        );

        // Clear outbox rows from direct `provider.start` fixtures (`sdk-run-30`, `sdk-run-31`) before starting `RunRelay`.
        f.pool
            .get()
            .await
            .unwrap()
            .execute("DELETE FROM public.outbox", &[])
            .await
            .unwrap();

        // --- Case 6a: Run absolute deadline between `begin_rotation` and `commit_rotation` leaves connection in `rotation_pending` and sends zero subsequent POSTs ---
        let conn2 = enroll_direct(&accounts, &origin, "C2").await.id();
        refresh_catalog(&catalog, conn2, 1).await;
        let count_before_c2_run = tls.count();

        let running_c2 = RunningSdkAgent::start(
            &f,
            Some(Arc::new(f.sdk_provider(
                accounts.clone(),
                &origin,
                Duration::from_secs(30),
                Duration::from_secs(5),
            ))),
            None,
            f.noop_tools(),
            Some(Duration::from_secs(3)),
            fast_retry(0),
        );
        let (c2_run, _, _) = f
            .begin_sdk_run(
                &directory,
                32,
                conn2,
                1,
                "claude-msg",
                1,
                "Deadline mid rotation.",
            )
            .await;
        let c2_terminal = wait_run_terminal(&f.pool, &c2_run.run_id).await;
        running_c2.stop().await;
        assert_eq!(c2_terminal.0, "cancelled");

        let count_after_c2_run = tls.count();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(tls.count(), count_after_c2_run, "zero requests after Run deadline");
        {
            let captures = tls.captures.lock().unwrap().clone();
            let c2_model_posts = captures[count_before_c2_run..count_after_c2_run]
                .iter()
                .filter(|c| {
                    c.method == "POST"
                        && c.path == "/api/v4/managed-models/claude-msg/anthropic"
                })
                .count();
            assert_eq!(
                c2_model_posts, 1,
                "only the initial 401 POST may occur; zero retried model POSTs"
            );
            let c2_token_posts = captures[count_before_c2_run..count_after_c2_run]
                .iter()
                .filter(|c| c.method == "POST" && c.path == "/oauth/desktop/token")
                .count();
            assert_eq!(
                c2_token_posts, 1,
                "deadline must fire while parked inside the gated /oauth/desktop/token rotation request"
            );
        }
        let db = f.pool.get().await.unwrap();
        let row_c2 = db
            .query_one(
                "SELECT state, pending_operation_id IS NOT NULL FROM public.sdk_gateway_connections WHERE id = $1",
                &[&conn2],
            )
            .await
            .unwrap();
        let c2_state: String = row_c2.get(0);
        let c2_has_pending: bool = row_c2.get(1);
        assert_eq!(
            c2_state, "rotation_pending",
            "deadline between rotation begin and commit must leave connection in rotation_pending"
        );
        assert!(c2_has_pending);
        drop(db);

        // --- Case 6b: Run absolute deadline arriving during 401 retry POST terminates immediately with zero subsequent POSTs ---
        let conn3 = enroll_direct(&accounts, &origin, "C3").await.id();
        refresh_catalog(&catalog, conn3, 1).await;
        let count_before_c3_run = tls.count();

        let running_c3 = RunningSdkAgent::start(
            &f,
            Some(Arc::new(f.sdk_provider(
                accounts.clone(),
                &origin,
                Duration::from_secs(30),
                Duration::from_secs(5),
            ))),
            None,
            f.noop_tools(),
            Some(Duration::from_secs(3)),
            fast_retry(0),
        );
        let (c3_run, _, _) = f
            .begin_sdk_run(
                &directory,
                33,
                conn3,
                1,
                "claude-msg",
                1,
                "Deadline during 401 retry POST.",
            )
            .await;
        let c3_terminal = wait_run_terminal(&f.pool, &c3_run.run_id).await;
        running_c3.stop().await;
        assert_eq!(c3_terminal.0, "cancelled");

        let count_after_c3_run = tls.count();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            tls.count(),
            count_after_c3_run,
            "zero subsequent POSTs after Run deadline during 401 retry"
        );
        {
            let captures = tls.captures.lock().unwrap().clone();
            let c3_model_posts = captures[count_before_c3_run..count_after_c3_run]
                .iter()
                .filter(|c| {
                    c.method == "POST"
                        && c.path == "/api/v4/managed-models/claude-msg/anthropic"
                })
                .count();
            assert_eq!(
                c3_model_posts, 2,
                "initial 401 POST + aborted retry POST, zero further POSTs"
            );
        }

        tls.stop().await;
        f.pool.close();
        Ok(())
    })
    .await;
}
