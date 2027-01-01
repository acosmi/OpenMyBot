//! Real PostgreSQL 17.11 + Vault + owned TLS acceptance for `acosmi-sdk 6.0.0` two-pool catalog
//! metadata (`free_pool_eligible`) and `/entitlements/quota-summary` (`spec revision R492`).
#![cfg(feature = "server-runtime")]
#![allow(dead_code, unused_imports)]

#[path = "harness/mod.rs"]
mod harness;
#[path = "support/recovery_admission.rs"]
mod recovery_admission;
include!("sdk_gateway_provider/support.rs");

use openmybot_application::sdk_gateway_model_catalog::{
    get_sdk_gateway_quota_summary, list_sdk_gateway_model_catalog,
};
use openmybot_contracts::error::AppError;
use openmybot_contracts::sdk_gateway_model_catalog::{
    GetSdkGatewayQuotaSummary, SdkGatewayModelCatalogPageRequest, SdkGatewayQuotaSummaryResponse,
};

fn model_entry_with_free_pool(
    id: &str,
    provider: &str,
    caps: Value,
    free_pool_eligible: Option<bool>,
    free_tier: Option<bool>,
) -> Value {
    let mut obj = model_entry(id, provider, caps);
    if let Some(flag) = free_pool_eligible {
        obj["freePoolEligible"] = json!(flag);
    }
    if let Some(tier) = free_tier {
        obj["freeTier"] = json!(tier);
    }
    obj
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17.11 and owned TLS; explicit include-ignored only"]
async fn sdk_gateway_free_pool_eligible_tri_state_does_not_bump_revision_or_break_active_run() {
    let admin = harness::admin_config("sdk_gateway_v6_free_pool");
    harness::with_temp_database(&admin, "sdkgwv6freepool", |config| async move {
        let f = SdkProviderFixture::new(config).await;

        let catalog_v1 = catalog_json(vec![
            model_entry_with_free_pool("m-free-true", "anthropic", base_caps(), Some(true), None),
            model_entry_with_free_pool("m-free-false", "openai", base_caps(), Some(false), None),
            // `freePoolEligible` absent while `freeTier: true`: MUST remain NULL (never folded to false or freeTier).
            model_entry_with_free_pool(
                "m-free-unknown",
                "anthropic",
                base_caps(),
                None,
                Some(true),
            ),
        ]);
        let catalog_v2 = catalog_json(vec![
            model_entry_with_free_pool("m-free-true", "anthropic", base_caps(), Some(false), None),
            model_entry_with_free_pool("m-free-false", "openai", base_caps(), None, None),
            model_entry_with_free_pool(
                "m-free-unknown",
                "anthropic",
                base_caps(),
                Some(true),
                None,
            ),
        ]);

        let mut plans = enroll_token_owner_plans("FP1");
        plans.extend([
            // Refresh 1
            json_plan(200, catalog_v1),
            // Refresh 2 (free_pool_eligible flips on all 3 rows)
            json_plan(200, catalog_v2.clone()),
            // Start of run accepted BEFORE Refresh 2: ensure_model_cached GET + Anthropic SSE POST
            json_plan(200, catalog_v2),
            ResponsePlan::ok(anthropic_text_only_sse("msg-fp-1", "promo flip ok")),
        ]);

        let tls = TlsFixture::new(plans).await;
        let origin = tls.endpoint();
        let accounts = f.accounts(&tls, &origin);
        let receipt = enroll_via_journal_enroll_token_owner(&f.pool, &tls, &accounts).await;
        let conn_id = receipt.id();

        let catalog = f.catalog(accounts.clone(), &origin);
        let r1 = refresh_sdk_gateway_model_catalog(
            Some(&catalog),
            &actor_auth(7),
            RefreshSdkGatewayModelCatalog {
                connection_id: conn_id.to_string(),
                expected_connection_revision: 1,
            },
        )
        .await
        .unwrap();
        assert_eq!(r1.total, 3);
        assert_eq!(r1.added, 3);
        assert_eq!(r1.changed, 0);

        // Verify persisted tri-state and list projection with explicit null serialization.
        let rows_v1 = read_catalog_rows(&f.pool, conn_id).await;
        assert_eq!(rows_v1["m-free-true"].free_pool_eligible, Some(true));
        assert_eq!(rows_v1["m-free-false"].free_pool_eligible, Some(false));
        assert_eq!(rows_v1["m-free-unknown"].free_pool_eligible, None);

        let page_v1 = list_sdk_gateway_model_catalog(
            Some(&catalog),
            &actor_auth(7),
            SdkGatewayModelCatalogPageRequest { cursor: None },
        )
        .await
        .unwrap();
        assert_eq!(page_v1.models.len(), 3);
        let page_json = serde_json::to_value(&page_v1).unwrap();
        let unknown_entry = page_json["models"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["model"] == "m-free-unknown")
            .unwrap();
        assert!(
            unknown_entry
                .as_object()
                .unwrap()
                .contains_key("freePoolEligible")
        );
        assert_eq!(unknown_entry["freePoolEligible"], Value::Null);

        // Accept a v2 run on `m-free-true` at catalog_revision = 1 BEFORE promo-free flips to false.
        let directory = f.directory(accounts.clone(), &origin);
        let thread_id =
            ThreadIdentity::new(&DeploymentId::new(DEP)).mint_from_entropy([0x41u8; 16]);
        let run_id = RunId::new("sdk-fp-flip-run");
        begin_thread_run_v2(
            &directory,
            &NoArtifactAdministration,
            &actor_auth(7),
            BeginThreadRunV2 {
                artifact_refs: Vec::new(),
                thread_id: thread_id.clone(),
                run_id: run_id.clone(),
                bot_id: BotId::new("bot"),
                anchor: ThreadRunAnchor::DirectBot,
                message: "hello".to_owned(),
                selected_skill_slugs: Vec::new(),
                model_selection: RunModelSelectionV2::new(
                    ModelSelectionIntentSource::SdkGateway,
                    conn_id.to_string(),
                    1,
                    format!("sdk_gateway:{conn_id}:m-free-true"),
                    1,
                )
                .unwrap(),
                thinking_effort: None,
            },
        )
        .await
        .unwrap();

        // Refresh 2 flips free_pool_eligible across all 3 models: MUST NOT bump catalog_revision!
        let r2 = refresh_sdk_gateway_model_catalog(
            Some(&catalog),
            &actor_auth(7),
            RefreshSdkGatewayModelCatalog {
                connection_id: conn_id.to_string(),
                expected_connection_revision: 1,
            },
        )
        .await
        .unwrap();
        assert_eq!(r2.total, 3);
        assert_eq!(r2.added, 0);
        assert_eq!(r2.changed, 0);
        assert_eq!(r2.retired, 0);

        let rows_v2 = read_catalog_rows(&f.pool, conn_id).await;
        assert_eq!(rows_v2["m-free-true"].free_pool_eligible, Some(false));
        assert_eq!(rows_v2["m-free-true"].catalog_revision, 1);
        assert_eq!(rows_v2["m-free-false"].free_pool_eligible, None);
        assert_eq!(rows_v2["m-free-false"].catalog_revision, 1);
        assert_eq!(rows_v2["m-free-unknown"].free_pool_eligible, Some(true));
        assert_eq!(rows_v2["m-free-unknown"].catalog_revision, 1);

        // Already-accepted v2 run STILL starts and streams cleanly after free_pool_eligible flipped!
        let sdk_adapter = Arc::new(f.sdk_provider(
            accounts.clone(),
            &origin,
            Duration::from_secs(30),
            Duration::from_secs(5),
        ));
        let router = ProviderRouter::new(Arc::new(NoFallback::default()), None)
            .with_sdk_gateway(sdk_adapter);
        let lease = lease_of(&run_id, &thread_id);
        let req = f.context().load(&lease).await.unwrap();
        let events = collect_events(router.start(req).await.unwrap()).await;
        assert_eq!(events.last(), Some(&ProviderEvent::Completed));

        // Redline R489 §9 / R492: `user_run_cost_budgets` still rejects `free_pool_eligible = true` model as Unpriced!
        {
            let client = f.pool.get().await.unwrap();
            client
                .execute(
                    "INSERT INTO public.user_run_cost_budgets (
                        deployment_id, tenant_id, actor_user_id, currency, max_cost_micro_units
                     ) VALUES ($1, $2, $3, 'USD', 1000000)",
                    &[&DEP, &TENANT, &ACTOR],
                )
                .await
                .unwrap();
        }
        let budget_err = begin_thread_run_v2(
            &directory,
            &NoArtifactAdministration,
            &actor_auth(7),
            BeginThreadRunV2 {
                artifact_refs: Vec::new(),
                thread_id: ThreadIdentity::new(&DeploymentId::new(DEP))
                    .mint_from_entropy([0x42u8; 16]),
                run_id: RunId::new("sdk-fp-budget-refused"),
                bot_id: BotId::new("bot"),
                anchor: ThreadRunAnchor::DirectBot,
                message: "budget check".to_owned(),
                selected_skill_slugs: Vec::new(),
                model_selection: RunModelSelectionV2::new(
                    ModelSelectionIntentSource::SdkGateway,
                    conn_id.to_string(),
                    1,
                    format!("sdk_gateway:{conn_id}:m-free-unknown"),
                    1,
                )
                .unwrap(),
                thinking_effort: None,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(
            budget_err,
            AppError::MalformedPayload {
                field: "sdk_gateway_unpriced"
            }
        );

        tls.stop().await;
        Ok(())
    })
    .await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17.11 and owned TLS; explicit include-ignored only"]
async fn sdk_gateway_quota_summary_projects_closed_two_pool_handles_401_refresh_and_error_mappings()
{
    let admin = harness::admin_config("sdk_gateway_v6_quota_summary");
    harness::with_temp_database(&admin, "sdkgwv6quota", |config| async move {
        let f = SdkProviderFixture::new(config).await;

        let full_summary_json = json!({
            "code": 0,
            "data": {
                "freeTotalEtu": 12345,
                "paidTotalEtu": 999999,
                "freeBuckets": [{
                    "bucketId": "b-free-1",
                    "modelId": "*",
                    "bucketClass": "GENERIC",
                    "tokenQuota": 20000,
                    "tokenUsed": 7655,
                    "tokenRemaining": 12345
                }],
                "paidBuckets": [{
                    "bucketId": "b-paid-1",
                    "modelId": "*",
                    "bucketClass": "COMMERCIAL",
                    "tokenQuota": 1000000,
                    "tokenUsed": 1,
                    "tokenRemaining": 999999
                }],
                "nextFreeExpiresAt": "2027-06-01T00:00:00Z",
                "nextPaidExpiresAt": "2027-07-01T00:00:00Z",
                "creditUnit": "OFFICIAL_CNY",
                "subscriptionPool": {
                    "quota": 2000000,
                    "used": 500000,
                    "remaining": 1500000,
                    "expiresAt": "2027-01-31T00:00:00Z",
                    "unit": "MICRO_CREDIT",
                    "boosterRemaining": 300000,
                    "boosterCount": 2,
                    "boosterNextExpiresAt": "2027-02-15T00:00:00Z"
                },
                "freePool": {
                    "quota": 1000000,
                    "used": 250000,
                    "remaining": 750000,
                    "expiresAt": null,
                    "unit": "MICRO_CREDIT",
                    "eligibleModels": ["m-free-1", "m-free-2"]
                },
                "windowLimits": [
                    {
                        "kind": "FIVE_HOUR",
                        "limitCredits": 500000,
                        "usedCredits": 120000,
                        "resetAt": "2026-12-25T13:00:00Z",
                        "overridable": true,
                        "fiveHourSoftContinuing": false,
                        "inflightHeldCredits": 0
                    },
                    {
                        "kind": "WEEKLY",
                        "limitCredits": 4000000,
                        "usedCredits": 800000
                    }
                ],
                "windowFiveHourContinueEnabled": true
            }
        })
        .to_string();

        let legacy_summary_json = json!({
            "code": 0,
            "data": {
                "freeTotalEtu": 0,
                "paidTotalEtu": 5000
            }
        })
        .to_string();

        let empty_lists_summary_json = json!({
            "code": 0,
            "data": {
                "freeTotalEtu": 77,
                "paidTotalEtu": 0,
                "freePool": {
                    "quota": 50000,
                    "used": 0,
                    "remaining": 50000,
                    "unit": "MICRO_CREDIT",
                    "eligibleModels": []
                },
                "windowLimits": []
            }
        })
        .to_string();

        let redirect_target = TlsFixture::new(vec![]).await;
        let mut redirect_plan = ResponsePlan::ok("{}".to_owned());
        redirect_plan.status = 302;
        redirect_plan.location = Some(format!("{}/redirected", redirect_target.endpoint()));

        let mut plans = enroll_token_owner_plans("QS1");
        plans.extend([
            // 1) Full two-pool summary
            json_plan(200, full_summary_json),
            // 2) Legacy gateway (all optional fields absent)
            json_plan(200, legacy_summary_json),
            // 3) First 401 -> force_refresh -> retry GET succeeds with empty-list summary
            json_plan(401, json!({"code": 401, "message": "expired"}).to_string()),
        ]);
        plans.extend(refresh_rotation_plans("QS2"));
        plans.push(json_plan(200, empty_lists_summary_json));
        // 4) Upstream 302 redirect while connection stays ready -> zero redirect follow + 502 VendorFailure
        plans.push(redirect_plan);
        // 5) Upstream 500 while connection stays ready -> 502 VendorFailure
        plans.push(json_plan(
            500,
            json!({"code": 500, "message": "upstream down"}).to_string(),
        ));
        // 6) First 401 whose token refresh fails -> connection stops in rotation_pending -> 409 Conflict
        plans.extend([
            json_plan(
                401,
                json!({"code": 401, "message": "expired again"}).to_string(),
            ),
            json_plan(200, metadata_json()),
            json_plan(400, json!({"error": "invalid_grant"}).to_string()),
        ]);

        let tls = TlsFixture::new(plans).await;
        let origin = tls.endpoint();
        let accounts = f.accounts(&tls, &origin);
        let receipt = enroll_via_journal_enroll_token_owner(&f.pool, &tls, &accounts).await;
        let conn_id = receipt.id();
        let catalog = f.catalog(accounts.clone(), &origin);

        // 1) Full closed two-pool projection
        let full = get_sdk_gateway_quota_summary(
            Some(&catalog),
            &actor_auth(7),
            GetSdkGatewayQuotaSummary {
                connection_id: conn_id.to_string(),
            },
        )
        .await
        .unwrap();
        assert_eq!(full.schema_version, 1);
        assert_eq!(full.connection_id, conn_id.to_string());
        assert_eq!(full.free_total_etu, 12345);
        assert_eq!(full.credit_unit.as_deref(), Some("OFFICIAL_CNY"));
        let sub = full.subscription_pool.as_ref().unwrap();
        assert_eq!(sub.quota, 2_000_000);
        assert_eq!(sub.booster_remaining, Some(300_000));
        assert_eq!(sub.booster_count, Some(2));
        let fp = full.free_pool.as_ref().unwrap();
        assert_eq!(fp.eligible_models, vec!["m-free-1", "m-free-2"]);
        assert_eq!(fp.expires_at, None);
        let windows = full.window_limits.as_ref().unwrap();
        assert_eq!(windows.len(), 2);
        assert_eq!(windows[0].inflight_held_credits, Some(0));
        assert_eq!(windows[0].five_hour_soft_continuing, Some(false));
        assert_eq!(windows[1].inflight_held_credits, None);
        assert_eq!(windows[1].five_hour_soft_continuing, None);
        // Excluded upstream fields MUST NOT appear in serialized JSON, and round-trip succeeds.
        let full_val = serde_json::to_value(&full).unwrap();
        for excluded in [
            "paidTotalEtu",
            "freeBuckets",
            "paidBuckets",
            "nextFreeExpiresAt",
            "nextPaidExpiresAt",
        ] {
            assert!(full_val.get(excluded).is_none(), "must exclude {excluded}");
        }
        assert_eq!(
            serde_json::from_value::<SdkGatewayQuotaSummaryResponse>(full_val).unwrap(),
            full
        );

        // 2) Legacy gateway: absent optional fields stay None (explicit JSON null)
        let legacy = get_sdk_gateway_quota_summary(
            Some(&catalog),
            &actor_auth(7),
            GetSdkGatewayQuotaSummary {
                connection_id: conn_id.to_string(),
            },
        )
        .await
        .unwrap();
        assert_eq!(legacy.free_total_etu, 0);
        assert_eq!(legacy.credit_unit, None);
        assert_eq!(legacy.subscription_pool, None);
        assert_eq!(legacy.free_pool, None);
        assert_eq!(legacy.window_limits, None);
        assert_eq!(legacy.window_five_hour_continue_enabled, None);
        let legacy_val = serde_json::to_value(&legacy).unwrap();
        assert_eq!(legacy_val["freePool"], Value::Null);
        assert_eq!(legacy_val["windowLimits"], Value::Null);
        assert_eq!(
            serde_json::from_value::<SdkGatewayQuotaSummaryResponse>(legacy_val).unwrap(),
            legacy
        );

        // 3) First 401 -> force_refresh -> retry GET succeeds; empty lists preserved distinctly from None!
        let retried = get_sdk_gateway_quota_summary(
            Some(&catalog),
            &actor_auth(7),
            GetSdkGatewayQuotaSummary {
                connection_id: conn_id.to_string(),
            },
        )
        .await
        .unwrap();
        assert_eq!(retried.free_total_etu, 77);
        assert_eq!(
            retried.free_pool.as_ref().unwrap().eligible_models,
            Vec::<String>::new()
        );
        assert_eq!(retried.window_limits, Some(Vec::new()));
        let auth_headers: Vec<String> = tls
            .captures
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.path == "/api/v4/entitlements/quota-summary")
            .map(|c| c.headers.get("authorization").cloned().unwrap_or_default())
            .collect();
        assert_eq!(auth_headers.len(), 4);
        assert_eq!(auth_headers[2], "Bearer QA_SDK_ACCESS_QS1");
        assert_eq!(auth_headers[3], "Bearer QA_SDK_ROTATED_ACCESS_QS2");

        // 3b) Cross-actor unauthorized access on ready connection -> 404 NotVisible with ZERO outbound TLS!
        // `bob` is seeded with auth_generation = 3 in support.rs, so AuthGeneration::new(3) passes
        // `verify_current_actor` and exercises the cross-actor `owner_user_id != actor` check.
        let other_actor = recovery_admission::outside_domain(
            AuthContextBuilder::from_verified_session(
                DeploymentId::new(DEP),
                TenantId::new(TENANT),
                ActorId::new("bob"),
                AuthGeneration::new(3),
                false,
            )
            .with_roles([Role::User])
            .build(),
        );
        let tls_before_bob = tls.count();
        let err_cross_actor = get_sdk_gateway_quota_summary(
            Some(&catalog),
            &other_actor,
            GetSdkGatewayQuotaSummary {
                connection_id: conn_id.to_string(),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err_cross_actor, AppError::NotVisible);
        assert_eq!(tls.count(), tls_before_bob);

        // 4) Upstream 302 redirect while connection stays ready -> zero redirect follow + 502 vendor_failure
        let err_redirect = get_sdk_gateway_quota_summary(
            Some(&catalog),
            &actor_auth(7),
            GetSdkGatewayQuotaSummary {
                connection_id: conn_id.to_string(),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(
            err_redirect,
            AppError::VendorFailure {
                vendor: "sdk_gateway"
            }
        );
        assert_eq!(redirect_target.count(), 0);

        // 5) Upstream 500 while connection stays ready -> 502 vendor_failure (sdk_gateway)
        let err_500 = get_sdk_gateway_quota_summary(
            Some(&catalog),
            &actor_auth(7),
            GetSdkGatewayQuotaSummary {
                connection_id: conn_id.to_string(),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(
            err_500,
            AppError::VendorFailure {
                vendor: "sdk_gateway"
            }
        );

        // 6) 401 with failed refresh leaves connection in `rotation_pending` -> 409 request_conflict
        let err_refresh_fail = get_sdk_gateway_quota_summary(
            Some(&catalog),
            &actor_auth(7),
            GetSdkGatewayQuotaSummary {
                connection_id: conn_id.to_string(),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(
            err_refresh_fail,
            AppError::RequestConflict {
                resource: "sdk_gateway_connection"
            }
        );
        let state_after: String = f
            .pool
            .get()
            .await
            .unwrap()
            .query_one(
                "SELECT state FROM public.sdk_gateway_connections WHERE id = $1",
                &[&conn_id],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(state_after, "rotation_pending");

        // 7) Inoperable connection (`rotation_pending`) returns 404 NotVisible with ZERO outbound TLS traffic!
        let tls_before_inoperable = tls.count();
        let err_inoperable = get_sdk_gateway_quota_summary(
            Some(&catalog),
            &actor_auth(7),
            GetSdkGatewayQuotaSummary {
                connection_id: conn_id.to_string(),
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err_inoperable, AppError::NotVisible);
        assert_eq!(tls.count(), tls_before_inoperable);

        redirect_target.stop().await;
        tls.stop().await;
        Ok(())
    })
    .await;
}
