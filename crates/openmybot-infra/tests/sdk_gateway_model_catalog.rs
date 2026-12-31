//! Real PostgreSQL 17.11 + Vault + owned TLS acceptance for SDK Gateway model catalog refresh and listing (`spec revision R489`).
#![cfg(feature = "server-runtime")]
#![allow(dead_code)]

#[path = "harness/mod.rs"]
mod harness;

use acosmi::TokenSet;
use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use openmybot_application::sdk_gateway_model_catalog::{
    SdkGatewayModelCatalog, SdkGatewayModelCatalogError, list_sdk_gateway_model_catalog,
    refresh_sdk_gateway_model_catalog,
};
use openmybot_contracts::auth::{AuthContext, AuthContextBuilder, AuthGeneration, Role};
use openmybot_contracts::error::AppError;
use openmybot_contracts::ids::{ActorId, DeploymentId, TenantId};
use openmybot_contracts::model_connections::ModelConnectionSource;
use openmybot_contracts::sdk_gateway_model_catalog::{
    RefreshSdkGatewayModelCatalog, SDK_GATEWAY_MODEL_CATALOG_PAGE_SIZE,
    SdkGatewayModelCatalogPageRequest, SdkGatewayModelProtocol, decode_sdk_gateway_catalog_cursor,
    valid_sdk_gateway_catalog_cursor,
};
use openmybot_domain::vault::{KeyVersion, SecretBytes, WrappingKey};
use openmybot_infra::db::{
    fresh,
    pool::{self, DatabaseConfig},
    tables::sdk_gateway_model_catalogs,
};
use openmybot_infra::gateway_authority::{GatewayConnectionReceipt, PostgresGatewayAccounts};
use openmybot_infra::gateway_transport::{GatewayAttempt, GatewayHttpOutcomes};
use openmybot_infra::net::safe_http::{
    CidrAllowlist, DnsResolver, DnsUnavailable, EgressPolicy, SafeDialer,
};
use openmybot_infra::recovery_control::RecoveryReadGate;
use openmybot_infra::sdk_gateway_model_catalog::PostgresSdkGatewayModelCatalog;
use openmybot_infra::vault::CredentialRecordVault;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

include!("gateway_sdk_transport/tls.rs");

const DEP: &str = "sdk-catalog-dep";
const TENANT: &str = "sdk-catalog-tenant";
const CLIENT_ID: &str = "wrok-owned-catalog-client";

#[derive(Default)]
struct Outcomes(Mutex<Vec<GatewayAttempt>>);

impl GatewayHttpOutcomes for Outcomes {
    fn started(&self, attempt: GatewayAttempt) {
        self.0.lock().unwrap().push(attempt);
    }
}

fn auth(actor: &str, generation: u64) -> AuthContext {
    AuthContextBuilder::from_verified_session(
        DeploymentId::new(DEP),
        TenantId::new(TENANT),
        ActorId::new(actor),
        AuthGeneration::new(generation),
        false,
    )
    .with_roles([Role::User])
    .build()
}

fn json_plan_status(status: u16, body: String) -> ResponsePlan {
    let mut plan = ResponsePlan::ok(body);
    plan.status = status;
    plan.content_type = "application/json";
    plan
}

fn metadata_body() -> String {
    json!({
        "issuer": "OWNED_ORIGIN",
        "authorization_endpoint": "OWNED_ORIGIN/oauth/desktop/authorize",
        "token_endpoint": "OWNED_ORIGIN/oauth/desktop/token",
        "registration_endpoint": "OWNED_ORIGIN/oauth/desktop/register",
        "revocation_endpoint": "OWNED_ORIGIN/oauth/desktop/revoke",
        "scopes_supported": ["ai", "account"],
        "response_types_supported": ["code"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "crabcode_auth_contract_version": 2,
        "gateway_error_contract_version": 1
    })
    .to_string()
}

fn profile_body(account_id: &str) -> String {
    json!({
        "id": account_id,
        "uuid": account_id,
        "account": {"uuid": account_id, "email": "must-not-persist@example.test"},
        "organization": {"uuid": "owned-org"},
        "name": "Owned Catalog User"
    })
    .to_string()
}

fn tokens(origin: &str, tag: &str) -> TokenSet {
    TokenSet {
        access_token: format!("QA_CATALOG_ACCESS_{tag}"),
        refresh_token: format!("QA_CATALOG_REFRESH_{tag}"),
        expires_at: "2099-01-01T00:00:00Z".to_owned(),
        scope: "ai account".to_owned(),
        client_id: CLIENT_ID.to_owned(),
        server_url: origin.to_owned(),
    }
}

fn base_caps() -> Value {
    json!({
        "supports_thinking": false,
        "supports_adaptive_thinking": false,
        "supports_isp": false,
        "supports_web_search": false,
        "supports_tool_search": false,
        "supports_structured_output": false,
        "supports_effort": false,
        "supports_max_effort": false,
        "supports_fast_mode": false,
        "supports_auto_mode": false,
        "supports_1m_context": false,
        "supports_prompt_cache": false,
        "supports_cache_editing": false,
        "supports_token_efficient": false,
        "supports_redact_thinking": false,
        "max_input_tokens": 2048,
        "max_output_tokens": 256
    })
}

fn model_json(
    id: &str,
    name: &str,
    provider: &str,
    is_enabled: bool,
    chat_supported: Option<bool>,
    modalities: Option<Value>,
    caps: Value,
) -> Value {
    let mut obj = json!({
        "id": id,
        "name": name,
        "provider": provider,
        "modelId": format!("upstream-{id}"),
        "maxTokens": 4096,
        "isEnabled": is_enabled,
        "capabilities": caps
    });
    if let Some(supported) = chat_supported {
        obj["chatRuntimeSupported"] = json!(supported);
    }
    if let Some(mods) = modalities {
        obj["inputModalities"] = mods;
    }
    obj
}

async fn enroll_ready(
    accounts: &PostgresGatewayAccounts,
    actor: &str,
    generation: u64,
    origin: &str,
    tag: &str,
) -> GatewayConnectionReceipt {
    let intent = accounts
        .prepare_enrollment(auth(actor, generation), "Owned SDK Account", CLIENT_ID)
        .unwrap();
    accounts
        .enroll(
            &intent,
            &tokens(origin, tag),
            CancellationToken::new(),
            Arc::new(Outcomes::default()),
        )
        .await
        .unwrap()
}

async fn read_catalog_rows(
    pool: &pool::DatabasePool,
    conn_id: Uuid,
) -> BTreeMap<String, sdk_gateway_model_catalogs::Row> {
    let client = pool.get().await.unwrap();
    let rows = client
        .query(
            "SELECT * FROM public.sdk_gateway_model_catalogs WHERE connection_id = $1 ORDER BY model_id COLLATE \"C\" ASC",
            &[&conn_id],
        )
        .await
        .unwrap();
    rows.iter()
        .map(|row| {
            let parsed = sdk_gateway_model_catalogs::Row::try_from(row).unwrap();
            (parsed.model.clone(), parsed)
        })
        .collect()
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17.11 and owned TLS; explicit include-ignored only"]
async fn sdk_gateway_model_catalog_refresh_revisions_errors_concurrency_and_pagination() {
    let admin = harness::admin_config("sdk_gateway_model_catalog");
    harness::with_temp_database(
        &admin,
        "sdkgatewaymodelcatalog",
        |config: DatabaseConfig| async move {
            let pool = pool::connect(&config.with_max_pool_size(12)).await.unwrap();
            let mut client = pool.get().await.unwrap();
            fresh::apply(&mut client).await.unwrap();
            client
                .batch_execute(
                    "INSERT INTO public.users(id,email,auth_generation) VALUES
                       ('alice','alice@example.test',7),
                       ('bob','bob@example.test',3);
                     INSERT INTO public.user_roles(user_id,role) VALUES
                       ('alice','user'),
                       ('bob','user');",
                )
                .await
                .unwrap();
            drop(client);

            // Build deterministic response sequence for TLS server:
            // Enrollment 1 (alice): 2 requests (metadata + profile)
            // Enrollment 2 (bob):   2 requests (metadata + profile)
            // Refresh 1: initial refresh (3 valid + 7 rejected)
            // Refresh 2: rename + non-beta capability changes (0 revision bumps!)
            // Refresh 3: protocol change on m-alpha, image_input change on m-beta, request_betas change on m-gamma, retire m-delta (first add m-delta in Refresh 1 -> make Refresh 1 have 4 valid!)
            // Refresh 4: re-omit m-delta (already retired -> no further bump) + re-list m-delta in Refresh 5 with simultaneous image_input change (+1 only once!)
            // Refresh 6: > 1000 items -> 502 VendorFailure, inventory unchanged
            // Refresh 7: duplicate id -> 502 VendorFailure, inventory unchanged
            // Refresh 8: malformed JSON -> 502 VendorFailure, inventory unchanged
            // Refresh 9: gateway 503 -> 502 VendorFailure, inventory unchanged
            // Refresh 10: held on header_gate while concurrent connection write commits without blocking -> 409 Conflict, inventory unchanged
            // Refresh 11 (bob): 2 items for bob (isolation test)
            // Refresh 12 (alice, after revision=2): 105 items for pagination + enabled two-condition checks
            // Enrollment 3 (alice second connection for 401 -> failed token refresh -> rotation_pending 409): 2 enroll + 1 401 catalog + 1 metadata + 1 400 token

            let mut caps_prompt_cache = base_caps();
            caps_prompt_cache["supports_prompt_cache"] = json!(true);

            let mut caps_prompt_cache_plus_ignored = caps_prompt_cache.clone();
            caps_prompt_cache_plus_ignored["supports_thinking"] = json!(true);
            caps_prompt_cache_plus_ignored["supports_structured_output"] = json!(true);
            caps_prompt_cache_plus_ignored["supports_effort"] = json!(true);
            caps_prompt_cache_plus_ignored["supports_fast_mode"] = json!(true);
            caps_prompt_cache_plus_ignored["max_input_tokens"] = json!(200_000);
            caps_prompt_cache_plus_ignored["max_output_tokens"] = json!(16_384);

            let mut caps_isp_and_cache = caps_prompt_cache.clone();
            caps_isp_and_cache["supports_isp"] = json!(true);

            let refresh_1_body = json!({
                "code": 0,
                "data": [
                    // 4 valid items:
                    // m-alpha: OpenAI wire (even with supports_prompt_cache=true, request_betas MUST be "")
                    model_json("m-alpha", "  Alpha v1  ", "openai", true, Some(true), Some(json!(["text", "image"])), caps_prompt_cache.clone()),
                    // m-beta: Anthropic wire, inputModalities omitted -> NULL, base caps -> ""
                    model_json("m-beta", "Beta v1", "anthropic", true, None, None, base_caps()),
                    // m-gamma: Anthropic wire, text-only -> Some(false), prompt_cache -> "prompt-caching-scope-2026-01-05"
                    model_json("m-gamma", "Gamma v1", "anthropic", true, Some(true), Some(json!(["text"])), caps_prompt_cache.clone()),
                    // m-delta: OpenAI wire, to be retired and re-listed
                    model_json("m-delta", "Delta v1", "openai", true, None, Some(json!(["text"])), base_caps()),
                    // 7 rejected items:
                    model_json("rej-disabled", "Disabled", "openai", false, Some(true), None, base_caps()),
                    model_json("rej-no-chat", "No Chat", "openai", true, Some(false), None, base_caps()),
                    model_json(" rej-space ", "Leading Trailing Space ID", "openai", true, None, None, base_caps()),
                    model_json("rej\u{0007}ctrl", "Control ID", "openai", true, None, None, base_caps()),
                    model_json(&"x".repeat(464), "Too Long ID", "openai", true, None, None, base_caps()),
                    model_json("rej-blank-name", "   ", "openai", true, None, None, base_caps()),
                    model_json("rej-long-name", &"N".repeat(201), "openai", true, None, None, base_caps()),
                ]
            })
            .to_string();

            // Refresh 2: rename m-alpha & m-gamma, and flip non-default-request capabilities on m-gamma -> 0 revision bumps!
            let refresh_2_body = json!({
                "code": 0,
                "data": [
                    model_json("m-alpha", "Alpha Renamed", "openai", true, Some(true), Some(json!(["text", "image"])), caps_prompt_cache.clone()),
                    model_json("m-beta", "Beta v1", "anthropic", true, None, None, base_caps()),
                    model_json("m-gamma", "Gamma Renamed", "anthropic", true, Some(true), Some(json!(["text"])), caps_prompt_cache_plus_ignored),
                    model_json("m-delta", "Delta v1", "openai", true, None, Some(json!(["text"])), base_caps()),
                ]
            })
            .to_string();

            // Refresh 3:
            // - m-alpha: protocol openai -> anthropic (also acquires prompt_cache beta) => rev 1 -> 2
            // - m-beta: image_input None -> Some(true) => rev 1 -> 2
            // - m-gamma: request_betas adds ISP => rev 1 -> 2
            // - m-delta: omitted => retired=true, rev 1 -> 2
            let refresh_3_body = json!({
                "code": 0,
                "data": [
                    model_json("m-alpha", "Alpha Renamed", "anthropic", true, Some(true), Some(json!(["text", "image"])), caps_prompt_cache.clone()),
                    model_json("m-beta", "Beta v1", "anthropic", true, None, Some(json!(["text", "image"])), base_caps()),
                    model_json("m-gamma", "Gamma Renamed", "anthropic", true, Some(true), Some(json!(["text"])), caps_isp_and_cache.clone()),
                ]
            })
            .to_string();

            // Refresh 4: m-delta remains omitted (already retired -> untouched, retired count = 0); m-beta image_input Some(true) -> None (rev 2 -> 3)
            let refresh_4_body = json!({
                "code": 0,
                "data": [
                    model_json("m-alpha", "Alpha Renamed", "anthropic", true, Some(true), Some(json!(["text", "image"])), caps_prompt_cache.clone()),
                    model_json("m-beta", "Beta v1", "anthropic", true, None, None, base_caps()),
                    model_json("m-gamma", "Gamma Renamed", "anthropic", true, Some(true), Some(json!(["text"])), caps_isp_and_cache.clone()),
                ]
            })
            .to_string();

            // Refresh 5: m-delta re-listed WITH simultaneous image_input change (Some(false) -> Some(true)) => retired=false, rev 2 -> 3 (incremented ONLY ONCE!)
            let refresh_5_body = json!({
                "code": 0,
                "data": [
                    model_json("m-alpha", "Alpha Renamed", "anthropic", true, Some(true), Some(json!(["text", "image"])), caps_prompt_cache.clone()),
                    model_json("m-beta", "Beta v1", "anthropic", true, None, None, base_caps()),
                    model_json("m-gamma", "Gamma Renamed", "anthropic", true, Some(true), Some(json!(["text"])), caps_isp_and_cache.clone()),
                    model_json("m-delta", "Delta Relisted", "openai", true, None, Some(json!(["text", "image"])), base_caps()),
                ]
            })
            .to_string();

            // Refresh 6: 1001 items -> 502 VendorFailure
            let over_1000_items: Vec<Value> = (0..1001)
                .map(|i| model_json(&format!("bulk-{i:04}"), "Bulk", "openai", true, None, None, base_caps()))
                .collect();
            let refresh_6_over_1000 = json!({"code": 0, "data": over_1000_items}).to_string();

            // Refresh 7: duplicate raw id (one enabled, one disabled -> still 502!)
            let refresh_7_dup = json!({
                "code": 0,
                "data": [
                    model_json("dup-id", "First", "openai", true, None, None, base_caps()),
                    model_json("dup-id", "Second Disabled", "openai", false, None, None, base_caps()),
                ]
            })
            .to_string();

            // Refresh 8: decode failure
            let refresh_8_bad_json = "{not-valid-json".to_owned();

            // Refresh 10: body-gated response to prove zero PG lock held while streaming/downloading catalog body
            let body_gate = Arc::new(Semaphore::new(0));
            let mut gated_plan = json_plan_status(200, refresh_5_body.clone());
            gated_plan.body_gate = Some(body_gate.clone());

            // Refresh 11 (bob): 2 items
            let bob_body = json!({
                "code": 0,
                "data": [
                    model_json("bob-1", "Bob One", "openai", true, None, None, base_caps()),
                    model_json("bob-2", "Bob Two", "anthropic", true, None, None, base_caps()),
                ]
            })
            .to_string();

            // Refresh 12 (alice, rev=2): 105 items (retiring m-alpha, m-beta, m-gamma, m-delta -> total 109 rows in DB: 105 active + 4 retired!)
            let page_items: Vec<Value> = (0..105)
                .map(|i| {
                    model_json(
                        &format!("p-{i:03}"),
                        &format!("Paged Model {i:03}"),
                        if i % 2 == 0 { "openai" } else { "anthropic" },
                        true,
                        None,
                        if i % 3 == 0 {
                            None
                        } else if i % 3 == 1 {
                            Some(json!(["text", "image"]))
                        } else {
                            Some(json!(["text"]))
                        },
                        base_caps(),
                    )
                })
                .collect();
            let refresh_12_paged = json!({"code": 0, "data": page_items}).to_string();

            let tls = TlsFixture::new(vec![
                // Enroll 1 (alice)
                json_plan_status(200, metadata_body()),
                json_plan_status(200, profile_body("alice-sdk-acct")),
                // Enroll 2 (bob)
                json_plan_status(200, metadata_body()),
                json_plan_status(200, profile_body("bob-sdk-acct")),
                // Refreshes 1..=5
                json_plan_status(200, refresh_1_body),
                json_plan_status(200, refresh_2_body),
                json_plan_status(200, refresh_3_body),
                json_plan_status(200, refresh_4_body),
                json_plan_status(200, refresh_5_body),
                // Refreshes 6..=9 (502 VendorFailure cases)
                json_plan_status(200, refresh_6_over_1000),
                json_plan_status(200, refresh_7_dup),
                json_plan_status(200, refresh_8_bad_json),
                json_plan_status(503, json!({"error": "upstream_down"}).to_string()),
                // Refresh 10 (concurrency lockless proof)
                gated_plan,
                // Refresh 11 (bob)
                json_plan_status(200, bob_body),
                // Refresh 12 (alice pagination at rev=2)
                json_plan_status(200, refresh_12_paged),
                // Enroll 3 (alice second connection for 401 -> failed refresh -> rotation_pending 409)
                json_plan_status(200, metadata_body()),
                json_plan_status(200, profile_body("alice-rot-acct")),
                json_plan_status(401, json!({"error": "token_expired"}).to_string()),
                json_plan_status(200, metadata_body()),
                json_plan_status(400, json!({"error": "invalid_grant"}).to_string()),
            ])
            .await;
            let origin = tls.endpoint();

            let vault = CredentialRecordVault::single_key(
                TenantId::new(TENANT),
                KeyVersion::new(1),
                WrappingKey::from_bytes(vec![0x55; 32]).unwrap(),
            );
            let gate = RecoveryReadGate::outside_recovery_domain(
                &pool,
                &DeploymentId::new(DEP),
                &TenantId::new(TENANT),
            );
            let accounts = Arc::new(
                PostgresGatewayAccounts::new(
                    pool.clone(),
                    vault,
                    DeploymentId::new(DEP),
                    TenantId::new(TENANT),
                    SecretBytes::new(vec![0x56; 32]),
                    tls.dialer_with(false, true),
                    &origin,
                    gate.clone(),
                )
                .unwrap(),
            );
            let catalog = PostgresSdkGatewayModelCatalog::new(
                pool.clone(),
                DeploymentId::new(DEP),
                TenantId::new(TENANT),
                accounts.clone(),
                &origin,
                gate.clone(),
            )
            .unwrap();

            let alice_receipt = enroll_ready(&accounts, "alice", 7, &origin, "ALICE1").await;
            let alice_conn = alice_receipt.id();
            let alice_conn_str = alice_conn.to_string();

            let bob_receipt = enroll_ready(&accounts, "bob", 3, &origin, "BOB1").await;
            let bob_conn = bob_receipt.id();
            let bob_conn_str = bob_conn.to_string();

            // --- 1. Initial refresh ---
            let r1 = refresh_sdk_gateway_model_catalog(
                Some(&catalog),
                &auth("alice", 7),
                RefreshSdkGatewayModelCatalog {
                    connection_id: alice_conn_str.clone(),
                    expected_connection_revision: 1,
                },
            )
            .await
            .unwrap();
            assert_eq!(r1.connection_id, alice_conn_str);
            assert_eq!(r1.connection_revision, 1);
            assert_eq!(r1.total, 4);
            assert_eq!(r1.added, 4);
            assert_eq!(r1.changed, 0);
            assert_eq!(r1.retired, 0);
            assert_eq!(r1.rejected, 7);

            let rows1 = read_catalog_rows(&pool, alice_conn).await;
            assert_eq!(rows1.len(), 4);
            assert_eq!(rows1["m-alpha"].name, "Alpha v1");
            assert_eq!(rows1["m-alpha"].protocol, "openai_chat_completions");
            assert_eq!(rows1["m-alpha"].image_input, Some(true));
            assert_eq!(rows1["m-alpha"].request_betas, "");
            assert_eq!(rows1["m-alpha"].catalog_revision, 1);

            assert_eq!(rows1["m-beta"].protocol, "anthropic_messages");
            assert_eq!(rows1["m-beta"].image_input, None);
            assert_eq!(rows1["m-beta"].request_betas, "");
            assert_eq!(rows1["m-beta"].catalog_revision, 1);

            let expected_cache_betas = acosmi::build_betas(
                &serde_json::from_value(caps_prompt_cache.clone()).unwrap(),
                &acosmi::ChatRequest::default(),
            )
            .join(",");
            assert_eq!(expected_cache_betas, "prompt-caching-scope-2026-01-05");
            assert_eq!(rows1["m-gamma"].image_input, Some(false));
            assert_eq!(rows1["m-gamma"].request_betas, expected_cache_betas);
            assert_eq!(rows1["m-gamma"].catalog_revision, 1);

            // --- 2. Rename & non-request_betas capability changes do NOT bump catalog_revision ---
            tokio::time::sleep(Duration::from_millis(5)).await;
            let r2 = catalog
                .refresh(
                    &auth("alice", 7),
                    &RefreshSdkGatewayModelCatalog {
                        connection_id: alice_conn_str.clone(),
                        expected_connection_revision: 1,
                    },
                )
                .await
                .unwrap();
            assert_eq!((r2.total, r2.added, r2.changed, r2.retired, r2.rejected), (4, 0, 0, 0, 0));
            let rows2 = read_catalog_rows(&pool, alice_conn).await;
            assert_eq!(rows2["m-alpha"].name, "Alpha Renamed");
            assert_eq!(rows2["m-alpha"].catalog_revision, 1);
            assert_eq!(rows2["m-gamma"].name, "Gamma Renamed");
            assert_eq!(rows2["m-gamma"].catalog_revision, 1);
            assert!(rows2["m-gamma"].refreshed_at > rows1["m-gamma"].refreshed_at);

            // --- 3. Protocol, image_input, request_betas changes & retirement each bump revision +1 ---
            tokio::time::sleep(Duration::from_millis(5)).await;
            let r3 = catalog
                .refresh(
                    &auth("alice", 7),
                    &RefreshSdkGatewayModelCatalog {
                        connection_id: alice_conn_str.clone(),
                        expected_connection_revision: 1,
                    },
                )
                .await
                .unwrap();
            assert_eq!((r3.total, r3.added, r3.changed, r3.retired, r3.rejected), (3, 0, 3, 1, 0));
            let rows3 = read_catalog_rows(&pool, alice_conn).await;
            assert_eq!(rows3["m-alpha"].protocol, "anthropic_messages");
            assert_eq!(rows3["m-alpha"].request_betas, expected_cache_betas);
            assert_eq!(rows3["m-alpha"].catalog_revision, 2);
            assert_eq!(rows3["m-beta"].image_input, Some(true));
            assert_eq!(rows3["m-beta"].catalog_revision, 2);
            let expected_isp_cache_betas = acosmi::build_betas(
                &serde_json::from_value(caps_isp_and_cache).unwrap(),
                &acosmi::ChatRequest::default(),
            )
            .join(",");
            assert_eq!(rows3["m-gamma"].request_betas, expected_isp_cache_betas);
            assert_eq!(rows3["m-gamma"].catalog_revision, 2);
            assert!(rows3["m-delta"].retired);
            assert_eq!(rows3["m-delta"].catalog_revision, 2);
            assert_eq!(
                rows3["m-delta"].refreshed_at, rows2["m-delta"].refreshed_at,
                "retired row refreshed_at must not advance"
            );

            // --- 4. Already-retired row stays untouched; image_input Some(true) -> None bumps revision +1 ---
            let r4 = catalog
                .refresh(
                    &auth("alice", 7),
                    &RefreshSdkGatewayModelCatalog {
                        connection_id: alice_conn_str.clone(),
                        expected_connection_revision: 1,
                    },
                )
                .await
                .unwrap();
            assert_eq!((r4.total, r4.added, r4.changed, r4.retired, r4.rejected), (3, 0, 1, 0, 0));
            let rows4 = read_catalog_rows(&pool, alice_conn).await;
            assert_eq!(rows4["m-beta"].image_input, None);
            assert_eq!(rows4["m-beta"].catalog_revision, 3);
            assert_eq!(rows4["m-delta"].catalog_revision, 2);

            // --- 5. Re-listing retired row + simultaneous image_input change bumps revision +1 ONLY ONCE ---
            tokio::time::sleep(Duration::from_millis(5)).await;
            let r5 = catalog
                .refresh(
                    &auth("alice", 7),
                    &RefreshSdkGatewayModelCatalog {
                        connection_id: alice_conn_str.clone(),
                        expected_connection_revision: 1,
                    },
                )
                .await
                .unwrap();
            assert_eq!((r5.total, r5.added, r5.changed, r5.retired, r5.rejected), (4, 0, 1, 0, 0));
            let rows5 = read_catalog_rows(&pool, alice_conn).await;
            assert!(!rows5["m-delta"].retired);
            assert_eq!(rows5["m-delta"].image_input, Some(true));
            assert_eq!(rows5["m-delta"].catalog_revision, 3);
            assert!(rows5["m-delta"].refreshed_at > rows4["m-delta"].refreshed_at);

            // --- 6..9. >1000 items, duplicate id, JSON decode error, gateway 5xx -> 502 vendor_failure (sdk_gateway), inventory unchanged ---
            for label in ["over_1000", "duplicate_id", "bad_json", "gateway_503"] {
                let err = refresh_sdk_gateway_model_catalog(
                    Some(&catalog),
                    &auth("alice", 7),
                    RefreshSdkGatewayModelCatalog {
                        connection_id: alice_conn_str.clone(),
                        expected_connection_revision: 1,
                    },
                )
                .await
                .unwrap_err();
                assert_eq!(
                    err,
                    AppError::VendorFailure {
                        vendor: "sdk_gateway"
                    },
                    "{label}"
                );
                assert_eq!(err.http_status(), 502, "{label}");
                let after = read_catalog_rows(&pool, alice_conn).await;
                assert_eq!(after, rows5, "inventory changed on failed refresh {label}");
            }

            // --- 10. Lockless refresh: concurrent write on connection row does NOT block while GET is in-flight, and Phase (c) returns 409 ---
            let tls_before_gated = tls.count();
            let refresh_input = RefreshSdkGatewayModelCatalog {
                connection_id: alice_conn_str.clone(),
                expected_connection_revision: 1,
            };
            let alice_auth = auth("alice", 7);
            let mut in_flight_refresh = Box::pin(catalog.refresh(&alice_auth, &refresh_input));
            tokio::select! {
                res = &mut in_flight_refresh => panic!("refresh finished before TLS body gate: {res:?}"),
                () = tls.wait_count(tls_before_gated + 1) => {}
            }
            // Drive `in_flight_refresh` past header receipt + `permit.release_after_headers()` so it parks on `body_gate`.
            tokio::select! {
                res = &mut in_flight_refresh => panic!("refresh finished while body_gate closed: {res:?}"),
                () = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
            // While refresh is parked downloading the catalog body, modify the connection row with a tight 500ms lock_timeout!
            {
                let mut writer = pool.get().await.unwrap();
                let tx = writer.transaction().await.unwrap();
                tx.batch_execute("SET LOCAL lock_timeout = '500ms'")
                    .await
                    .unwrap();
                let updated = tx
                    .execute(
                        "UPDATE public.sdk_gateway_connections SET name = 'Updated While Refreshing', revision = 2 WHERE id = $1",
                        &[&alice_conn],
                    )
                    .await
                    .unwrap();
                assert_eq!(updated, 1);
                tx.commit().await.unwrap();
            }
            body_gate.add_permits(1);
            assert_eq!(
                in_flight_refresh.await,
                Err(SdkGatewayModelCatalogError::Conflict)
            );
            assert_eq!(read_catalog_rows(&pool, alice_conn).await, rows5);

            // --- 11. Pre-flight revision mismatch (409) & inoperable connection cases (404, including ready with lagging auth_generation) ---
            assert_eq!(
                catalog
                    .refresh(
                        &auth("alice", 7),
                        &RefreshSdkGatewayModelCatalog {
                            connection_id: alice_conn_str.clone(),
                            expected_connection_revision: 1,
                        },
                    )
                    .await,
                Err(SdkGatewayModelCatalogError::Conflict)
            );
            assert_eq!(
                catalog
                    .refresh(
                        &auth("alice", 7),
                        &RefreshSdkGatewayModelCatalog {
                            connection_id: Uuid::now_v7().to_string(),
                            expected_connection_revision: 1,
                        },
                    )
                    .await,
                Err(SdkGatewayModelCatalogError::NotVisible)
            );
            // Foreign owner: alice cannot refresh bob's connection
            assert_eq!(
                catalog
                    .refresh(
                        &auth("alice", 7),
                        &RefreshSdkGatewayModelCatalog {
                            connection_id: bob_conn_str.clone(),
                            expected_connection_revision: 1,
                        },
                    )
                    .await,
                Err(SdkGatewayModelCatalogError::NotVisible)
            );

            let db = pool.get().await.unwrap();
            for (mutate_sql, restore_sql, actor_gen, label) in [
                (
                    "UPDATE public.sdk_gateway_connections SET enabled = false WHERE id = $1",
                    "UPDATE public.sdk_gateway_connections SET enabled = true WHERE id = $1",
                    7_u64,
                    "disabled",
                ),
                (
                    "UPDATE public.sdk_gateway_connections SET deleted_at = clock_timestamp() WHERE id = $1",
                    "UPDATE public.sdk_gateway_connections SET deleted_at = NULL WHERE id = $1",
                    7_u64,
                    "soft deleted",
                ),
                (
                    "UPDATE public.sdk_gateway_connections SET state = 'auth_required', current_secret_id = NULL WHERE id = $1",
                    "UPDATE public.sdk_gateway_connections SET state = 'ready', current_secret_id = (SELECT id FROM public.sdk_gateway_secrets WHERE connection_id = $1 LIMIT 1) WHERE id = $1",
                    7_u64,
                    "auth_required",
                ),
                (
                    "UPDATE public.sdk_gateway_connections SET issuer = 'https://other-origin.example.test' WHERE id = $1",
                    "",
                    7_u64,
                    "issuer drift",
                ),
                (
                    "UPDATE public.users SET auth_generation = 8 WHERE id = 'alice' AND $1::uuid IS NOT NULL",
                    "UPDATE public.users SET auth_generation = 7 WHERE id = 'alice' AND $1::uuid IS NOT NULL",
                    8_u64,
                    "ready connection with lagging auth_generation",
                ),
            ] {
                db.execute(mutate_sql, &[&alice_conn]).await.unwrap();
                assert_eq!(
                    catalog
                        .refresh(
                            &auth("alice", actor_gen),
                            &RefreshSdkGatewayModelCatalog {
                                connection_id: alice_conn_str.clone(),
                                expected_connection_revision: 2,
                            },
                        )
                        .await,
                    Err(SdkGatewayModelCatalogError::NotVisible),
                    "{label}"
                );
                if restore_sql.is_empty() {
                    db.execute(
                        "UPDATE public.sdk_gateway_connections SET issuer = $2 WHERE id = $1",
                        &[&alice_conn, &origin],
                    )
                    .await
                    .unwrap();
                } else {
                    db.execute(restore_sql, &[&alice_conn]).await.unwrap();
                }
            }

            // --- 12. Pagination, hex cursor shape, actor isolation, and `enabled` two conditions ---
            let bob_refreshed = catalog
                .refresh(
                    &auth("bob", 3),
                    &RefreshSdkGatewayModelCatalog {
                        connection_id: bob_conn_str.clone(),
                        expected_connection_revision: 1,
                    },
                )
                .await
                .unwrap();
            assert_eq!(bob_refreshed.total, 2);

            let r12 = catalog
                .refresh(
                    &auth("alice", 7),
                    &RefreshSdkGatewayModelCatalog {
                        connection_id: alice_conn_str.clone(),
                        expected_connection_revision: 2,
                    },
                )
                .await
                .unwrap();
            // 105 new p-000..p-104 added; previous 4 m-* rows retired => 109 total rows for alice!
            assert_eq!((r12.total, r12.added, r12.changed, r12.retired), (105, 105, 0, 4));

            let tls_before_list = tls.count();
            let page1 = list_sdk_gateway_model_catalog(
                Some(&catalog),
                &auth("alice", 7),
                SdkGatewayModelCatalogPageRequest { cursor: None },
            )
            .await
            .unwrap();
            assert_eq!(page1.models.len(), SDK_GATEWAY_MODEL_CATALOG_PAGE_SIZE);
            let cursor1 = page1.next_cursor.clone().expect("must have page 2 cursor");
            assert!(valid_sdk_gateway_catalog_cursor(&cursor1));
            assert_eq!(
                decode_sdk_gateway_catalog_cursor(&cursor1).as_deref(),
                Some(page1.models.last().unwrap().model_id.as_str())
            );

            let page2 = list_sdk_gateway_model_catalog(
                Some(&catalog),
                &auth("alice", 7),
                SdkGatewayModelCatalogPageRequest {
                    cursor: Some(cursor1),
                },
            )
            .await
            .unwrap();
            assert_eq!(page2.models.len(), 9);
            assert!(page2.next_cursor.is_none());
            assert_eq!(
                tls.count(),
                tls_before_list,
                "list must never perform outbound network requests"
            );

            let all_alice: Vec<_> = page1.models.into_iter().chain(page2.models).collect();
            assert_eq!(all_alice.len(), 109);
            assert!(all_alice.iter().all(|e| {
                e.source == ModelConnectionSource::SdkGateway
                    && e.connection_id == alice_conn_str
                    && matches!(
                        e.protocol,
                        SdkGatewayModelProtocol::OpenaiChatCompletions
                            | SdkGatewayModelProtocol::AnthropicMessages
                    )
            }));
            assert!(
                all_alice
                    .windows(2)
                    .all(|w| w[0].model_id.as_bytes() < w[1].model_id.as_bytes()),
                "strict C byte ordering across pages"
            );
            // Condition 2 of `enabled`: retired rows ARE returned with enabled == false; active rows on operable connection have enabled == true!
            for entry in &all_alice {
                if entry.model.starts_with("m-") {
                    assert!(!entry.enabled, "retired row {} must be disabled", entry.model);
                } else {
                    assert!(entry.enabled, "active row {} must be enabled", entry.model);
                }
            }

            // Condition 1 of `enabled`: when connection becomes inoperable (`ready` with lagging auth_generation), ALL entries report `enabled == false`!
            db.execute("UPDATE public.users SET auth_generation = 8 WHERE id = 'alice'", &[])
                .await
                .unwrap();
            let lagging_page = catalog
                .list(&auth("alice", 8), &SdkGatewayModelCatalogPageRequest { cursor: None })
                .await
                .unwrap();
            assert_eq!(lagging_page.models.len(), 100);
            assert!(
                lagging_page.models.iter().all(|e| !e.enabled),
                "all entries under lagging-generation connection must report enabled=false"
            );
            db.execute("UPDATE public.users SET auth_generation = 7 WHERE id = 'alice'", &[])
                .await
                .unwrap();

            // Soft-deleted connection: entries are omitted from `list`.
            db.execute(
                "UPDATE public.sdk_gateway_connections SET deleted_at = clock_timestamp() WHERE id = $1",
                &[&alice_conn],
            )
            .await
            .unwrap();
            let deleted_page = catalog
                .list(&auth("alice", 7), &SdkGatewayModelCatalogPageRequest { cursor: None })
                .await
                .unwrap();
            assert!(deleted_page.models.is_empty());
            assert!(deleted_page.next_cursor.is_none());

            // --- 13. First-401 refresh failure leaves connection in `rotation_pending` -> catalog refresh returns 409 Conflict ---
            let rot_receipt = enroll_ready(&accounts, "alice", 7, &origin, "ALICE_ROT").await;
            let rot_conn = rot_receipt.id();
            assert_eq!(
                refresh_sdk_gateway_model_catalog(
                    Some(&catalog),
                    &auth("alice", 7),
                    RefreshSdkGatewayModelCatalog {
                        connection_id: rot_conn.to_string(),
                        expected_connection_revision: 1,
                    },
                )
                .await,
                Err(AppError::RequestConflict {
                    resource: "sdk_gateway_connection"
                })
            );
            let rot_state: String = db
                .query_one(
                    "SELECT state FROM public.sdk_gateway_connections WHERE id = $1",
                    &[&rot_conn],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(rot_state, "rotation_pending");
            assert!(read_catalog_rows(&pool, rot_conn).await.is_empty());

            tls.stop().await;
            drop((catalog, accounts, db));
            pool.close();
            Ok(())
        },
    )
    .await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17.11 and owned TLS; explicit include-ignored only"]
async fn sdk_gateway_model_catalog_thinking_levels_bump_revision_and_vendor_provider_does_not() {
    let admin = harness::admin_config("sdk_gateway_model_catalog_thinking");
    harness::with_temp_database(
        &admin,
        "sdkgatewaycatalogthinking",
        |config: DatabaseConfig| async move {
            let pool = pool::connect(&config.with_max_pool_size(8)).await.unwrap();
            let mut client = pool.get().await.unwrap();
            fresh::apply(&mut client).await.unwrap();
            client
                .batch_execute(
                    "INSERT INTO public.users(id,email,auth_generation) VALUES ('alice','alice-t@example.test',7);
                     INSERT INTO public.user_roles(user_id,role) VALUES ('alice','user');",
                )
                .await
                .unwrap();
            drop(client);

            let with_levels = |provider: &str, levels: Option<Value>| {
                let mut m = model_json("m-think", "Think", provider, true, Some(true), None, base_caps());
                m["preferred_format"] = json!("anthropic");
                m["supported_formats"] = json!(["anthropic"]);
                if let Some(l) = levels {
                    m["thinking_levels"] = l;
                }
                json!({ "code": 0, "data": [m] }).to_string()
            };

            let tls = TlsFixture::new(vec![
                // Enroll alice
                json_plan_status(200, metadata_body()),
                json_plan_status(200, profile_body("alice-think-acct")),
                // Refresh 1: None + anthropic -> rev 1
                json_plan_status(200, with_levels("anthropic", None)),
                // Refresh 2: None + openai -> display-only, rev stays 1
                json_plan_status(200, with_levels("openai", None)),
                // Refresh 3: Some([]) -> Class-A None -> Some([]), rev 2
                json_plan_status(200, with_levels("openai", Some(json!([])))),
                // Refresh 4: Some(["low","high","future_level"]) -> Class-A, rev 3
                json_plan_status(
                    200,
                    with_levels("openai", Some(json!(["low", "high", "future_level"]))),
                ),
            ])
            .await;
            let origin = tls.endpoint();
            let vault = CredentialRecordVault::single_key(
                TenantId::new(TENANT),
                KeyVersion::new(1),
                WrappingKey::from_bytes(vec![0x55; 32]).unwrap(),
            );
            let gate = RecoveryReadGate::outside_recovery_domain(
                &pool,
                &DeploymentId::new(DEP),
                &TenantId::new(TENANT),
            );
            let accounts = Arc::new(
                PostgresGatewayAccounts::new(
                    pool.clone(),
                    vault,
                    DeploymentId::new(DEP),
                    TenantId::new(TENANT),
                    SecretBytes::new(vec![0x56; 32]),
                    tls.dialer_with(false, true),
                    &origin,
                    gate.clone(),
                )
                .unwrap(),
            );
            let catalog = PostgresSdkGatewayModelCatalog::new(
                pool.clone(),
                DeploymentId::new(DEP),
                TenantId::new(TENANT),
                accounts.clone(),
                &origin,
                gate,
            )
            .unwrap();
            let receipt = enroll_ready(&accounts, "alice", 7, &origin, "ALICE_T").await;
            let conn_id = receipt.id().to_string();
            let alice_auth = auth("alice", 7);
            let do_refresh = || {
                refresh_sdk_gateway_model_catalog(
                    Some(&catalog),
                    &alice_auth,
                    RefreshSdkGatewayModelCatalog {
                        connection_id: conn_id.clone(),
                        expected_connection_revision: 1,
                    },
                )
            };
            let do_list = || {
                list_sdk_gateway_model_catalog(
                    Some(&catalog),
                    &alice_auth,
                    SdkGatewayModelCatalogPageRequest { cursor: None },
                )
            };

            let r1 = do_refresh().await.unwrap();
            assert_eq!((r1.added, r1.changed), (1, 0));
            let p1 = do_list().await.unwrap();
            assert_eq!(p1.models[0].catalog_revision, 1);
            assert_eq!(p1.models[0].supported_thinking_efforts, None);
            assert_eq!(
                p1.models[0].vendor_brand,
                Some(openmybot_contracts::vendor_brand::ModelVendorBrand::Anthropic)
            );

            let r2 = do_refresh().await.unwrap();
            assert_eq!((r2.added, r2.changed), (0, 0));
            let p2 = do_list().await.unwrap();
            assert_eq!(p2.models[0].catalog_revision, 1);
            assert_eq!(
                p2.models[0].vendor_brand,
                Some(openmybot_contracts::vendor_brand::ModelVendorBrand::OpenAi)
            );

            let r3 = do_refresh().await.unwrap();
            assert_eq!((r3.added, r3.changed), (0, 1));
            let p3 = do_list().await.unwrap();
            assert_eq!(p3.models[0].catalog_revision, 2);
            assert_eq!(p3.models[0].supported_thinking_efforts, Some(vec![]));

            let r4 = do_refresh().await.unwrap();
            assert_eq!((r4.added, r4.changed), (0, 1));
            let p4 = do_list().await.unwrap();
            assert_eq!(p4.models[0].catalog_revision, 3);
            assert_eq!(
                p4.models[0].supported_thinking_efforts,
                Some(vec![
                    openmybot_contracts::thinking_effort::ThinkingEffort::Low,
                    openmybot_contracts::thinking_effort::ThinkingEffort::High,
                ])
            );

            tls.stop().await;
            drop((catalog, accounts));
            pool.close();
            Ok(())
        },
    )
    .await;
}
