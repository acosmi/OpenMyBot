//! Real PostgreSQL 17.11 + Vault + owned TLS acceptance for `PostgresGatewayAccounts::model_operation` (`spec revision R489`).

use super::*;
use futures_util::StreamExt;
use openmybot_domain::audit::hash::Sha256Digest;
use openmybot_infra::gateway_transport::{GatewayFailure, GatewayModelWire, GatewayRequestKind};

fn test_advisory_key(connection: Uuid) -> i64 {
    let mut bytes = b"wrokbot-sdk-token-lock-v1".to_vec();
    bytes.extend_from_slice(connection.as_bytes());
    let digest = Sha256Digest::of(&bytes);
    i64::from_be_bytes(digest.as_bytes()[..8].try_into().unwrap())
}

fn catalogue_for_wire(wire: GatewayModelWire) -> String {
    json!({
        "code": 0,
        "data": [{
            "id": "qa-model",
            "name": "QA",
            "provider": if wire == GatewayModelWire::OpenAi { "openai" } else { "anthropic" },
            "modelId": "qa-upstream",
            "maxTokens": 256,
            "isEnabled": true,
            "capabilities": {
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
            }
        }]
    })
    .to_string()
}

fn chat_request() -> acosmi::ChatRequest {
    acosmi::ChatRequest {
        messages: Some(vec![acosmi::ChatMessage {
            role: "user".into(),
            content: "owned model fence test".into(),
        }]),
        max_tokens: Some(32),
        ..Default::default()
    }
}

fn raw_model_post(url: &str) -> acosmi::HttpRequest {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::AUTHORIZATION,
        http::HeaderValue::from_static("Bearer QA_ACCESS_1"),
    );
    headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    headers.insert(
        http::header::ACCEPT,
        http::HeaderValue::from_static("text/event-stream"),
    );
    acosmi::HttpRequest {
        method: http::Method::POST,
        url: url.parse().unwrap(),
        headers,
        body: br#"{"messages":[{"role":"user","content":"hi"}],"stream":true}"#.to_vec(),
        context: acosmi::HttpContext {
            purpose: acosmi::HttpPurpose::Model,
            response_mode: acosmi::HttpResponseMode::Streaming,
            timeout: Duration::from_secs(30),
        },
    }
}

fn raw_oauth_post(url: &str, purpose: acosmi::HttpPurpose, json_body: bool) -> acosmi::HttpRequest {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static(if json_body {
            "application/json"
        } else {
            "application/x-www-form-urlencoded"
        }),
    );
    acosmi::HttpRequest {
        method: http::Method::POST,
        url: url.parse().unwrap(),
        headers,
        body: if json_body {
            br#"{"client_name":"Wrok Bot"}"#.to_vec()
        } else {
            b"token=QA_REFRESH_1".to_vec()
        },
        context: acosmi::HttpContext {
            purpose,
            response_mode: acosmi::HttpResponseMode::Buffered,
            timeout: Duration::from_secs(10),
        },
    }
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17 and owned TLS; explicit include-ignored only"]
async fn model_operation_enforces_url_pinning_state_fences_oauth_denials_and_first_401_refresh_retry()
 {
    let mut first_401 = json_plan(json!({"error":{"message":"expired"}}).to_string());
    first_401.status = 401;

    let openai_sse = [
        format!(
            "data: {}\n\n",
            json!({
                "id": "chat-retry",
                "object": "chat.completion.chunk",
                "choices": [{"index": 0, "delta": {"role": "assistant", "content": "retried ok"}, "finish_reason": null}]
            })
        ),
        format!(
            "data: {}\n\n",
            json!({
                "id": "chat-retry",
                "object": "chat.completion.chunk",
                "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]
            })
        ),
        format!(
            "data: {}\n\n",
            json!({
                "id": "chat-retry",
                "object": "chat.completion.chunk",
                "choices": [],
                "usage": {"prompt_tokens": 4, "completion_tokens": 2, "total_tokens": 6}
            })
        ),
        "data: [DONE]\n\n".to_owned(),
    ]
    .concat();

    let tls = TlsFixture::new(vec![
        // 1-2: initial enrollment
        json_plan(metadata_body()),
        json_plan(profile_body(ACCOUNT_ID, "")),
        // 3: SDK catalogue GET before first streaming model POST
        json_plan(catalogue_for_wire(GatewayModelWire::OpenAi)),
        // 4: first streaming model POST -> 401
        first_401,
        // 5-8: SDK refresh rotation (metadata + token + metadata + profile)
        json_plan(metadata_body()),
        json_plan(refresh_response(2)),
        json_plan(metadata_body()),
        json_plan(profile_body(ACCOUNT_ID, "")),
        // 9: single retried streaming model POST -> 200 SSE
        ResponsePlan::ok(openai_sse),
    ])
    .await;

    let admin = harness::admin_config("gateway_authority_model_fence_and_401");
    harness::with_temp_database(&admin, "sdkgwmodelfence", |config| async move {
        let fixture = DatabaseFixture::new(config, &tls).await;
        let receipt = enroll(&fixture, &tls, &tokens(&tls.endpoint(), false, 1)).await;
        let base = tls.endpoint();

        // Ordinary operation still rejects Model requests with zero socket traffic.
        let ordinary_outcomes = Arc::new(Outcomes::default());
        let ordinary = fixture
            .accounts
            .operation(
                owner(),
                receipt.id(),
                receipt.revision(),
                CancellationToken::new(),
                Instant::now() + Duration::from_secs(180),
                ordinary_outcomes.clone(),
            )
            .await
            .unwrap();
        assert_eq!(
            ordinary
                .transport()
                .execute(
                    raw_model_post(&format!("{base}/api/v4/managed-models/qa-model/chat")),
                    CancellationToken::new(),
                )
                .await
                .err(),
            Some(acosmi::core::TransportError::Rejected)
        );
        assert_eq!(tls.count(), 2);
        assert!(!ordinary_outcomes.snapshots()[0].may_have_sent());

        // Model operation rejects non-frozen model URL, other wire URL, OAuthRegistration, and OAuthRevocation.
        let pin_outcomes = Arc::new(Outcomes::default());
        let model_op = fixture
            .accounts
            .model_operation(
                owner(),
                receipt.id(),
                receipt.revision(),
                "qa-model",
                GatewayModelWire::OpenAi,
                CancellationToken::new(),
                Instant::now() + Duration::from_secs(120),
                Duration::from_secs(15),
                pin_outcomes.clone(),
            )
            .await
            .unwrap();

        for rejected_req in [
            raw_model_post(&format!("{base}/api/v4/managed-models/other-model/chat")),
            raw_model_post(&format!("{base}/api/v4/managed-models/qa-model/anthropic")),
            raw_oauth_post(
                &format!("{base}/oauth/desktop/register"),
                acosmi::HttpPurpose::OAuthRegistration,
                true,
            ),
            raw_oauth_post(
                &format!("{base}/oauth/desktop/revoke"),
                acosmi::HttpPurpose::OAuthRevocation,
                false,
            ),
        ] {
            assert_eq!(
                model_op
                    .transport()
                    .execute(rejected_req, CancellationToken::new())
                    .await
                    .err(),
                Some(acosmi::core::TransportError::Rejected)
            );
        }
        assert_eq!(tls.count(), 2);
        assert!(pin_outcomes.snapshots().iter().all(|s| !s.may_have_sent()));

        // Streaming first 401 -> refresh -> single retry, with every execute fenced and released.
        let retry_outcomes = Arc::new(Outcomes::default());
        let retry_op = fixture
            .accounts
            .model_operation(
                owner(),
                receipt.id(),
                receipt.revision(),
                "qa-model",
                GatewayModelWire::OpenAi,
                CancellationToken::new(),
                Instant::now() + Duration::from_secs(120),
                Duration::from_secs(15),
                retry_outcomes.clone(),
            )
            .await
            .unwrap();
        let sdk = Client::create_with_authority(
            sdk_config(&base),
            retry_op.transport(),
            retry_op.authority(),
            None,
        )
        .await
        .unwrap();
        let stream = sdk.chat_messages_stream_with_options(
            "qa-model",
            &chat_request(),
            None,
            acosmi::ChatOptions::default(),
        );
        futures_util::pin_mut!(stream);
        let mut events = Vec::new();
        while let Some(item) = stream.next().await {
            events.push(item.unwrap());
        }
        assert!(events.iter().any(|e| e.data.contains("retried ok")));
        assert_eq!(tls.count(), 9);

        let attempts = retry_outcomes.0.lock().unwrap().clone();
        let model_attempts: Vec<_> = attempts
            .iter()
            .filter(|a| a.request().map(|r| r.kind()) == Some(GatewayRequestKind::Model))
            .collect();
        assert_eq!(model_attempts.len(), 2, "401 then exactly one retry");
        assert_eq!(model_attempts[0].snapshot().response_status(), Some(401));
        assert!(model_attempts[0].snapshot().permit_released());
        assert_eq!(model_attempts[1].snapshot().response_status(), Some(200));
        assert!(model_attempts[1].snapshot().permit_released());
        let token_attempts: Vec<_> = attempts
            .iter()
            .filter(|a| a.request().map(|r| r.kind()) == Some(GatewayRequestKind::OAuthToken))
            .collect();
        assert_eq!(token_attempts.len(), 1);
        assert!(token_attempts[0].snapshot().permit_released());

        // Non-ready states (`rotation_pending`, `missing`, `auth_required`) refuse Model requests at the fence.
        let fence_outcomes = Arc::new(Outcomes::default());
        let state_op = fixture
            .accounts
            .model_operation(
                owner(),
                receipt.id(),
                receipt.revision(),
                "qa-model",
                GatewayModelWire::OpenAi,
                CancellationToken::new(),
                Instant::now() + Duration::from_secs(120),
                Duration::from_secs(15),
                fence_outcomes.clone(),
            )
            .await
            .unwrap();
        let pg = fixture.pool.get().await.unwrap();
        let op_id = Uuid::now_v7();
        pg.execute(
            "INSERT INTO public.sdk_gateway_operations(id,connection_id,deployment_id,tenant_id,owner_user_id,expected_revision,auth_generation,from_generation,to_generation,state,candidate_secret_id,token_admitted_at,created_at,updated_at,completed_at)
             VALUES($1,$2,$3,$4,$5,1,7,2,3,'pending',NULL,NULL,clock_timestamp(),clock_timestamp(),NULL)",
            &[&op_id, &receipt.id(), &DEPLOYMENT, &TENANT, &ACTOR],
        )
        .await
        .unwrap();
        pg.execute(
            "UPDATE public.sdk_gateway_connections SET state='rotation_pending', pending_operation_id=$2 WHERE id=$1",
            &[&receipt.id(), &op_id],
        )
        .await
        .unwrap();
        assert_eq!(
            state_op
                .transport()
                .execute(
                    raw_model_post(&format!("{base}/api/v4/managed-models/qa-model/chat")),
                    CancellationToken::new(),
                )
                .await
                .err(),
            Some(acosmi::core::TransportError::Rejected)
        );

        pg.execute(
            "UPDATE public.sdk_gateway_connections SET state='missing', current_secret_id=NULL, pending_operation_id=NULL WHERE id=$1",
            &[&receipt.id()],
        )
        .await
        .unwrap();
        assert_eq!(
            state_op
                .transport()
                .execute(
                    raw_model_post(&format!("{base}/api/v4/managed-models/qa-model/chat")),
                    CancellationToken::new(),
                )
                .await
                .err(),
            Some(acosmi::core::TransportError::Rejected)
        );

        pg.execute(
            "UPDATE public.sdk_gateway_connections SET state='auth_required' WHERE id=$1",
            &[&receipt.id()],
        )
        .await
        .unwrap();
        assert_eq!(
            state_op
                .transport()
                .execute(
                    raw_model_post(&format!("{base}/api/v4/managed-models/qa-model/chat")),
                    CancellationToken::new(),
                )
                .await
                .err(),
            Some(acosmi::core::TransportError::Rejected)
        );
        drop(pg);

        assert_eq!(tls.count(), 9, "fence refusals must perform zero socket sends");
        assert!(
            fence_outcomes
                .snapshots()
                .iter()
                .all(|s| !s.may_have_sent() && s.failure() == Some(GatewayFailure::Rejected))
        );

        fixture.pool.close();
        tls.stop().await;
        Ok(())
    })
    .await;
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17 and owned TLS; runs ~62s wall-clock to verify >60s streams and 60s rotation sub-cap"]
async fn model_operation_streams_past_60s_on_both_wires_caps_ordinary_at_60s_and_caps_locked_rotation_at_60s()
 {
    // Prepare slow >60s OpenAI SSE stream (6 chunks x 10.3s = ~61.8s, stall = 16s, deadline = 95s).
    let mut openai_long = ResponsePlan::ok(format!(
        "data: {}\n\n",
        json!({
            "id": "chat-long",
            "object": "chat.completion.chunk",
            "choices": [{"index": 0, "delta": {"role": "assistant", "content": "part0-"}, "finish_reason": null}]
        })
    ));
    for idx in 1..=5 {
        openai_long.delayed_chunks.push((
            Duration::from_millis(10_300),
            format!(
                "data: {}\n\n",
                json!({
                    "id": "chat-long",
                    "object": "chat.completion.chunk",
                    "choices": [{"index": 0, "delta": {"content": format!("part{idx}-")}, "finish_reason": null}]
                })
            ),
        ));
    }
    openai_long.delayed_chunks.push((
        Duration::from_millis(10_300),
        [
            format!(
                "data: {}\n\n",
                json!({
                    "id": "chat-long",
                    "object": "chat.completion.chunk",
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]
                })
            ),
            format!(
                "data: {}\n\n",
                json!({
                    "id": "chat-long",
                    "object": "chat.completion.chunk",
                    "choices": [],
                    "usage": {"prompt_tokens": 3, "completion_tokens": 6, "total_tokens": 9}
                })
            ),
            "data: [DONE]\n\n".to_owned(),
        ]
        .concat(),
    ));

    // Prepare slow >60s Anthropic SSE stream (6 chunks x 10.3s = ~61.8s).
    let mut anthropic_long = ResponsePlan::ok(
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"anth0-\"}}\n\n".to_owned(),
    );
    for idx in 1..=5 {
        anthropic_long.delayed_chunks.push((
            Duration::from_millis(10_300),
            format!(
                "event: content_block_delta\ndata: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"text_delta\",\"text\":\"anth{idx}-\"}}}}\n\n"
            ),
        ));
    }
    anthropic_long.delayed_chunks.push((
        Duration::from_millis(10_300),
        "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"input_tokens\":3,\"output_tokens\":6}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".to_owned(),
    ));

    let tls_openai = TlsFixture::new(vec![
        json_plan(metadata_body()),
        json_plan(profile_body(ACCOUNT_ID, "")),
        json_plan(catalogue_for_wire(GatewayModelWire::OpenAi)),
        openai_long,
    ])
    .await;

    let tls_anthropic = TlsFixture::new(vec![
        json_plan(metadata_body()),
        json_plan(profile_body("acct-anth", "")),
        json_plan(catalogue_for_wire(GatewayModelWire::Anthropic)),
        anthropic_long,
    ])
    .await;

    let tls_locked = TlsFixture::new(vec![
        json_plan(metadata_body()),
        json_plan(profile_body("acct-locked", "")),
        // Short >5s lock contention followed by successful rotation:
        json_plan(metadata_body()),
        json_plan(refresh_response(2)),
        json_plan(metadata_body()),
        json_plan(profile_body("acct-locked", "")),
        json_plan(catalogue_for_wire(GatewayModelWire::OpenAi)),
    ])
    .await;

    let tls_ordinary = TlsFixture::new(vec![
        json_plan(metadata_body()),
        json_plan(profile_body("acct-ord", "")),
    ])
    .await;

    let admin = harness::admin_config("gateway_authority_model_60s_suite");
    harness::with_temp_database(&admin, "sdkgwmodel60s", |config| async move {
        let fix_oa = DatabaseFixture::new(config, &tls_openai).await;
        let make_sibling = |tls: &TlsFixture| DatabaseFixture {
            pool: fix_oa.pool.clone(),
            vault: fix_oa.vault.clone(),
            accounts: PostgresGatewayAccounts::new(
                fix_oa.pool.clone(),
                fix_oa.vault.clone(),
                DeploymentId::new(DEPLOYMENT),
                TenantId::new(TENANT),
                SecretBytes::new(AUDIT_KEY.to_vec()),
                tls.dialer_with(false, true),
                &tls.endpoint(),
                openmybot_infra::recovery_control::RecoveryReadGate::outside_recovery_domain(
                    &fix_oa.pool,
                    &DeploymentId::new(DEPLOYMENT),
                    &TenantId::new(TENANT),
                ),
            )
            .unwrap(),
        };
        let fix_an = make_sibling(&tls_anthropic);
        let fix_lk = make_sibling(&tls_locked);
        let fix_or = make_sibling(&tls_ordinary);

        let rec_oa = enroll(&fix_oa, &tls_openai, &tokens(&tls_openai.endpoint(), false, 1)).await;
        let rec_an = enroll(
            &fix_an,
            &tls_anthropic,
            &tokens(&tls_anthropic.endpoint(), false, 1),
        )
        .await;
        // Enrolled with expired token so SDK enters StrictTokenAuthority::lock() for rotation!
        let rec_lk = enroll(&fix_lk, &tls_locked, &tokens(&tls_locked.endpoint(), true, 1)).await;
        let rec_or = enroll(
            &fix_or,
            &tls_ordinary,
            &tokens(&tls_ordinary.endpoint(), false, 1),
        )
        .await;

        // First verify >5s (e.g. 6.2s) lock hold succeeds once released (not killed at 5s SQL_TIMEOUT).
        let holder_op_short = fix_lk
            .accounts
            .operation(
                owner(),
                rec_lk.id(),
                rec_lk.revision(),
                CancellationToken::new(),
                Instant::now() + Duration::from_secs(30),
                Arc::new(Outcomes::default()),
            )
            .await
            .unwrap();
        let short_guard = holder_op_short.authority().lock().await.unwrap();
        let short_wait_op = fix_lk
            .accounts
            .model_operation(
                owner(),
                rec_lk.id(),
                rec_lk.revision(),
                "qa-model",
                GatewayModelWire::OpenAi,
                CancellationToken::new(),
                Instant::now() + Duration::from_secs(180),
                Duration::from_secs(15),
                Arc::new(Outcomes::default()),
            )
            .await
            .unwrap();
        let release_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(6_200)).await;
            drop(short_guard);
        });
        let short_started = Instant::now();
        let short_sdk = Client::create_with_authority(
            sdk_config(&tls_locked.endpoint()),
            short_wait_op.transport(),
            short_wait_op.authority(),
            None,
        )
        .await
        .unwrap();
        let listed = short_sdk.list_models(None, false).await.unwrap();
        release_task.await.unwrap();
        assert_eq!(listed.len(), 1);
        assert!(
            short_started.elapsed() >= Duration::from_secs(6),
            "must wait past 5s SQL_TIMEOUT and succeed"
        );

        // Hold the connection's exact PG advisory lock on a separate PG session across the 60s window
        // while `model_operation` has a 180s entry deadline:
        let pg_lock_client = fix_lk.pool.get().await.unwrap();
        let lock_key = test_advisory_key(rec_lk.id());
        pg_lock_client
            .query_one("SELECT pg_advisory_lock($1)", &[&lock_key])
            .await
            .unwrap();

        // Run all three ~60s real-clock assertions concurrently in one ~62s window!
        let oa_fut = async {
            let started = Instant::now();
            let outcomes = Arc::new(Outcomes::default());
            let op = fix_oa
                .accounts
                .model_operation(
                    owner(),
                    rec_oa.id(),
                    rec_oa.revision(),
                    "qa-model",
                    GatewayModelWire::OpenAi,
                    CancellationToken::new(),
                    Instant::now() + Duration::from_secs(100),
                    Duration::from_secs(16),
                    outcomes.clone(),
                )
                .await
                .unwrap();
            let sdk = Client::create_with_authority(
                sdk_config(&tls_openai.endpoint()),
                op.transport(),
                op.authority(),
                None,
            )
            .await
            .unwrap();
            let stream = sdk.chat_messages_stream_with_options(
                "qa-model",
                &chat_request(),
                None,
                acosmi::ChatOptions::default(),
            );
            futures_util::pin_mut!(stream);
            let mut text = String::new();
            while let Some(ev) = stream.next().await {
                let ev = ev.unwrap();
                if ev.event == "content_block_delta"
                    && let Ok(v) = serde_json::from_str::<Value>(&ev.data)
                    && let Some(piece) = v["delta"]["text"].as_str()
                {
                    text.push_str(piece);
                }
            }
            let elapsed = started.elapsed();
            assert!(
                elapsed > Duration::from_secs(60),
                "OpenAI stream must run >60s, took {elapsed:?}"
            );
            assert_eq!(text, "part0-part1-part2-part3-part4-part5-");
        };

        let an_fut = async {
            let started = Instant::now();
            let outcomes = Arc::new(Outcomes::default());
            let op = fix_an
                .accounts
                .model_operation(
                    owner(),
                    rec_an.id(),
                    rec_an.revision(),
                    "qa-model",
                    GatewayModelWire::Anthropic,
                    CancellationToken::new(),
                    Instant::now() + Duration::from_secs(100),
                    Duration::from_secs(16),
                    outcomes.clone(),
                )
                .await
                .unwrap();
            let sdk = Client::create_with_authority(
                sdk_config(&tls_anthropic.endpoint()),
                op.transport(),
                op.authority(),
                None,
            )
            .await
            .unwrap();
            let stream = sdk.chat_stream_with_options(
                "qa-model",
                &chat_request(),
                None,
                acosmi::ChatOptions::default(),
            );
            futures_util::pin_mut!(stream);
            let mut text = String::new();
            while let Some(ev) = stream.next().await {
                let ev = ev.unwrap();
                if ev.event == "content_block_delta"
                    && let Ok(v) = serde_json::from_str::<Value>(&ev.data)
                    && let Some(piece) = v["delta"]["text"].as_str()
                {
                    text.push_str(piece);
                }
            }
            let elapsed = started.elapsed();
            assert!(
                elapsed > Duration::from_secs(60),
                "Anthropic stream must run >60s, took {elapsed:?}"
            );
            assert_eq!(text, "anth0-anth1-anth2-anth3-anth4-anth5-");
        };

        let locked_fut = async {
            let op = fix_lk
                .accounts
                .model_operation(
                    owner(),
                    rec_lk.id(),
                    rec_lk.revision(),
                    "qa-model",
                    GatewayModelWire::OpenAi,
                    CancellationToken::new(),
                    Instant::now() + Duration::from_secs(180),
                    Duration::from_secs(15),
                    Arc::new(Outcomes::default()),
                )
                .await
                .unwrap();
            let started = Instant::now();
            let res = op.authority().lock().await;
            let elapsed = started.elapsed();
            assert!(res.is_err(), "held advisory lock must time out rotation lock");
            assert!(
                elapsed >= Duration::from_secs(59) && elapsed < Duration::from_secs(68),
                "rotation inside 180s model_operation must end at 60s cap, got {elapsed:?}"
            );
        };

        let ordinary_cap_fut = async {
            let pg_ord_client = fix_or.pool.get().await.unwrap();
            let ord_key = test_advisory_key(rec_or.id());
            pg_ord_client
                .query_one("SELECT pg_advisory_lock($1)", &[&ord_key])
                .await
                .unwrap();

            let ord_op = fix_or
                .accounts
                .operation(
                    owner(),
                    rec_or.id(),
                    rec_or.revision(),
                    CancellationToken::new(),
                    Instant::now() + Duration::from_secs(180),
                    Arc::new(Outcomes::default()),
                )
                .await
                .unwrap();
            let started = Instant::now();
            let res = ord_op.authority().lock().await;
            let elapsed = started.elapsed();
            let _ = pg_ord_client
                .query_one("SELECT pg_advisory_unlock($1)", &[&ord_key])
                .await;
            assert!(res.is_err());
            assert!(
                elapsed >= Duration::from_secs(59) && elapsed < Duration::from_secs(68),
                "ordinary operation with 180s caller deadline must still cap at 60s, got {elapsed:?}"
            );
        };

        tokio::join!(oa_fut, an_fut, locked_fut, ordinary_cap_fut);

        let _ = pg_lock_client
            .query_one("SELECT pg_advisory_unlock($1)", &[&lock_key])
            .await;
        drop(pg_lock_client);

        fix_oa.pool.close();
        fix_an.pool.close();
        fix_lk.pool.close();
        fix_or.pool.close();
        tls_openai.stop().await;
        tls_anthropic.stop().await;
        tls_locked.stop().await;
        tls_ordinary.stop().await;
        Ok(())
    })
    .await;
}
