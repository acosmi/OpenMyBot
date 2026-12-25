//! Transport-level model endpoint pinning, read-stall fact, >64 MiB stream ceiling, and named SDK origin guard.

use super::*;
use openmybot_infra::gateway_authority::{DEFAULT_SDK_GATEWAY_ORIGIN, normalize_gateway_origin};
use std::path::Path;

fn walk_rs_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            walk_rs_files(&entry.path(), out);
        } else if kind.is_file() && entry.path().extension().is_some_and(|ext| ext == "rs") {
            out.push(entry.path());
        }
    }
}

#[test]
fn named_sdk_origin_constant_normalizes_and_has_zero_source_literals() {
    assert!(!DEFAULT_SDK_GATEWAY_ORIGIN.is_empty());
    assert_eq!(
        normalize_gateway_origin(DEFAULT_SDK_GATEWAY_ORIGIN).unwrap(),
        DEFAULT_SDK_GATEWAY_ORIGIN
    );
    assert_eq!(
        normalize_gateway_origin(&format!("{DEFAULT_SDK_GATEWAY_ORIGIN}/api/v4")).unwrap(),
        DEFAULT_SDK_GATEWAY_ORIGIN
    );
    assert!(normalize_gateway_origin(&format!("{DEFAULT_SDK_GATEWAY_ORIGIN}/v1")).is_err());

    let workspace_crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut files = Vec::new();
    walk_rs_files(workspace_crates, &mut files);
    assert!(!files.is_empty());
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(
            !text.contains(DEFAULT_SDK_GATEWAY_ORIGIN),
            "gateway origin literal must not appear in source: {}",
            file.display()
        );
    }
}

fn raw_model_stream_post(url: &str) -> acosmi::HttpRequest {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::AUTHORIZATION,
        http::HeaderValue::from_static("Bearer QA_FAKE_ACCESS"),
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

#[tokio::test]
async fn pinned_model_transport_rejects_unpinned_model_and_wrong_wire_with_zero_connections() {
    let fixture = TlsFixture::new(vec![]).await;
    let base = fixture.endpoint();
    let fence = Arc::new(Fence::default());
    let outcomes = Arc::new(Outcomes::default());
    let transport = transport(
        &fixture,
        GatewayModelWire::OpenAi,
        fence.clone(),
        outcomes.clone(),
        64 * 1024 * 1024,
        Duration::from_secs(5),
        true,
    );

    for bad_url in [
        format!("{base}/api/v4/managed-models/other-model/chat"),
        format!("{base}/api/v4/managed-models/qa-model/anthropic"),
    ] {
        assert_eq!(
            transport
                .execute(raw_model_stream_post(&bad_url), CancellationToken::new())
                .await
                .err(),
            Some(acosmi::core::TransportError::Rejected)
        );
    }
    assert_eq!(fence.calls.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.count(), 0);
    let snapshots = outcomes.snapshots();
    assert_eq!(snapshots.len(), 2);
    assert!(snapshots.iter().all(|s| !s.may_have_sent()));
    fixture.stop().await;
}

#[tokio::test]
async fn streaming_model_distinguishes_read_stall_from_deadline_and_enforces_64_mib_ceiling() {
    let mut stalled = ResponsePlan::ok("data: {\"partial\":true}\n\n".to_owned());
    stalled.body_gate = Some(Arc::new(Semaphore::new(0)));

    let mut oversized = ResponsePlan::ok(String::new());
    oversized.repeat_chunk = Some((65, vec![b'x'; 1024 * 1024 + 256]));

    let fixture = TlsFixture::new(vec![stalled, oversized]).await;
    let base = fixture.endpoint();
    let model_url = format!("{base}/api/v4/managed-models/qa-model/chat");

    // 1) Read-stall timeout sets both failure == Timeout and stream_stalled == true.
    let fence = Arc::new(Fence::default());
    let stall_outcomes = Arc::new(Outcomes::default());
    let stall_transport = GatewayTransportFactory::new(
        fixture.dialer_with(false, true),
        VerifiedGatewayEndpoints::new(&base, Some(("qa-model", GatewayModelWire::OpenAi)), None)
            .unwrap(),
        GatewayTransportLimits::new(Duration::from_secs(10), 64 * 1024 * 1024).unwrap(),
    )
    .for_operation(
        fence.clone(),
        stall_outcomes.clone(),
        Instant::now() + Duration::from_secs(15),
        Duration::from_millis(200),
    )
    .unwrap();

    let mut resp = stall_transport
        .execute(raw_model_stream_post(&model_url), CancellationToken::new())
        .await
        .unwrap();
    let first = resp.body.next().await;
    assert!(matches!(
        first,
        Some(Err(acosmi::core::TransportError::Body))
    ));
    let snap = stall_outcomes.snapshots()[0];
    assert_eq!(snap.failure(), Some(GatewayFailure::Timeout));
    assert!(
        snap.stream_stalled(),
        "read-stall must record stream_stalled()"
    );

    // 2) Cumulative body > 64 MiB terminates the streaming request with Body failure (!stream_stalled).
    let size_outcomes = Arc::new(Outcomes::default());
    let size_transport = GatewayTransportFactory::new(
        fixture.dialer_with(false, true),
        VerifiedGatewayEndpoints::new(&base, Some(("qa-model", GatewayModelWire::OpenAi)), None)
            .unwrap(),
        GatewayTransportLimits::new(Duration::from_secs(10), 64 * 1024 * 1024).unwrap(),
    )
    .for_operation(
        fence,
        size_outcomes.clone(),
        Instant::now() + Duration::from_secs(20),
        Duration::from_secs(5),
    )
    .unwrap();

    let mut resp = size_transport
        .execute(raw_model_stream_post(&model_url), CancellationToken::new())
        .await
        .unwrap();
    let mut total_bytes = 0usize;
    let mut saw_err = false;
    while let Some(chunk) = resp.body.next().await {
        match chunk {
            Ok(bytes) => total_bytes += bytes.len(),
            Err(acosmi::core::TransportError::Body) => {
                saw_err = true;
                break;
            }
            Err(other) => panic!("unexpected error: {other:?}"),
        }
    }
    assert!(saw_err, "stream exceeding 64 MiB must terminate with error");
    assert!(total_bytes <= 64 * 1024 * 1024);
    let snap = size_outcomes.snapshots()[0];
    assert_eq!(snap.failure(), Some(GatewayFailure::Body));
    assert!(!snap.stream_stalled());

    fixture.stop().await;
}
