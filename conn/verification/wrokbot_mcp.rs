//! Runs in an isolated copy of the pinned OpenMyBot tree.

use std::sync::Arc;
use std::time::Duration;

use openbot_domain::audit::hash::Sha256Digest;
use openbot_infra::mcp::{McpBearerToken, McpClientError, SafeRmcpClient};
use openbot_infra::net::safe_http::{
    CidrAllowlist, EgressPolicy, SafeDialer, SchemePolicy, SystemDnsResolver,
};
use rustls::pki_types::CertificateDer;
use serde_json::json;

#[tokio::test]
async fn gateway_compatibility() {
    for (label, url_name, root_name) in [
        (
            "2026-07-28",
            "CONNECTORS_M0_MODERN_URL",
            "CONNECTORS_M0_MODERN_ROOT",
        ),
        (
            "2025-11-25 fallback",
            "CONNECTORS_M0_LEGACY_URL",
            "CONNECTORS_M0_LEGACY_ROOT",
        ),
    ] {
        let endpoint = std::env::var(url_name).expect("fixture URL");
        let root = std::env::var_os(root_name).expect("fixture trust root path");
        let root = CertificateDer::from(std::fs::read(root).expect("fixture public certificate"));
        let client = SafeRmcpClient::new(
            SafeDialer::with_extra_roots(
                EgressPolicy::new(CidrAllowlist::parse_exact(["127.0.0.1/32"]).unwrap()),
                Arc::new(SystemDnsResolver),
                [root],
            )
            .expect("pinned SafeDialer"),
            SchemePolicy::HttpsOnly,
            Some(Duration::from_secs(3)),
        );
        let read = McpBearerToken::new("m0-fixture-read-0000000000000001".into()).unwrap();
        let write = McpBearerToken::new("m0-fixture-write-000000000000002".into()).unwrap();

        assert_eq!(
            client.list_tools(&endpoint, None).await.unwrap_err(),
            McpClientError::AuthRequired,
            "{label}: missing bearer"
        );
        let listed = client
            .list_tools(&endpoint, Some(read.clone()))
            .await
            .unwrap_or_else(|error| panic!("{label}: list tools: {error}"));
        let names: Vec<_> = listed.iter().map(|tool| tool.name.as_str()).collect();
        assert_eq!(names, ["search_emails", "list_folders", "read_email"]);
        let read_schema = Sha256Digest::of(&serde_json::to_vec(&listed[2].input_schema).unwrap());
        assert_eq!(
            client
                .call_tool_bound(
                    &endpoint,
                    Some(read.clone()),
                    "read_email",
                    Sha256Digest::of(b"intentional-schema-drift"),
                    json!({"folder":"inbox","uid_validity":1,"uid":2}),
                )
                .await
                .unwrap_err(),
            McpClientError::CatalogChanged,
            "{label}: schema drift must be blocked before the call"
        );
        let message = client
            .call_tool_bound(
                &endpoint,
                Some(read),
                "read_email",
                read_schema,
                json!({"folder":"inbox","uid_validity":1,"uid":2}),
            )
            .await
            .unwrap_or_else(|error| panic!("{label}: read tool: {error}"));
        assert!(!message.is_error && !message.truncated);
        assert_eq!(message.text.chars().count(), 20_000);
        assert!(message.text.starts_with("[Untrusted email content."));
        assert!(message.text.ends_with("[truncated]"));

        let listed = client
            .list_tools(&endpoint, Some(write.clone()))
            .await
            .unwrap();
        let send = listed
            .iter()
            .find(|tool| tool.name == "send_email")
            .unwrap();
        let send_schema = Sha256Digest::of(&serde_json::to_vec(&send.input_schema).unwrap());
        let prepared = client.call_tool_bound(&endpoint, Some(write), "send_email", send_schema, json!({
            "mode":"prepare",
            "message":{"to":["recipient@synthetic.invalid"],"subject":"Wrok Bot M0","body":"synthetic text"}
        })).await.unwrap_or_else(|error| panic!("{label}: prepare send: {error}"));
        assert!(!prepared.is_error);
        let body: serde_json::Value = serde_json::from_str(&prepared.text).unwrap();
        assert_eq!(body["status"], "awaiting_approval");
        println!(
            "{label}: HTTPS, bearer, paginated catalog, schema binding, read and send preparation passed"
        );
    }
}
