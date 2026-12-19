//! Axum/Tauri framing parity for sandboxed component governance on one ApplicationService.

#![cfg(any(target_os = "macos", target_os = "windows"))]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use openmybot_application::{
    ApplicationService, ChannelCursor, ChannelReader, OpenMyBotApplication, PortError,
    SandboxedComponentAdministration, SandboxedComponentAdministrationError,
    SandboxedComponentDraft,
};
use openmybot_contracts::auth::{AuthContext, AuthGeneration, Role};
use openmybot_contracts::command::ChannelSummary;
use openmybot_contracts::ids::{ActorId, DeploymentId, TenantId};
use openmybot_contracts::sandboxed::{
    PublishedSandboxedComponent, PublishedSandboxedComponents, SandboxedComponentRecord,
    SandboxedComponents, SaveSandboxedComponentRequest,
};
use openmybot_desktop::{DesktopTauriProtocol, InProcessTransport};
use openmybot_domain::identity::session::TrustedOrigins;
use openmybot_infra::auth::config::default_session_lifetime;
use openmybot_server::auth::{SensitiveWriteSecurity, SingleUserAuthResolver};
use openmybot_server::{SINGLE_USER_ACTOR_ID, ServerBuilder, router};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tower::ServiceExt as _;

static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);
const ORIGIN: &str = "https://app.example.test";

struct EmptyChannels;

#[async_trait]
impl ChannelReader for EmptyChannels {
    async fn list_visible_channels(
        &self,
        _actor: &ActorId,
        _limit: u32,
        _cursor: Option<ChannelCursor>,
    ) -> Result<Vec<ChannelSummary>, PortError> {
        Ok(Vec::new())
    }
}

struct FixedSandboxed;

#[async_trait]
impl SandboxedComponentAdministration for FixedSandboxed {
    async fn list_sandboxed_components(
        &self,
        auth: &AuthContext,
    ) -> Result<SandboxedComponents, SandboxedComponentAdministrationError> {
        Ok(SandboxedComponents {
            components: vec![draft_record(auth.actor().as_str())],
        })
    }

    async fn list_published_sandboxed_components(
        &self,
        _auth: &AuthContext,
    ) -> Result<PublishedSandboxedComponents, SandboxedComponentAdministrationError> {
        Ok(PublishedSandboxedComponents {
            components: vec![PublishedSandboxedComponent {
                name: "custom_delivery_eta".to_owned(),
                html: "<p>ETA</p>".to_owned(),
                css: "p{}".to_owned(),
                js_functions: "function draw(){}".to_owned(),
                argument_schema: BTreeMap::from([("type".to_owned(), json!("object"))]),
            }],
        })
    }

    async fn save_sandboxed_component(
        &self,
        auth: &AuthContext,
        draft: &SandboxedComponentDraft,
    ) -> Result<SandboxedComponentRecord, SandboxedComponentAdministrationError> {
        Ok(SandboxedComponentRecord {
            editing_revision: draft.expected_revision.map_or(1, |r| r + 1),
            updated_at: time::OffsetDateTime::UNIX_EPOCH,
            name: draft.name.clone(),
            title: draft.title.clone(),
            draft_description: draft.description.clone(),
            draft_html: draft.html.clone(),
            draft_css: draft.css.clone(),
            draft_js_functions: draft.js_functions.clone(),
            draft_argument_schema: draft.argument_schema.clone(),
            published_html: None,
            published_css: None,
            published_js_functions: None,
            published_argument_schema: None,
            sample_arguments: draft.sample_arguments.clone(),
            revision: 0,
            published: false,
            published_at: None,
            authored_by: Some(auth.actor().as_str().to_owned()),
            has_unpublished_changes: false,
        })
    }

    async fn publish_sandboxed_component(
        &self,
        auth: &AuthContext,
        _component_name: &str,
        expected_revision: i64,
    ) -> Result<SandboxedComponentRecord, SandboxedComponentAdministrationError> {
        let mut record = draft_record(auth.actor().as_str());
        if expected_revision != record.editing_revision {
            return Err(SandboxedComponentAdministrationError::StaleSnapshot(
                openmybot_contracts::revision::RevisionSnapshot::from_public(
                    record.editing_revision,
                    record.updated_at,
                    &record,
                )
                .unwrap(),
            ));
        }
        record.published_html = Some(record.draft_html.clone());
        record.published_css = Some(record.draft_css.clone());
        record.published_js_functions = Some(record.draft_js_functions.clone());
        record.published_argument_schema = Some(record.draft_argument_schema.clone());
        record.editing_revision = 2;
        record.revision = 1;
        record.published = true;
        record.published_at = Some(OffsetDateTime::UNIX_EPOCH);
        Ok(record)
    }

    async fn delete_sandboxed_component(
        &self,
        _auth: &AuthContext,
        _component_name: &str,
        _expected_revision: i64,
    ) -> Result<(), SandboxedComponentAdministrationError> {
        Ok(())
    }
}

fn draft_record(actor: &str) -> SandboxedComponentRecord {
    SandboxedComponentRecord {
        editing_revision: 1,
        updated_at: time::OffsetDateTime::UNIX_EPOCH,
        name: "custom_delivery_eta".to_owned(),
        title: "Delivery ETA".to_owned(),
        draft_description: "Delivery estimate".to_owned(),
        draft_html: "<p>ETA</p>".to_owned(),
        draft_css: "p{}".to_owned(),
        draft_js_functions: "function draw(){}".to_owned(),
        draft_argument_schema: BTreeMap::from([("type".to_owned(), json!("object"))]),
        published_html: None,
        published_css: None,
        published_js_functions: None,
        published_argument_schema: None,
        sample_arguments: BTreeMap::from([("days".to_owned(), json!(2))]),
        revision: 0,
        published: false,
        published_at: None,
        authored_by: Some(actor.to_owned()),
        has_unpublished_changes: false,
    }
}

fn admin_auth() -> AuthContext {
    AuthContext::for_test(
        DeploymentId::new("openmybot-local"),
        TenantId::new("openmybot-local"),
        ActorId::new(SINGLE_USER_ACTOR_ID),
        [Role::Admin],
        AuthGeneration::new(0),
        true,
    )
}

fn dist() -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "openmybot-sandboxed-transport-parity-{}-{}",
        std::process::id(),
        TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).unwrap();
    fs::write(
        root.join("index.html"),
        "<!doctype html><html lang=\"en\"><head><script type=\"module\" src=\"/openmybot-bootstrap.mjs\"></script></head><body></body></html>",
    )
    .unwrap();
    fs::write(root.join("openmybot-bootstrap.mjs"), "export {};").unwrap();
    root
}

async fn axum_response(
    app: axum::Router,
    method: Method,
    path: &str,
    body: Vec<u8>,
) -> (StatusCode, Value) {
    let response = app
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header(axum::http::header::ORIGIN, ORIGIN)
                .header(axum::http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        response.headers()[axum::http::header::CACHE_CONTROL],
        "no-store"
    );
    let status = response.status();
    let body = to_bytes(response.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

async fn tauri_response(
    protocol: &DesktopTauriProtocol,
    method: Method,
    path: &str,
    body: Vec<u8>,
) -> (StatusCode, Value) {
    let response = protocol
        .handle(
            "main",
            Request::builder()
                .method(method)
                .uri(path)
                .body(body)
                .unwrap(),
        )
        .await;
    assert_eq!(
        response.headers()[axum::http::header::CACHE_CONTROL],
        "no-store"
    );
    (
        response.status(),
        serde_json::from_slice(response.body()).unwrap(),
    )
}

#[tokio::test]
async fn sandboxed_governance_has_exact_axum_tauri_semantic_parity_on_one_application() {
    let application: Arc<dyn ApplicationService> = Arc::new(
        OpenMyBotApplication::new(EmptyChannels)
            .with_sandboxed_component_administration(Arc::new(FixedSandboxed)),
    );
    let resolver = SingleUserAuthResolver::new(
        DeploymentId::new("openmybot-local"),
        TenantId::new("openmybot-local"),
        ActorId::new(SINGLE_USER_ACTOR_ID),
        default_session_lifetime(),
    );
    let state = ServerBuilder::new(application.clone(), Arc::new(resolver))
        .with_sensitive_write_security(SensitiveWriteSecurity::new(
            default_session_lifetime(),
            TrustedOrigins::from_configured([ORIGIN]).unwrap(),
        ))
        .build();
    assert!(core::ptr::addr_eq(
        state.application(),
        application.as_ref()
    ));
    let axum = router(state);

    let transport = Arc::new(InProcessTransport::new(application.clone()));
    assert!(Arc::ptr_eq(transport.service(), &application));
    let root = dist();
    let protocol = DesktopTauriProtocol::open(&root, transport).unwrap();
    protocol
        .bind_window("main", admin_auth(), Some(Duration::from_secs(60)))
        .unwrap();

    let draft = serde_json::to_vec(&SaveSandboxedComponentRequest {
        expected_revision: None,
        slug: "delivery_eta".to_owned(),
        title: "Delivery ETA".to_owned(),
        description: "Delivery estimate".to_owned(),
        html: "<p>ETA</p>".to_owned(),
        css: "p{}".to_owned(),
        js_functions: "function draw(){}".to_owned(),
        argument_schema: BTreeMap::from([("type".to_owned(), json!("object"))]),
        sample_arguments: BTreeMap::from([("days".to_owned(), json!(2))]),
    })
    .unwrap();
    let cases = [
        (Method::GET, "/api/sandboxed", Vec::new()),
        (Method::GET, "/api/sandboxed/published", Vec::new()),
        (Method::POST, "/api/sandboxed", draft),
        (
            Method::POST,
            "/api/sandboxed/custom_delivery_eta/publish",
            br#"{"expectedRevision":1}"#.to_vec(),
        ),
        (
            Method::DELETE,
            "/api/sandboxed/custom_delivery_eta",
            br#"{"expectedRevision":2}"#.to_vec(),
        ),
    ];
    for (method, path, body) in cases {
        let web = axum_response(axum.clone(), method.clone(), path, body.clone()).await;
        let desktop = tauri_response(&protocol, method, path, body).await;
        assert_eq!(web, desktop, "transport drift for {path}");
        assert_eq!(web.0, StatusCode::OK);
    }

    // Synthetic authority port: actual PostgreSQL compare/locking is separately exercised.
    for (body, expected) in [
        (br#"{"expectedRevision":9}"#.to_vec(), StatusCode::CONFLICT),
        (
            br#"{"expectedRevision":0}"#.to_vec(),
            StatusCode::BAD_REQUEST,
        ),
        (
            br#"{"expectedRevision":1,"actor":"injected"}"#.to_vec(),
            StatusCode::BAD_REQUEST,
        ),
        (Vec::new(), StatusCode::BAD_REQUEST),
    ] {
        let web = axum_response(
            axum.clone(),
            Method::POST,
            "/api/sandboxed/custom_delivery_eta/publish",
            body.clone(),
        )
        .await;
        let desktop = tauri_response(
            &protocol,
            Method::POST,
            "/api/sandboxed/custom_delivery_eta/publish",
            body,
        )
        .await;
        assert_eq!(web, desktop);
        assert_eq!(web.0, expected);
        if expected == StatusCode::CONFLICT {
            assert_eq!(web.1.as_object().unwrap().len(), 3);
            assert_eq!(web.1["currentRevision"], 1);
            assert_eq!(web.1["currentSha256"].as_str().unwrap().len(), 64);
            assert_eq!(web.1["updatedAt"], "1970-01-01T00:00:00Z");
        }
    }
    fs::remove_dir_all(root).unwrap();
}
