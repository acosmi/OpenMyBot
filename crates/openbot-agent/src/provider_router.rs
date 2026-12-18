//! Route only validated PostgreSQL context: Bot configuration or a frozen personal selection.

use std::sync::Arc;

use async_trait::async_trait;
use openbot_application::{
    ProviderAdapter, ProviderPortError, ProviderRequest, ProviderRoute, ProviderSession,
};

/// One Agent runtime dispatches an explicit authoritative route without implicit fallback.
pub struct ProviderRouter {
    extensions: openbot_application::ProviderExtensions,
    package_openai: Arc<dyn ProviderAdapter>,
    managed: Option<Arc<dyn ProviderAdapter>>,
    remote_agui: Option<Arc<dyn ProviderAdapter>>,
    custom: Option<Arc<dyn ProviderAdapter>>,
    sdk_gateway: Option<Arc<dyn ProviderAdapter>>,
}

impl ProviderRouter {
    /// Construct with mandatory package OpenAI and optional deployment-managed adapter。
    #[must_use]
    pub fn new(
        package_openai: Arc<dyn ProviderAdapter>,
        managed: Option<Arc<dyn ProviderAdapter>>,
    ) -> Self {
        Self {
            extensions: Default::default(),
            package_openai,
            managed,
            remote_agui: None,
            custom: None,
            sdk_gateway: None,
        }
    }

    /// Use the immutable registry returned by this application's assembly.
    #[must_use]
    pub fn with_extensions(mut self, extensions: openbot_application::ProviderExtensions) -> Self {
        self.extensions = extensions;
        self
    }

    /// Attach the remote AG-UI semantic adapter. Missing means remote routes fail closed.
    #[must_use]
    pub fn with_remote_agui(mut self, remote: Arc<dyn ProviderAdapter>) -> Self {
        self.remote_agui = Some(remote);
        self
    }

    /// Attach the shared PostgreSQL/Vault adapter; absence never falls back or retries.
    #[must_use]
    pub fn with_custom(mut self, custom: Arc<dyn ProviderAdapter>) -> Self {
        self.custom = Some(custom);
        self
    }

    /// Attach the SDK Gateway v2 adapter; absence fails closed without fallback.
    #[must_use]
    pub fn with_sdk_gateway(mut self, sdk_gateway: Arc<dyn ProviderAdapter>) -> Self {
        self.sdk_gateway = Some(sdk_gateway);
        self
    }
}

impl core::fmt::Debug for ProviderRouter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProviderRouter")
            .field("package_openai", &"configured/[redacted]")
            .field("extensions", &self.extensions.len())
            .field("managed", &self.managed.is_some())
            .field("remote_agui", &self.remote_agui.is_some())
            .field("custom", &self.custom.is_some())
            .field("sdk_gateway", &self.sdk_gateway.is_some())
            .finish()
    }
}

#[async_trait]
impl ProviderAdapter for ProviderRouter {
    async fn start(
        &self,
        request: ProviderRequest,
    ) -> Result<Box<dyn ProviderSession>, ProviderPortError> {
        match &request.route {
            ProviderRoute::Extension(key) => match self.extensions.get(key) {
                Some(provider) => provider.start(request).await,
                None => Err(ProviderPortError::Unavailable),
            },
            ProviderRoute::CustomModel(_) => match &self.custom {
                Some(provider) => provider.start(request).await,
                None => Err(ProviderPortError::InvalidRequest {
                    field: "custom_model_unavailable",
                }),
            },
            ProviderRoute::SdkGatewayModel(_) => match &self.sdk_gateway {
                Some(provider) => provider.start(request).await,
                None => Err(ProviderPortError::InvalidRequest {
                    field: "sdk_gateway_unavailable",
                }),
            },
            ProviderRoute::PackageOpenAi => self.package_openai.start(request).await,
            ProviderRoute::Managed => match &self.managed {
                Some(provider) => provider.start(request).await,
                None => Err(ProviderPortError::Unavailable),
            },
            ProviderRoute::RemoteAgUi(_) => match &self.remote_agui {
                Some(provider) => provider.start(request).await,
                None => Err(ProviderPortError::Unavailable),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use openbot_application::{ProviderEvent, ProviderMessage, ProviderMessageRole};

    use super::*;

    struct CountingProvider {
        id: &'static str,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl ProviderAdapter for CountingProvider {
        async fn start(
            &self,
            _request: ProviderRequest,
        ) -> Result<Box<dyn ProviderSession>, ProviderPortError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(OneEvent(Some(ProviderEvent::ResponseStarted {
                response_id: self.id.to_owned(),
            }))))
        }
    }

    struct OneEvent(Option<ProviderEvent>);

    #[async_trait]
    impl ProviderSession for OneEvent {
        async fn next_event(&mut self) -> Result<Option<ProviderEvent>, ProviderPortError> {
            Ok(self.0.take())
        }
    }

    fn request(route: ProviderRoute) -> ProviderRequest {
        ProviderRequest {
            route,
            messages: vec![ProviderMessage {
                role: ProviderMessageRole::User,
                content: "hello".to_owned(),
                tool_call_id: None,
                tool_name: None,
                tool_calls: Vec::new(),
            }],
            tools: Vec::new(),
            max_output_tokens: None,
            rate_card: None,
            cost_cap: None,
        }
    }

    #[tokio::test]
    async fn authoritative_route_selects_exactly_one_adapter() {
        let package = Arc::new(CountingProvider {
            id: "package",
            calls: AtomicUsize::new(0),
        });
        let managed = Arc::new(CountingProvider {
            id: "managed",
            calls: AtomicUsize::new(0),
        });
        let router = ProviderRouter::new(package.clone(), Some(managed.clone()));
        let mut package_session = router
            .start(request(ProviderRoute::PackageOpenAi))
            .await
            .unwrap();
        let mut managed_session = router.start(request(ProviderRoute::Managed)).await.unwrap();
        assert!(matches!(
            package_session.next_event().await.unwrap(),
            Some(ProviderEvent::ResponseStarted { response_id }) if response_id == "package"
        ));
        assert!(matches!(
            managed_session.next_event().await.unwrap(),
            Some(ProviderEvent::ResponseStarted { response_id }) if response_id == "managed"
        ));
        assert_eq!(package.calls.load(Ordering::SeqCst), 1);
        assert_eq!(managed.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn missing_managed_adapter_never_falls_back_to_package_openai() {
        let package = Arc::new(CountingProvider {
            id: "package",
            calls: AtomicUsize::new(0),
        });
        let router = ProviderRouter::new(package.clone(), None);
        assert!(matches!(
            router.start(request(ProviderRoute::Managed)).await,
            Err(ProviderPortError::Unavailable)
        ));
        assert_eq!(package.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn sdk_gateway_route_fails_closed_with_sdk_gateway_unavailable() {
        use openbot_application::{
            RunExecutionLease, RunModelCredentialPolicy, RunModelDatasetInitialOrigin,
            RunModelDatasetSnapshot, RunModelV2Snapshot, SdkGatewayRunBinding,
        };
        use openbot_contracts::auth::AuthGeneration;
        use openbot_contracts::ids::{ActorId, BotId, DeploymentId, RunId, TenantId, ThreadId};
        use openbot_contracts::sdk_gateway_model_catalog::SdkGatewayModelProtocol;
        use openbot_contracts::versioned_model_selection::{
            ModelSelectionIntentSource, RunModelSelectionV2,
        };
        use openbot_domain::thread::FencingToken;

        let package = Arc::new(CountingProvider {
            id: "package",
            calls: AtomicUsize::new(0),
        });
        let router = ProviderRouter::new(package.clone(), None);
        let lease = RunExecutionLease::new(
            RunId::new("run-1"),
            ThreadId::new("550e8400-e29b-41d4-a716-446655440000"),
            BotId::new("bot-1"),
            ActorId::new("actor-1"),
            FencingToken::new(1).unwrap(),
            0,
        )
        .unwrap();
        let selection = RunModelSelectionV2::new(
            ModelSelectionIntentSource::SdkGateway,
            "01234567-89ab-4def-8123-456789abcdef".to_owned(),
            2,
            "sdk_gateway:01234567-89ab-4def-8123-456789abcdef:claude-sonnet".to_owned(),
            3,
        )
        .unwrap();
        let dataset = RunModelDatasetSnapshot::new(
            "dataset-1".to_owned(),
            1,
            RunModelDatasetInitialOrigin::DesktopCanary,
            time::OffsetDateTime::UNIX_EPOCH,
        )
        .unwrap();
        let snapshot = RunModelV2Snapshot::new(
            selection,
            dataset,
            RunModelCredentialPolicy::SdkGatewayStrictTokenV1,
        )
        .unwrap();
        let binding = SdkGatewayRunBinding::from_verified_v2_snapshot(
            &lease,
            DeploymentId::new("dep"),
            TenantId::new("ten"),
            AuthGeneration::new(1),
            snapshot,
            "acct-1".to_owned(),
            SdkGatewayModelProtocol::AnthropicMessages,
            "https://gateway.example.test".to_owned(),
            "claude-sonnet".to_owned(),
        )
        .unwrap();
        assert_eq!(
            router
                .start(request(ProviderRoute::SdkGatewayModel(binding.clone())))
                .await
                .err(),
            Some(ProviderPortError::InvalidRequest {
                field: "sdk_gateway_unavailable",
            })
        );
        assert_eq!(package.calls.load(Ordering::SeqCst), 0);

        let sdk = Arc::new(CountingProvider {
            id: "sdk-gateway",
            calls: AtomicUsize::new(0),
        });
        let router_with_sdk = router.with_sdk_gateway(sdk.clone());
        let mut sdk_session = router_with_sdk
            .start(request(ProviderRoute::SdkGatewayModel(binding)))
            .await
            .unwrap();
        assert!(matches!(
            sdk_session.next_event().await.unwrap(),
            Some(ProviderEvent::ResponseStarted { response_id }) if response_id == "sdk-gateway"
        ));
        assert_eq!(sdk.calls.load(Ordering::SeqCst), 1);
        assert_eq!(package.calls.load(Ordering::SeqCst), 0);
    }
}

#[cfg(test)]
#[path = "provider_extension_tests.rs"]
mod provider_extension_tests;
