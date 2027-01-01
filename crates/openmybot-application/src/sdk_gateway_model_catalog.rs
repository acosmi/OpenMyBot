//! Application port and use cases for the persisted SDK gateway model catalog (spec revision R489).

use async_trait::async_trait;
use openmybot_contracts::auth::{AuthContext, Role};
use openmybot_contracts::error::AppError;
use openmybot_contracts::sdk_gateway_model_catalog::{
    GetSdkGatewayQuotaSummary, RefreshSdkGatewayModelCatalog, SdkGatewayModelCatalogPage,
    SdkGatewayModelCatalogPageRequest, SdkGatewayModelCatalogRefresh,
    SdkGatewayQuotaSummaryResponse, SdkGatewayWindowContinuePreferenceResponse,
    SetSdkGatewayWindowContinuePreferenceRequest,
};

/// Closed port errors for SDK gateway model catalog refresh and listing; never carry upstream bodies or SQL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdkGatewayModelCatalogError {
    /// Request failed closed shape or query validation.
    InvalidInput {
        /// Stable field label (`"connection_id"`, `"expected_connection_revision"`, or `"query"`).
        field: &'static str,
    },
    /// Connection does not exist, belongs to another actor, or is not currently operable.
    NotVisible,
    /// Connection revision drifted or connection transitioned out of `ready` during refresh.
    Conflict,
    /// Upstream gateway returned 5xx, malformed inventory, >1000 items, or duplicate model IDs while connection remained operable.
    VendorFailure,
    /// Fence refused, authority/database unavailable, or returned inventory violated invariants.
    Unavailable,
    /// Catalog write transaction COMMIT acknowledgement was lost.
    CommitUnknown,
}

impl SdkGatewayModelCatalogError {
    pub(crate) const fn into_app_error(self) -> AppError {
        match self {
            Self::InvalidInput { field } => AppError::MalformedPayload { field },
            Self::NotVisible => AppError::NotVisible,
            Self::Conflict => AppError::RequestConflict {
                resource: "sdk_gateway_connection",
            },
            Self::VendorFailure => AppError::VendorFailure {
                vendor: "sdk_gateway",
            },
            Self::Unavailable => unavailable(),
            Self::CommitUnknown => AppError::ReconciliationRequired { accepted: true },
        }
    }
}

const fn unavailable() -> AppError {
    AppError::DependencyUnavailable {
        dependency: "sdk_gateway_model_catalog",
    }
}

/// Port for persisted SDK gateway model catalog refresh and read-only listing.
#[async_trait]
pub trait SdkGatewayModelCatalog: Send + Sync {
    /// Refresh one operable SDK gateway connection's persisted model catalog inventory.
    async fn refresh(
        &self,
        auth: &AuthContext,
        input: &RefreshSdkGatewayModelCatalog,
    ) -> Result<SdkGatewayModelCatalogRefresh, SdkGatewayModelCatalogError>;

    /// List one page of the current actor's persisted SDK gateway model catalog without outbound traffic.
    async fn list(
        &self,
        auth: &AuthContext,
        request: &SdkGatewayModelCatalogPageRequest,
    ) -> Result<SdkGatewayModelCatalogPage, SdkGatewayModelCatalogError>;

    /// Query one operable SDK gateway connection's read-only quota summary (`spec revision R492`).
    async fn get_quota_summary(
        &self,
        auth: &AuthContext,
        input: &GetSdkGatewayQuotaSummary,
    ) -> Result<SdkGatewayQuotaSummaryResponse, SdkGatewayModelCatalogError>;

    /// Update one operable SDK gateway connection's 5-hour window soft-continue preference (`spec revision R496`).
    async fn set_window_continue_preference(
        &self,
        auth: &AuthContext,
        input: &SetSdkGatewayWindowContinuePreferenceRequest,
    ) -> Result<SdkGatewayWindowContinuePreferenceResponse, SdkGatewayModelCatalogError>;
}

/// Fail-closed placeholder for hosts that do not assemble SDK gateway model catalog support.
pub struct NoSdkGatewayModelCatalog;

#[async_trait]
impl SdkGatewayModelCatalog for NoSdkGatewayModelCatalog {
    async fn refresh(
        &self,
        _auth: &AuthContext,
        _input: &RefreshSdkGatewayModelCatalog,
    ) -> Result<SdkGatewayModelCatalogRefresh, SdkGatewayModelCatalogError> {
        Err(SdkGatewayModelCatalogError::Unavailable)
    }

    async fn list(
        &self,
        _auth: &AuthContext,
        _request: &SdkGatewayModelCatalogPageRequest,
    ) -> Result<SdkGatewayModelCatalogPage, SdkGatewayModelCatalogError> {
        Err(SdkGatewayModelCatalogError::Unavailable)
    }

    async fn get_quota_summary(
        &self,
        _auth: &AuthContext,
        _input: &GetSdkGatewayQuotaSummary,
    ) -> Result<SdkGatewayQuotaSummaryResponse, SdkGatewayModelCatalogError> {
        Err(SdkGatewayModelCatalogError::Unavailable)
    }

    async fn set_window_continue_preference(
        &self,
        _auth: &AuthContext,
        _input: &SetSdkGatewayWindowContinuePreferenceRequest,
    ) -> Result<SdkGatewayWindowContinuePreferenceResponse, SdkGatewayModelCatalogError> {
        Err(SdkGatewayModelCatalogError::Unavailable)
    }
}

fn require_actor(auth: &AuthContext) -> Result<(), AppError> {
    if !(auth.has_role(Role::User) || auth.has_role(Role::Admin)) {
        return Err(AppError::NotVisible);
    }
    Ok(())
}

/// Refresh one operable SDK gateway connection's model catalog inventory.
pub async fn refresh_sdk_gateway_model_catalog(
    port: Option<&dyn SdkGatewayModelCatalog>,
    auth: &AuthContext,
    input: RefreshSdkGatewayModelCatalog,
) -> Result<SdkGatewayModelCatalogRefresh, AppError> {
    let port = port.ok_or_else(unavailable)?;
    require_actor(auth)?;
    if !input.has_valid_connection_id() {
        return Err(AppError::MalformedPayload {
            field: "connection_id",
        });
    }
    if input.expected_connection_revision <= 0 {
        return Err(AppError::MalformedPayload {
            field: "expected_connection_revision",
        });
    }
    let receipt = port
        .refresh(auth, &input)
        .await
        .map_err(SdkGatewayModelCatalogError::into_app_error)?;
    if !receipt.is_valid() {
        return Err(unavailable());
    }
    Ok(receipt)
}

/// List one page of the current actor's persisted SDK gateway model catalog.
pub async fn list_sdk_gateway_model_catalog(
    port: Option<&dyn SdkGatewayModelCatalog>,
    auth: &AuthContext,
    request: SdkGatewayModelCatalogPageRequest,
) -> Result<SdkGatewayModelCatalogPage, AppError> {
    let port = port.ok_or_else(unavailable)?;
    require_actor(auth)?;
    if !request.is_valid() {
        return Err(AppError::MalformedPayload { field: "query" });
    }
    let page = port
        .list(auth, &request)
        .await
        .map_err(SdkGatewayModelCatalogError::into_app_error)?;
    if !page.is_valid() {
        return Err(unavailable());
    }
    Ok(page)
}

/// Query one operable SDK gateway connection's read-only quota summary (`spec revision R492`).
pub async fn get_sdk_gateway_quota_summary(
    port: Option<&dyn SdkGatewayModelCatalog>,
    auth: &AuthContext,
    input: GetSdkGatewayQuotaSummary,
) -> Result<SdkGatewayQuotaSummaryResponse, AppError> {
    let port = port.ok_or_else(unavailable)?;
    require_actor(auth)?;
    if !input.is_valid() {
        return Err(AppError::MalformedPayload {
            field: "connection_id",
        });
    }
    let summary = port
        .get_quota_summary(auth, &input)
        .await
        .map_err(SdkGatewayModelCatalogError::into_app_error)?;
    if !summary.is_valid() {
        return Err(unavailable());
    }
    Ok(summary)
}

/// Update one operable SDK gateway connection's 5-hour window soft-continue preference (`spec revision R496`).
pub async fn set_sdk_gateway_window_continue_preference(
    port: Option<&dyn SdkGatewayModelCatalog>,
    auth: &AuthContext,
    input: SetSdkGatewayWindowContinuePreferenceRequest,
) -> Result<SdkGatewayWindowContinuePreferenceResponse, AppError> {
    let port = port.ok_or_else(unavailable)?;
    require_actor(auth)?;
    if !input.is_valid() {
        return Err(AppError::MalformedPayload {
            field: "connection_id",
        });
    }
    let response = port
        .set_window_continue_preference(auth, &input)
        .await
        .map_err(SdkGatewayModelCatalogError::into_app_error)?;
    if !response.is_valid() {
        return Err(unavailable());
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use openmybot_contracts::auth::{AuthContextBuilder, AuthGeneration};
    use openmybot_contracts::ids::{ActorId, DeploymentId, TenantId};
    use openmybot_contracts::model_connections::ModelConnectionSource;
    use openmybot_contracts::sdk_gateway_model_catalog::{
        SdkGatewayModelCatalogEntry, SdkGatewayModelProtocol,
    };

    use super::*;

    const CONN: &str = "01234567-89ab-4def-8123-456789abcdef";

    fn user_auth() -> AuthContext {
        AuthContextBuilder::from_verified_session(
            DeploymentId::new("dep"),
            TenantId::new("ten"),
            ActorId::new("owner-1"),
            AuthGeneration::new(1),
            false,
        )
        .with_roles([Role::User])
        .build()
    }

    fn roleless_auth() -> AuthContext {
        AuthContextBuilder::from_verified_session(
            DeploymentId::new("dep"),
            TenantId::new("ten"),
            ActorId::new("owner-1"),
            AuthGeneration::new(1),
            false,
        )
        .build()
    }

    struct StubCatalog {
        refresh_result: Result<SdkGatewayModelCatalogRefresh, SdkGatewayModelCatalogError>,
        list_result: Result<SdkGatewayModelCatalogPage, SdkGatewayModelCatalogError>,
        quota_summary_result: Result<SdkGatewayQuotaSummaryResponse, SdkGatewayModelCatalogError>,
        window_continue_pref_result:
            Result<SdkGatewayWindowContinuePreferenceResponse, SdkGatewayModelCatalogError>,
        calls: Mutex<usize>,
    }

    #[async_trait]
    impl SdkGatewayModelCatalog for StubCatalog {
        async fn refresh(
            &self,
            _auth: &AuthContext,
            _input: &RefreshSdkGatewayModelCatalog,
        ) -> Result<SdkGatewayModelCatalogRefresh, SdkGatewayModelCatalogError> {
            *self.calls.lock().unwrap() += 1;
            self.refresh_result.clone()
        }

        async fn list(
            &self,
            _auth: &AuthContext,
            _request: &SdkGatewayModelCatalogPageRequest,
        ) -> Result<SdkGatewayModelCatalogPage, SdkGatewayModelCatalogError> {
            *self.calls.lock().unwrap() += 1;
            self.list_result.clone()
        }

        async fn get_quota_summary(
            &self,
            _auth: &AuthContext,
            _input: &GetSdkGatewayQuotaSummary,
        ) -> Result<SdkGatewayQuotaSummaryResponse, SdkGatewayModelCatalogError> {
            *self.calls.lock().unwrap() += 1;
            self.quota_summary_result.clone()
        }

        async fn set_window_continue_preference(
            &self,
            _auth: &AuthContext,
            _input: &SetSdkGatewayWindowContinuePreferenceRequest,
        ) -> Result<SdkGatewayWindowContinuePreferenceResponse, SdkGatewayModelCatalogError>
        {
            *self.calls.lock().unwrap() += 1;
            self.window_continue_pref_result.clone()
        }
    }

    #[tokio::test]
    async fn unassembled_host_returns_503_before_input_validation_and_assembled_validates_boundaries()
     {
        let auth = user_auth();
        assert_eq!(
            refresh_sdk_gateway_model_catalog(
                None,
                &auth,
                RefreshSdkGatewayModelCatalog {
                    connection_id: "invalid".to_owned(),
                    expected_connection_revision: 0,
                },
            )
            .await,
            Err(AppError::DependencyUnavailable {
                dependency: "sdk_gateway_model_catalog",
            })
        );
        assert_eq!(
            list_sdk_gateway_model_catalog(
                None,
                &auth,
                SdkGatewayModelCatalogPageRequest {
                    cursor: Some("bad".to_owned()),
                },
            )
            .await,
            Err(AppError::DependencyUnavailable {
                dependency: "sdk_gateway_model_catalog",
            })
        );
        assert_eq!(
            get_sdk_gateway_quota_summary(
                None,
                &auth,
                GetSdkGatewayQuotaSummary {
                    connection_id: "invalid".to_owned(),
                },
            )
            .await,
            Err(AppError::DependencyUnavailable {
                dependency: "sdk_gateway_model_catalog",
            })
        );

        let stub = StubCatalog {
            refresh_result: Ok(SdkGatewayModelCatalogRefresh {
                connection_id: CONN.to_owned(),
                connection_revision: 2,
                total: 1,
                added: 1,
                changed: 0,
                retired: 0,
                rejected: 0,
            }),
            list_result: Ok(SdkGatewayModelCatalogPage {
                models: vec![SdkGatewayModelCatalogEntry {
                    source: ModelConnectionSource::SdkGateway,
                    connection_id: CONN.to_owned(),
                    connection_revision: 2,
                    model_id: format!("sdk_gateway:{CONN}:claude-sonnet"),
                    catalog_revision: 1,
                    name: "Claude Sonnet".to_owned(),
                    protocol: SdkGatewayModelProtocol::AnthropicMessages,
                    model: "claude-sonnet".to_owned(),
                    image_input: None,
                    enabled: true,
                    free_pool_eligible: Some(true),
                    supported_thinking_efforts: None,
                    default_thinking_effort: None,
                    vendor_brand: None,
                }],
                next_cursor: None,
            }),
            quota_summary_result: Ok(SdkGatewayQuotaSummaryResponse {
                schema_version: 1,
                connection_id: CONN.to_owned(),
                free_total_etu: 1200,
                credit_unit: Some("OFFICIAL_CNY".to_owned()),
                subscription_pool: None,
                free_pool: None,
                window_limits: None,
                window_five_hour_continue_enabled: None,
            }),
            window_continue_pref_result: Ok(SdkGatewayWindowContinuePreferenceResponse {
                connection_id: CONN.to_owned(),
                enabled: false,
            }),
            calls: Mutex::new(0),
        };

        assert_eq!(
            refresh_sdk_gateway_model_catalog(
                Some(&stub),
                &roleless_auth(),
                RefreshSdkGatewayModelCatalog {
                    connection_id: CONN.to_owned(),
                    expected_connection_revision: 2,
                },
            )
            .await,
            Err(AppError::NotVisible)
        );
        assert_eq!(
            refresh_sdk_gateway_model_catalog(
                Some(&stub),
                &auth,
                RefreshSdkGatewayModelCatalog {
                    connection_id: "not-a-uuid".to_owned(),
                    expected_connection_revision: 2,
                },
            )
            .await,
            Err(AppError::MalformedPayload {
                field: "connection_id",
            })
        );
        assert_eq!(
            refresh_sdk_gateway_model_catalog(
                Some(&stub),
                &auth,
                RefreshSdkGatewayModelCatalog {
                    connection_id: CONN.to_owned(),
                    expected_connection_revision: 0,
                },
            )
            .await,
            Err(AppError::MalformedPayload {
                field: "expected_connection_revision",
            })
        );
        assert_eq!(
            list_sdk_gateway_model_catalog(
                Some(&stub),
                &auth,
                SdkGatewayModelCatalogPageRequest {
                    cursor: Some("not-hex".to_owned()),
                },
            )
            .await,
            Err(AppError::MalformedPayload { field: "query" })
        );
        assert_eq!(
            get_sdk_gateway_quota_summary(
                Some(&stub),
                &roleless_auth(),
                GetSdkGatewayQuotaSummary {
                    connection_id: CONN.to_owned(),
                },
            )
            .await,
            Err(AppError::NotVisible)
        );
        assert_eq!(
            get_sdk_gateway_quota_summary(
                Some(&stub),
                &auth,
                GetSdkGatewayQuotaSummary {
                    connection_id: "not-a-uuid".to_owned(),
                },
            )
            .await,
            Err(AppError::MalformedPayload {
                field: "connection_id",
            })
        );
        assert_eq!(
            set_sdk_gateway_window_continue_preference(
                None,
                &auth,
                SetSdkGatewayWindowContinuePreferenceRequest {
                    connection_id: "invalid".to_owned(),
                    enabled: true,
                },
            )
            .await,
            Err(AppError::DependencyUnavailable {
                dependency: "sdk_gateway_model_catalog",
            })
        );
        assert_eq!(
            set_sdk_gateway_window_continue_preference(
                Some(&stub),
                &roleless_auth(),
                SetSdkGatewayWindowContinuePreferenceRequest {
                    connection_id: CONN.to_owned(),
                    enabled: true,
                },
            )
            .await,
            Err(AppError::NotVisible)
        );
        assert_eq!(
            set_sdk_gateway_window_continue_preference(
                Some(&stub),
                &auth,
                SetSdkGatewayWindowContinuePreferenceRequest {
                    connection_id: "not-a-uuid".to_owned(),
                    enabled: true,
                },
            )
            .await,
            Err(AppError::MalformedPayload {
                field: "connection_id",
            })
        );
        assert_eq!(*stub.calls.lock().unwrap(), 0);
        let pref = set_sdk_gateway_window_continue_preference(
            Some(&stub),
            &auth,
            SetSdkGatewayWindowContinuePreferenceRequest {
                connection_id: CONN.to_owned(),
                enabled: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            pref,
            SdkGatewayWindowContinuePreferenceResponse {
                connection_id: CONN.to_owned(),
                enabled: false,
            }
        );
        *stub.calls.lock().unwrap() = 0;

        let refreshed = refresh_sdk_gateway_model_catalog(
            Some(&stub),
            &auth,
            RefreshSdkGatewayModelCatalog {
                connection_id: CONN.to_owned(),
                expected_connection_revision: 2,
            },
        )
        .await
        .unwrap();
        assert_eq!(refreshed.total, 1);

        let listed = list_sdk_gateway_model_catalog(
            Some(&stub),
            &auth,
            SdkGatewayModelCatalogPageRequest { cursor: None },
        )
        .await
        .unwrap();
        assert_eq!(listed.models.len(), 1);
        assert_eq!(listed.models[0].free_pool_eligible, Some(true));

        let quota = get_sdk_gateway_quota_summary(
            Some(&stub),
            &auth,
            GetSdkGatewayQuotaSummary {
                connection_id: CONN.to_owned(),
            },
        )
        .await
        .unwrap();
        assert_eq!(quota.free_total_etu, 1200);
        assert_eq!(*stub.calls.lock().unwrap(), 3);
    }

    #[test]
    fn error_mappings_match_closed_http_contracts() {
        assert_eq!(
            SdkGatewayModelCatalogError::Conflict.into_app_error(),
            AppError::RequestConflict {
                resource: "sdk_gateway_connection",
            }
        );
        assert_eq!(
            SdkGatewayModelCatalogError::VendorFailure.into_app_error(),
            AppError::VendorFailure {
                vendor: "sdk_gateway",
            }
        );
        assert_eq!(
            SdkGatewayModelCatalogError::NotVisible.into_app_error(),
            AppError::NotVisible
        );
    }
}
