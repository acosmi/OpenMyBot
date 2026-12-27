//! Application port and use-case dispatch for Desktop Local SDK gateway login, connection listing,
//! and local disconnect (`spec revision R490`).

use async_trait::async_trait;
use openmybot_contracts::auth::{AuthContext, Role};
use openmybot_contracts::error::AppError;
use openmybot_contracts::sdk_gateway_login::{
    BeginSdkGatewayLogin, DisconnectSdkGatewayConnection, SdkGatewayConnectionList,
    SdkGatewayDisconnected, SdkGatewayLogin, valid_sdk_gateway_uuid,
};

const fn unavailable() -> AppError {
    AppError::DependencyUnavailable {
        dependency: "sdk_gateway_login",
    }
}

fn require_actor(auth: &AuthContext) -> Result<(), AppError> {
    if !(auth.has_role(Role::User) || auth.has_role(Role::Admin)) {
        return Err(AppError::NotVisible);
    }
    Ok(())
}

/// Port for Desktop Local SDK gateway login orchestration, connection listing, and disconnect.
#[async_trait]
pub trait SdkGatewayLoginAdministration: Send + Sync {
    /// Start one host-memory login task for the current authenticated actor.
    async fn begin_login(
        &self,
        auth: &AuthContext,
        input: BeginSdkGatewayLogin,
    ) -> Result<SdkGatewayLogin, AppError>;

    /// Statelessly warm the Desktop Local SDK gateway connection without creating an attempt,
    /// caching metadata, or launching a browser (`spec revision R495`).
    async fn prewarm_login(&self, auth: &AuthContext) -> Result<(), AppError>;

    /// Poll one host-memory login task owned by the current actor.
    async fn get_login(
        &self,
        auth: &AuthContext,
        login_id: String,
    ) -> Result<SdkGatewayLogin, AppError>;

    /// Cancel one in-flight login task owned by the current actor (no-op on terminal states).
    async fn cancel_login(
        &self,
        auth: &AuthContext,
        login_id: String,
    ) -> Result<SdkGatewayLogin, AppError>;

    /// List up to 100 non-deleted SDK gateway connections owned by the current actor.
    async fn list_connections(
        &self,
        auth: &AuthContext,
    ) -> Result<SdkGatewayConnectionList, AppError>;

    /// Locally disconnect one SDK gateway connection in a single transaction without Vault access.
    async fn disconnect_connection(
        &self,
        auth: &AuthContext,
        input: DisconnectSdkGatewayConnection,
    ) -> Result<SdkGatewayDisconnected, AppError>;
}

/// Fail-closed placeholder for hosts that do not assemble Desktop Local SDK gateway login.
pub struct NoSdkGatewayLoginAdministration;

#[async_trait]
impl SdkGatewayLoginAdministration for NoSdkGatewayLoginAdministration {
    async fn begin_login(
        &self,
        _auth: &AuthContext,
        _input: BeginSdkGatewayLogin,
    ) -> Result<SdkGatewayLogin, AppError> {
        Err(unavailable())
    }

    async fn prewarm_login(&self, _auth: &AuthContext) -> Result<(), AppError> {
        Err(unavailable())
    }

    async fn get_login(
        &self,
        _auth: &AuthContext,
        _login_id: String,
    ) -> Result<SdkGatewayLogin, AppError> {
        Err(unavailable())
    }

    async fn cancel_login(
        &self,
        _auth: &AuthContext,
        _login_id: String,
    ) -> Result<SdkGatewayLogin, AppError> {
        Err(unavailable())
    }

    async fn list_connections(
        &self,
        _auth: &AuthContext,
    ) -> Result<SdkGatewayConnectionList, AppError> {
        Err(unavailable())
    }

    async fn disconnect_connection(
        &self,
        _auth: &AuthContext,
        _input: DisconnectSdkGatewayConnection,
    ) -> Result<SdkGatewayDisconnected, AppError> {
        Err(unavailable())
    }
}

/// Dispatch helper: begin a host-memory SDK gateway login task or fail closed (503).
pub async fn begin_sdk_gateway_login(
    port: Option<&dyn SdkGatewayLoginAdministration>,
    auth: &AuthContext,
    input: BeginSdkGatewayLogin,
) -> Result<SdkGatewayLogin, AppError> {
    let port = port.ok_or_else(unavailable)?;
    require_actor(auth)?;
    let trimmed = input
        .trimmed_name()
        .ok_or(AppError::MalformedPayload { field: "name" })?;
    let reply = port
        .begin_login(
            auth,
            BeginSdkGatewayLogin {
                name: trimmed.to_owned(),
            },
        )
        .await?;
    if !reply.is_valid() {
        return Err(unavailable());
    }
    Ok(reply)
}

/// Dispatch helper: statelessly warm the Desktop Local SDK gateway connection or fail closed (503).
pub async fn prewarm_sdk_gateway_login(
    port: Option<&dyn SdkGatewayLoginAdministration>,
    auth: &AuthContext,
) -> Result<(), AppError> {
    let port = port.ok_or_else(unavailable)?;
    require_actor(auth)?;
    port.prewarm_login(auth).await
}

/// Dispatch helper: poll a host-memory SDK gateway login task or fail closed (503).
pub async fn get_sdk_gateway_login(
    port: Option<&dyn SdkGatewayLoginAdministration>,
    auth: &AuthContext,
    login_id: String,
) -> Result<SdkGatewayLogin, AppError> {
    let port = port.ok_or_else(unavailable)?;
    require_actor(auth)?;
    if !valid_sdk_gateway_uuid(&login_id) {
        return Err(AppError::NotVisible);
    }
    let reply = port.get_login(auth, login_id).await?;
    if !reply.is_valid() {
        return Err(unavailable());
    }
    Ok(reply)
}

/// Dispatch helper: cancel a host-memory SDK gateway login task or fail closed (503).
pub async fn cancel_sdk_gateway_login(
    port: Option<&dyn SdkGatewayLoginAdministration>,
    auth: &AuthContext,
    login_id: String,
) -> Result<SdkGatewayLogin, AppError> {
    let port = port.ok_or_else(unavailable)?;
    require_actor(auth)?;
    if !valid_sdk_gateway_uuid(&login_id) {
        return Err(AppError::NotVisible);
    }
    let reply = port.cancel_login(auth, login_id).await?;
    if !reply.is_valid() {
        return Err(unavailable());
    }
    Ok(reply)
}

/// Dispatch helper: list the current actor's SDK gateway connections or fail closed (503).
pub async fn list_sdk_gateway_connections(
    port: Option<&dyn SdkGatewayLoginAdministration>,
    auth: &AuthContext,
) -> Result<SdkGatewayConnectionList, AppError> {
    let port = port.ok_or_else(unavailable)?;
    require_actor(auth)?;
    let list = port.list_connections(auth).await?;
    if !list.is_valid() {
        return Err(unavailable());
    }
    Ok(list)
}

/// Dispatch helper: locally disconnect one SDK gateway connection or fail closed (503).
pub async fn disconnect_sdk_gateway_connection(
    port: Option<&dyn SdkGatewayLoginAdministration>,
    auth: &AuthContext,
    input: DisconnectSdkGatewayConnection,
) -> Result<SdkGatewayDisconnected, AppError> {
    let port = port.ok_or_else(unavailable)?;
    require_actor(auth)?;
    if !input.has_valid_connection_id() {
        return Err(AppError::MalformedPayload {
            field: "connection_id",
        });
    }
    if input.expected_revision <= 0 {
        return Err(AppError::MalformedPayload {
            field: "expected_revision",
        });
    }
    let receipt = port.disconnect_connection(auth, input).await?;
    if !receipt.is_valid() {
        return Err(unavailable());
    }
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use openmybot_contracts::auth::{AuthContextBuilder, AuthGeneration};
    use openmybot_contracts::ids::{ActorId, DeploymentId, TenantId};
    use openmybot_contracts::sdk_gateway_login::{
        SdkGatewayLoginState, SdkGatewayVendorRevocation,
    };
    use time::OffsetDateTime;

    use super::*;

    const SAMPLE_UUID: &str = "01234567-89ab-7def-8123-456789abcdef";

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

    struct EchoPort;

    #[async_trait]
    impl SdkGatewayLoginAdministration for EchoPort {
        async fn begin_login(
            &self,
            _auth: &AuthContext,
            input: BeginSdkGatewayLogin,
        ) -> Result<SdkGatewayLogin, AppError> {
            assert!(matches!(input.name.as_str(), "Personal" | "Acosmi"));
            Ok(SdkGatewayLogin {
                login_id: SAMPLE_UUID.to_owned(),
                state: SdkGatewayLoginState::Starting,
                expires_at: OffsetDateTime::UNIX_EPOCH,
                connection_id: None,
            })
        }

        async fn prewarm_login(&self, _auth: &AuthContext) -> Result<(), AppError> {
            Ok(())
        }

        async fn get_login(
            &self,
            _auth: &AuthContext,
            login_id: String,
        ) -> Result<SdkGatewayLogin, AppError> {
            Ok(SdkGatewayLogin {
                login_id,
                state: SdkGatewayLoginState::Waiting,
                expires_at: OffsetDateTime::UNIX_EPOCH,
                connection_id: None,
            })
        }

        async fn cancel_login(
            &self,
            _auth: &AuthContext,
            login_id: String,
        ) -> Result<SdkGatewayLogin, AppError> {
            Ok(SdkGatewayLogin {
                login_id,
                state: SdkGatewayLoginState::Cancelled,
                expires_at: OffsetDateTime::UNIX_EPOCH,
                connection_id: None,
            })
        }

        async fn list_connections(
            &self,
            _auth: &AuthContext,
        ) -> Result<SdkGatewayConnectionList, AppError> {
            Ok(SdkGatewayConnectionList::default())
        }

        async fn disconnect_connection(
            &self,
            _auth: &AuthContext,
            input: DisconnectSdkGatewayConnection,
        ) -> Result<SdkGatewayDisconnected, AppError> {
            Ok(SdkGatewayDisconnected {
                connection_id: input.connection_id,
                vendor_revocation: SdkGatewayVendorRevocation::NotAttempted,
            })
        }
    }

    #[tokio::test]
    async fn validation_and_role_guards_hold_at_application_boundary() {
        let port = EchoPort;
        let auth = user_auth();
        let roleless = roleless_auth();

        assert_eq!(
            begin_sdk_gateway_login(
                Some(&port),
                &roleless,
                BeginSdkGatewayLogin {
                    name: "Personal".to_owned(),
                },
            )
            .await,
            Err(AppError::NotVisible)
        );
        assert_eq!(
            begin_sdk_gateway_login(
                Some(&port),
                &auth,
                BeginSdkGatewayLogin {
                    name: "bad\nname".to_owned(),
                },
            )
            .await,
            Err(AppError::MalformedPayload { field: "name" })
        );
        let defaulted = begin_sdk_gateway_login(
            Some(&port),
            &auth,
            BeginSdkGatewayLogin {
                name: "   ".to_owned(),
            },
        )
        .await
        .expect("blank name defaults to Acosmi");
        assert_eq!(defaulted.state, SdkGatewayLoginState::Starting);
        let started = begin_sdk_gateway_login(
            Some(&port),
            &auth,
            BeginSdkGatewayLogin {
                name: "  Personal  ".to_owned(),
            },
        )
        .await
        .expect("begin succeeds");
        assert_eq!(started.state, SdkGatewayLoginState::Starting);

        assert_eq!(
            prewarm_sdk_gateway_login(Some(&port), &roleless).await,
            Err(AppError::NotVisible)
        );
        assert_eq!(
            prewarm_sdk_gateway_login(None, &auth).await,
            Err(unavailable())
        );
        prewarm_sdk_gateway_login(Some(&port), &auth)
            .await
            .expect("prewarm succeeds");

        assert_eq!(
            get_sdk_gateway_login(Some(&port), &auth, "not-a-uuid".to_owned()).await,
            Err(AppError::NotVisible)
        );
        assert_eq!(
            cancel_sdk_gateway_login(Some(&port), &auth, "not-a-uuid".to_owned()).await,
            Err(AppError::NotVisible)
        );
        assert_eq!(
            disconnect_sdk_gateway_connection(
                Some(&port),
                &auth,
                DisconnectSdkGatewayConnection {
                    connection_id: "not-a-uuid".to_owned(),
                    expected_revision: 1,
                },
            )
            .await,
            Err(AppError::MalformedPayload {
                field: "connection_id",
            })
        );
        assert_eq!(
            disconnect_sdk_gateway_connection(
                Some(&port),
                &auth,
                DisconnectSdkGatewayConnection {
                    connection_id: SAMPLE_UUID.to_owned(),
                    expected_revision: 0,
                },
            )
            .await,
            Err(AppError::MalformedPayload {
                field: "expected_revision",
            })
        );
        let disconnected = disconnect_sdk_gateway_connection(
            Some(&port),
            &auth,
            DisconnectSdkGatewayConnection {
                connection_id: SAMPLE_UUID.to_owned(),
                expected_revision: 1,
            },
        )
        .await
        .expect("disconnect succeeds");
        assert_eq!(
            disconnected.vendor_revocation,
            SdkGatewayVendorRevocation::NotAttempted
        );
    }
}
