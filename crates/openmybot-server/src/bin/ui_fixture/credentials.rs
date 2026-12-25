//! The credential UI fixture uses the production PostgreSQL/Vault port when the explicit isolated
//! PG fixture mode is enabled. Memory mode remains unavailable instead of pretending to save keys.

use openmybot_application::credential_admin::{
    CredentialAdministration, NoCredentialAdministration,
};
use openmybot_contracts::ids::{DeploymentId, TenantId};
use openmybot_domain::vault::{KeyVersion, SecretBytes, WrappingKey};
use openmybot_infra::credential_admin::PostgresCredentialAdministration;
use openmybot_infra::mcp::SafeRmcpClient;
use openmybot_infra::mcp_catalog::PostgresMcpCatalog;
use openmybot_infra::mcp_connections::PostgresMcpConnections;
use openmybot_infra::mcp_oauth::McpOAuthClient;
use openmybot_infra::net::safe_http::{EgressPolicy, SafeDialer, SchemePolicy};
use openmybot_infra::vault::CredentialRecordVault;
use std::sync::Arc;

pub(super) fn assemble(
    probe: Option<&super::PostgresApprovalProbe>,
) -> Result<Arc<dyn CredentialAdministration>, Box<dyn std::error::Error>> {
    let Some(probe) = probe else {
        return Ok(Arc::new(NoCredentialAdministration));
    };
    let pool = probe.pool.clone();
    let vault = CredentialRecordVault::single_key(
        TenantId::new(super::FIXTURE_TENANT),
        KeyVersion::new(1),
        WrappingKey::from_bytes(vec![0x65; 32])?,
    );
    let catalog = Arc::new(PostgresMcpCatalog::new(
        pool.clone(),
        SafeRmcpClient::new(
            SafeDialer::new(EgressPolicy::default()),
            SchemePolicy::HttpsOnly,
            None,
        ),
        super::FIXTURE_APPROVAL_AUDIT_KEY.to_vec(),
    )?);
    let mcp = Arc::new(PostgresMcpConnections::new(
        pool.clone(),
        vault.clone(),
        McpOAuthClient::new(
            SafeDialer::new(EgressPolicy::default()),
            SchemePolicy::HttpsOnly,
        ),
        catalog,
        DeploymentId::new(super::FIXTURE_DEPLOYMENT),
        TenantId::new(super::FIXTURE_TENANT),
        vec![0x67; 32],
        super::FIXTURE_APPROVAL_AUDIT_KEY.to_vec(),
        None,
        None,
        SchemePolicy::HttpsOnly,
        openmybot_infra::recovery_control::RecoveryReadGate::outside_recovery_domain(
            &pool,
            &openmybot_contracts::ids::DeploymentId::new("outside"),
            &openmybot_contracts::ids::TenantId::new("outside"),
        ),
    )?);
    Ok(Arc::new(
        PostgresCredentialAdministration::new(
            pool,
            vault,
            DeploymentId::new(super::FIXTURE_DEPLOYMENT),
            TenantId::new(super::FIXTURE_TENANT),
            SecretBytes::new(super::FIXTURE_APPROVAL_AUDIT_KEY.to_vec()),
            mcp,
        )?
        .with_model_reference("openai".to_owned(), "fixture-default-model".to_owned())?,
    ))
}
