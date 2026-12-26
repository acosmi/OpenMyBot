use std::ops::Deref;
use std::sync::Arc;
use std::time::Duration;

use openmybot_contracts::auth::AuthContext;
use openmybot_contracts::sdk_gateway_login::{
    MAX_SDK_GATEWAY_CONNECTIONS, SdkGatewayConnectionList, SdkGatewayConnectionState,
    SdkGatewayConnectionSummary, SdkGatewayDisconnected, SdkGatewayVendorRevocation,
};
use openmybot_domain::audit::{
    event::{AuditEvent, AuditEventType},
    payload::{AuditFact, AuditIdentifier, AuditLabel, AuditPayload},
};
use openmybot_domain::vault::{SecretBytes, SecretKind, SecretPrincipal};
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::Instant;
use tokio_postgres::Row;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::Zeroize as _;
use zeroize::Zeroizing;

use crate::repo::audit::{append_event_in_transaction, next_event_coordinates};
use crate::vault::CredentialRecordVault;

pub(super) use super::shared::DetachedSession;
use super::shared::{
    self, AuthorityRowScope, BoundedCountWriter, OperationRow, SDK_GATEWAY_TABLES,
};
use super::{GatewayAuthorityError, Scope};

const SQL_TIMEOUT: Duration = Duration::from_secs(5);

fn row_scope(scope: &Scope) -> AuthorityRowScope<'_> {
    AuthorityRowScope {
        auth: &scope.auth,
        deployment: &scope.deployment,
        tenant: &scope.tenant,
        connection_id: scope.connection_id,
        expected_revision: scope.expected_revision,
        auth_generation: scope.auth_generation,
    }
}

/// Borrow the original shared eight permits; acquisition caller supplies one absolute subcap.
pub(super) async fn acquire_enrollment_session_permit(
    cancel: &CancellationToken,
    acquisition_deadline: Instant,
) -> Result<OwnedSemaphorePermit, GatewayAuthorityError> {
    shared::acquire_session_permit(cancel, acquisition_deadline)
        .await
        .map_err(Into::into)
}

async fn bounded_operation<T>(
    session: &Arc<DetachedSession>,
    cancel: &CancellationToken,
    deadline: Instant,
    future: impl std::future::Future<Output = Result<T, GatewayAuthorityError>>,
) -> Result<T, GatewayAuthorityError> {
    shared::bounded_operation(
        session,
        cancel,
        deadline,
        || GatewayAuthorityError::Cancelled,
        || GatewayAuthorityError::Timeout,
        |error| {
            matches!(
                error,
                GatewayAuthorityError::Cancelled
                    | GatewayAuthorityError::Timeout
                    | GatewayAuthorityError::Unavailable
                    | GatewayAuthorityError::CommitUnknown
            )
        },
        future,
    )
    .await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StoredTokenEnvelopeRef<'a> {
    schema_version: u8,
    connection_id: String,
    credential_generation: i64,
    auth_generation: i64,
    issuer: &'a str,
    account_id: &'a str,
    organization_id: Option<&'a str>,
    client_id: &'a str,
    tokens: StoredTokenRef<'a>,
}

#[derive(Serialize)]
struct StoredTokenRef<'a> {
    access_token: &'a str,
    refresh_token: &'a str,
    expires_at: &'a str,
    scope: &'a str,
    client_id: &'a str,
    server_url: &'a str,
}

#[derive(Default)]
struct SensitiveString(String);

impl<'de> Deserialize<'de> for SensitiveString {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self)
    }
}

impl Drop for SensitiveString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StoredTokenEnvelope {
    schema_version: u8,
    connection_id: SensitiveString,
    credential_generation: i64,
    auth_generation: i64,
    issuer: SensitiveString,
    account_id: SensitiveString,
    organization_id: Option<SensitiveString>,
    client_id: SensitiveString,
    tokens: StoredToken,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredToken {
    access_token: SensitiveString,
    refresh_token: SensitiveString,
    expires_at: SensitiveString,
    scope: SensitiveString,
    client_id: SensitiveString,
    server_url: SensitiveString,
}

pub(super) struct SensitiveTokens(acosmi::TokenSet);

impl SensitiveTokens {
    pub(super) fn new(tokens: acosmi::TokenSet) -> Self {
        Self(tokens)
    }

    pub(super) fn clone_plain(&self) -> acosmi::TokenSet {
        self.0.clone()
    }
}

impl Deref for SensitiveTokens {
    type Target = acosmi::TokenSet;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for SensitiveTokens {
    fn drop(&mut self) {
        self.0.access_token.zeroize();
        self.0.refresh_token.zeroize();
        self.0.expires_at.zeroize();
        self.0.scope.zeroize();
        self.0.client_id.zeroize();
        self.0.server_url.zeroize();
    }
}

pub(super) struct ConnectionRow {
    pub(super) credential_generation: i64,
    pub(super) state: String,
    pub(super) current_secret_id: Option<Uuid>,
    pub(super) pending_operation_id: Option<Uuid>,
}

pub(super) fn validate_token(
    tokens: &acosmi::TokenSet,
    scope: &Scope,
    generation: i64,
) -> Result<(), GatewayAuthorityError> {
    validate_token_shape(tokens, &scope.issuer, &scope.client_id)?;
    if generation <= 0 {
        return Err(GatewayAuthorityError::InvalidInput);
    }
    Ok(())
}

pub(super) fn validate_token_shape(
    tokens: &acosmi::TokenSet,
    issuer: &str,
    client_id: &str,
) -> Result<(), GatewayAuthorityError> {
    let valid_secret = |value: &str| {
        !value.is_empty()
            && value.len() <= 16_377
            && value.as_bytes().iter().all(u8::is_ascii_graphic)
    };
    let fields = tokens.scope.split_ascii_whitespace().collect::<Vec<_>>();
    if !valid_secret(&tokens.access_token)
        || !valid_secret(&tokens.refresh_token)
        || tokens.client_id != client_id
        || tokens.server_url != issuer
        || tokens.expires_at.is_empty()
        || tokens.expires_at.len() > 64
        || OffsetDateTime::parse(&tokens.expires_at, &Rfc3339).is_err()
        || tokens.scope.len() > 128
        || fields.len() != 2
        || fields.iter().filter(|value| **value == "ai").count() != 1
        || fields.iter().filter(|value| **value == "account").count() != 1
    {
        return Err(GatewayAuthorityError::InvalidInput);
    }
    Ok(())
}

fn principal(connection: Uuid) -> SecretPrincipal {
    shared::vault_service_principal(connection)
}

pub(super) fn seal_tokens(
    vault: &CredentialRecordVault,
    secret_id: Uuid,
    scope: &Scope,
    generation: i64,
    tokens: &acosmi::TokenSet,
) -> Result<String, GatewayAuthorityError> {
    validate_token(tokens, scope, generation)?;
    let envelope = StoredTokenEnvelopeRef {
        schema_version: 1,
        connection_id: scope.connection_id.to_string(),
        credential_generation: generation,
        auth_generation: scope.auth_generation,
        issuer: &scope.issuer,
        account_id: &scope.account_id,
        organization_id: scope.organization_id.as_deref(),
        client_id: &scope.client_id,
        tokens: StoredTokenRef {
            access_token: &tokens.access_token,
            refresh_token: &tokens.refresh_token,
            expires_at: &tokens.expires_at,
            scope: &tokens.scope,
            client_id: &tokens.client_id,
            server_url: &tokens.server_url,
        },
    };
    let mut count = BoundedCountWriter::new(65_536);
    serde_json::to_writer(&mut count, &envelope)
        .map_err(|_| GatewayAuthorityError::InvalidInput)?;
    let mut encoded = Zeroizing::new(Vec::with_capacity(count.bytes));
    let fixed_capacity = encoded.capacity();
    serde_json::to_writer(&mut *encoded, &envelope).map_err(|_| GatewayAuthorityError::Corrupt)?;
    if encoded.len() != count.bytes || encoded.capacity() != fixed_capacity {
        return Err(GatewayAuthorityError::Corrupt);
    }
    vault
        .seal(
            &secret_id,
            SecretKind::Model,
            SecretPrincipal::Actor(scope.auth.actor().clone()),
            principal(scope.connection_id),
            &SecretBytes::new(encoded.to_vec()),
        )
        .map_err(|_| GatewayAuthorityError::Corrupt)
}

pub(super) fn open_tokens(
    vault: &CredentialRecordVault,
    secret_id: Uuid,
    encrypted: &str,
    scope: &Scope,
    generation: i64,
) -> Result<SensitiveTokens, GatewayAuthorityError> {
    open_tokens_at_auth_generation(
        vault,
        secret_id,
        encrypted,
        scope,
        generation,
        scope.auth_generation,
    )
}

// Normal readers always supply the current generation. The confirmation transaction
// also authenticates the locked historical generation as data before resealing it.
fn open_tokens_at_auth_generation(
    vault: &CredentialRecordVault,
    secret_id: Uuid,
    encrypted: &str,
    scope: &Scope,
    generation: i64,
    expected_auth_generation: i64,
) -> Result<SensitiveTokens, GatewayAuthorityError> {
    let opened = vault
        .open(
            &secret_id,
            SecretKind::Model,
            SecretPrincipal::Actor(scope.auth.actor().clone()),
            principal(scope.connection_id),
            encrypted,
        )
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    if opened.needs_migration() {
        return Err(GatewayAuthorityError::Corrupt);
    }
    let plaintext = opened.into_secret();
    if plaintext.expose().len() > 65_536 {
        return Err(GatewayAuthorityError::Corrupt);
    }
    let mut stored: StoredTokenEnvelope =
        serde_json::from_slice(plaintext.expose()).map_err(|_| GatewayAuthorityError::Corrupt)?;
    if stored.schema_version != 1
        || stored.connection_id.0.as_str() != scope.connection_id.to_string()
        || stored.credential_generation != generation
        || stored.auth_generation != expected_auth_generation
        || stored.issuer.0.as_str() != scope.issuer
        || stored.account_id.0.as_str() != scope.account_id
        || stored
            .organization_id
            .as_ref()
            .map(|value| value.0.as_str())
            != scope.organization_id.as_deref()
        || stored.client_id.0.as_str() != scope.client_id
        || stored.tokens.client_id.0.as_str() != stored.client_id.0.as_str()
        || stored.tokens.server_url.0.as_str() != stored.issuer.0.as_str()
    {
        return Err(GatewayAuthorityError::Corrupt);
    }
    let tokens = SensitiveTokens(acosmi::TokenSet {
        access_token: std::mem::take(&mut stored.tokens.access_token.0),
        refresh_token: std::mem::take(&mut stored.tokens.refresh_token.0),
        expires_at: std::mem::take(&mut stored.tokens.expires_at.0),
        scope: std::mem::take(&mut stored.tokens.scope.0),
        client_id: std::mem::take(&mut stored.tokens.client_id.0),
        server_url: std::mem::take(&mut stored.tokens.server_url.0),
    });
    validate_token(&tokens, scope, generation)?;
    Ok(tokens)
}

pub(super) async fn load_connection(
    session: &Arc<DetachedSession>,
    scope: &Scope,
    for_update: bool,
) -> Result<ConnectionRow, GatewayAuthorityError> {
    session
        .verify_actor(&scope.auth, &scope.cancel, scope.deadline, true)
        .await?;
    let lock = if for_update {
        " FOR UPDATE"
    } else {
        " FOR SHARE"
    };
    let row = session.query_opt(&format!("SELECT issuer,client_id,account_id,organization_id,revision,credential_generation,auth_generation,state,current_secret_id,pending_operation_id FROM public.sdk_gateway_connections WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 AND enabled AND deleted_at IS NULL{lock}"),
        &[&scope.connection_id,&scope.deployment.as_str(),&scope.tenant.as_str(),&scope.auth.actor().as_str()],&scope.cancel,scope.deadline).await?
        .ok_or(GatewayAuthorityError::NotVisible)?;
    if !binding_matches(&row, scope)? {
        return Err(GatewayAuthorityError::Conflict);
    }
    let result = ConnectionRow {
        credential_generation: row
            .try_get("credential_generation")
            .map_err(|_| GatewayAuthorityError::Corrupt)?,
        state: row
            .try_get("state")
            .map_err(|_| GatewayAuthorityError::Corrupt)?,
        current_secret_id: row
            .try_get("current_secret_id")
            .map_err(|_| GatewayAuthorityError::Corrupt)?,
        pending_operation_id: row
            .try_get("pending_operation_id")
            .map_err(|_| GatewayAuthorityError::Corrupt)?,
    };
    Ok(result)
}

pub(super) async fn load_operation(
    session: &Arc<DetachedSession>,
    scope: &Scope,
    id: Uuid,
    for_update: bool,
) -> Result<OperationRow, GatewayAuthorityError> {
    shared::load_operation_row(
        SDK_GATEWAY_TABLES,
        session,
        &row_scope(scope),
        id,
        for_update,
        &scope.cancel,
        scope.deadline,
    )
    .await
    .map_err(Into::into)
}

pub(super) async fn load_secret(
    session: &Arc<DetachedSession>,
    scope: &Scope,
    id: Uuid,
    generation: i64,
) -> Result<String, GatewayAuthorityError> {
    shared::load_secret_ciphertext(
        SDK_GATEWAY_TABLES,
        session,
        &row_scope(scope),
        id,
        generation,
        &scope.cancel,
        scope.deadline,
    )
    .await
    .map_err(Into::into)
}

pub(crate) async fn reconfirm_ready_binding(
    tx: &tokio_postgres::Transaction<'_>,
    confirmation: &crate::restore_reconfirmation::CurrentRestoredBindingConfirmation<'_>,
    requirement: &crate::restore_reconfirmation::LockedRestoreRequirement,
    vault: &CredentialRecordVault,
    audit_key: &[u8],
    cancel: &CancellationToken,
    deadline: std::time::Instant,
) -> Result<(), GatewayAuthorityError> {
    confirmation
        .check_before(deadline)
        .map_err(|_| GatewayAuthorityError::Unavailable)?;
    let auth = confirmation.auth();
    let connection_id =
        Uuid::parse_str(&requirement.source_ref).map_err(|_| GatewayAuthorityError::Corrupt)?;
    let expected_birth = requirement
        .source_created_at
        .ok_or(GatewayAuthorityError::Conflict)?;
    let expected_revision = requirement
        .source_revision
        .ok_or(GatewayAuthorityError::Conflict)?;
    let generation =
        i64::try_from(auth.auth_generation().get()).map_err(|_| GatewayAuthorityError::Corrupt)?;
    let row = tx.query_opt(
        "SELECT c.created_at,c.revision,c.issuer,c.client_id,c.account_id,c.organization_id, \
         c.auth_generation,c.current_secret_id,c.credential_generation,s.encrypted_value \
         FROM public.sdk_gateway_connections c JOIN public.sdk_gateway_secrets s \
           ON s.id=c.current_secret_id AND s.connection_id=c.id AND s.deployment_id=c.deployment_id \
           AND s.tenant_id=c.tenant_id AND s.owner_user_id=c.owner_user_id AND s.credential_generation=c.credential_generation \
         WHERE c.id=$1 AND c.deployment_id=$2 AND c.tenant_id=$3 AND c.owner_user_id=$4 \
           AND c.enabled AND c.deleted_at IS NULL AND c.state='ready' AND c.pending_operation_id IS NULL \
           AND s.retired_at IS NULL FOR UPDATE OF c,s",
        &[&connection_id,&auth.deployment().as_str(),&auth.tenant().as_str(),&auth.actor().as_str()],
    ).await.map_err(|_| GatewayAuthorityError::Unavailable)?.ok_or(GatewayAuthorityError::Conflict)?;
    let birth: OffsetDateTime = row
        .try_get("created_at")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let revision: i64 = row
        .try_get("revision")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    if birth != expected_birth || revision != expected_revision {
        return Err(GatewayAuthorityError::Conflict);
    }
    let issuer: String = row
        .try_get("issuer")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let client_id: String = row
        .try_get("client_id")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let account_id: String = row
        .try_get("account_id")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let organization_id: Option<String> = row
        .try_get("organization_id")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let original_auth_generation: i64 = row
        .try_get("auth_generation")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let secret_id: Uuid = row
        .try_get("current_secret_id")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let secret_generation: i64 = row
        .try_get("credential_generation")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let encrypted: String = row
        .try_get("encrypted_value")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let scope = Scope {
        auth: auth.clone(),
        deployment: auth.deployment().clone(),
        tenant: auth.tenant().clone(),
        connection_id,
        expected_revision: revision,
        auth_generation: generation,
        issuer,
        client_id,
        account_id,
        organization_id,
        cancel: cancel.clone(),
        deadline: Instant::from_std(deadline),
    };
    confirmation
        .check_before(deadline)
        .map_err(|_| GatewayAuthorityError::Unavailable)?;
    if cancel.is_cancelled() {
        return Err(GatewayAuthorityError::Cancelled);
    }
    let tokens = open_tokens_at_auth_generation(
        vault,
        secret_id,
        &encrypted,
        &scope,
        secret_generation,
        original_auth_generation,
    )?;
    let rebound = seal_tokens(vault, secret_id, &scope, secret_generation, &tokens)?;
    drop(tokens);
    confirmation
        .check_before(deadline)
        .map_err(|_| GatewayAuthorityError::Unavailable)?;
    let secret_changed = tx.execute(
        "UPDATE public.sdk_gateway_secrets SET encrypted_value=$2 \
         WHERE id=$1 AND connection_id=$3 AND deployment_id=$4 AND tenant_id=$5 AND owner_user_id=$6 \
           AND credential_generation=$7 AND retired_at IS NULL",
        &[&secret_id,&rebound,&connection_id,&auth.deployment().as_str(),&auth.tenant().as_str(),
          &auth.actor().as_str(),&secret_generation],
    ).await.map_err(|_| GatewayAuthorityError::Unavailable)?;
    if secret_changed != 1 {
        return Err(GatewayAuthorityError::Conflict);
    }
    let changed = tx.execute(
        "UPDATE public.sdk_gateway_connections SET auth_generation=$2 \
         WHERE id=$1 AND created_at=$3 AND revision=$4 AND deployment_id=$5 AND tenant_id=$6 AND owner_user_id=$7 \
           AND issuer=$8 AND client_id=$9 AND account_id=$10 AND organization_id IS NOT DISTINCT FROM $11 \
           AND current_secret_id=$12 AND credential_generation=$13 AND auth_generation=$14 \
           AND enabled AND deleted_at IS NULL AND state='ready' AND pending_operation_id IS NULL",
        &[&connection_id,&generation,&birth,&revision,&auth.deployment().as_str(),&auth.tenant().as_str(),&auth.actor().as_str(),
          &scope.issuer,&scope.client_id,&scope.account_id,&scope.organization_id,&secret_id,&secret_generation,&original_auth_generation],
    ).await.map_err(|_| GatewayAuthorityError::Unavailable)?;
    if changed != 1 {
        return Err(GatewayAuthorityError::Conflict);
    }
    append_audit(
        tx,
        auth,
        connection_id,
        audit_key,
        "restore_binding_reconfirmed",
    )
    .await
}

async fn append_audit(
    tx: &tokio_postgres::Transaction<'_>,
    auth: &AuthContext,
    connection_id: Uuid,
    audit_key: &[u8],
    change: &'static str,
) -> Result<(), GatewayAuthorityError> {
    shared::append_authority_audit_tx(
        tx,
        auth,
        SDK_GATEWAY_TABLES.audit_target_kind,
        connection_id,
        audit_key,
        change,
    )
    .await
    .map_err(Into::into)
}

async fn verify_actor_tx(
    tx: &deadpool_postgres::Transaction<'_>,
    scope: &Scope,
) -> Result<(), GatewayAuthorityError> {
    shared::verify_actor_tx(tx, &scope.auth, scope.auth_generation)
        .await
        .map_err(Into::into)
}

fn binding_matches(row: &Row, scope: &Scope) -> Result<bool, GatewayAuthorityError> {
    let issuer: String = row
        .try_get("issuer")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let client_id: String = row
        .try_get("client_id")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let account_id: String = row
        .try_get("account_id")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let organization_id: Option<String> = row
        .try_get("organization_id")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let revision: i64 = row
        .try_get("revision")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let auth_generation: i64 = row
        .try_get("auth_generation")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    Ok(issuer == scope.issuer
        && client_id == scope.client_id
        && account_id == scope.account_id
        && organization_id == scope.organization_id
        && revision == scope.expected_revision
        && auth_generation == scope.auth_generation)
}

async fn insert_enrollment_inner(
    session: &Arc<DetachedSession>,
    vault: &CredentialRecordVault,
    audit_key: &[u8],
    scope: &Scope,
    name: &str,
    tokens: &acosmi::TokenSet,
) -> Result<Uuid, GatewayAuthorityError> {
    let secret_id = Uuid::now_v7();
    let encrypted = seal_tokens(vault, secret_id, scope, 1, tokens)?;
    let mut guard = session.lock_client(&scope.cancel, scope.deadline).await?;
    let client = guard.as_mut().ok_or(GatewayAuthorityError::Unavailable)?;
    let tx = client
        .transaction()
        .await
        .map_err(|_| GatewayAuthorityError::Unavailable)?;
    verify_actor_tx(&tx, scope).await?;
    let now: OffsetDateTime = tx
        .query_one("SELECT clock_timestamp()", &[])
        .await
        .map_err(|_| GatewayAuthorityError::Unavailable)?
        .try_get(0)
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    tx.execute("INSERT INTO public.sdk_gateway_connections(id,deployment_id,tenant_id,owner_user_id,name,issuer,client_id,account_id,organization_id,auth_contract_version,error_contract_version,enabled,revision,credential_generation,auth_generation,state,current_secret_id,pending_operation_id,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,2,1,true,1,1,$10,'ready',$11,NULL,$12,$12)",
        &[&scope.connection_id,&scope.deployment.as_str(),&scope.tenant.as_str(),&scope.auth.actor().as_str(),&name,&scope.issuer,&scope.client_id,&scope.account_id,&scope.organization_id,&scope.auth_generation,&secret_id,&now]).await.map_err(|_|GatewayAuthorityError::Unavailable)?;
    tx.execute("INSERT INTO public.sdk_gateway_secrets(id,connection_id,deployment_id,tenant_id,owner_user_id,credential_generation,encrypted_value,created_at) VALUES($1,$2,$3,$4,$5,1,$6,$7)",
        &[&secret_id,&scope.connection_id,&scope.deployment.as_str(),&scope.tenant.as_str(),&scope.auth.actor().as_str(),&encrypted,&now]).await.map_err(|_|GatewayAuthorityError::Unavailable)?;
    let stored: String = tx.query_one("SELECT encrypted_value FROM public.sdk_gateway_secrets WHERE id=$1 AND connection_id=$2 AND deployment_id=$3 AND tenant_id=$4 AND owner_user_id=$5 AND credential_generation=1 AND retired_at IS NULL FOR SHARE",&[&secret_id,&scope.connection_id,&scope.deployment.as_str(),&scope.tenant.as_str(),&scope.auth.actor().as_str()]).await.map_err(|_|GatewayAuthorityError::Unavailable)?.try_get(0).map_err(|_|GatewayAuthorityError::Corrupt)?;
    let verified = open_tokens(vault, secret_id, &stored, scope, 1)?;
    if !token_bytes_equal(&verified, tokens) {
        return Err(GatewayAuthorityError::Corrupt);
    }
    append_audit(
        &tx,
        &scope.auth,
        scope.connection_id,
        audit_key,
        "gateway_connection_enrolled",
    )
    .await?;
    tx.commit()
        .await
        .map_err(|_| GatewayAuthorityError::CommitUnknown)?;
    Ok(secret_id)
}

pub(super) fn token_bytes_equal(left: &acosmi::TokenSet, right: &acosmi::TokenSet) -> bool {
    left.access_token == right.access_token
        && left.refresh_token == right.refresh_token
        && left.expires_at == right.expires_at
        && left.scope == right.scope
        && left.client_id == right.client_id
        && left.server_url == right.server_url
}

async fn begin_rotation_inner(
    session: &Arc<DetachedSession>,
    scope: &Scope,
    audit_key: &[u8],
) -> Result<OperationRow, GatewayAuthorityError> {
    let operation_id = Uuid::now_v7();
    let mut guard = session.lock_client(&scope.cancel, scope.deadline).await?;
    let client = guard.as_mut().ok_or(GatewayAuthorityError::Unavailable)?;
    let tx = client
        .transaction()
        .await
        .map_err(|_| GatewayAuthorityError::Unavailable)?;
    verify_actor_tx(&tx, scope).await?;
    let row = tx.query_opt("SELECT issuer,client_id,account_id,organization_id,revision,credential_generation,auth_generation,state,current_secret_id,pending_operation_id FROM public.sdk_gateway_connections WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 AND enabled AND deleted_at IS NULL FOR UPDATE",
        &[&scope.connection_id,&scope.deployment.as_str(),&scope.tenant.as_str(),&scope.auth.actor().as_str()]).await.map_err(|_|GatewayAuthorityError::Unavailable)?.ok_or(GatewayAuthorityError::NotVisible)?;
    let revision: i64 = row
        .try_get("revision")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let from: i64 = row
        .try_get("credential_generation")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let state: String = row
        .try_get("state")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let current: Option<Uuid> = row
        .try_get("current_secret_id")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let pending: Option<Uuid> = row
        .try_get("pending_operation_id")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    if !binding_matches(&row, scope)? || state != "ready" || current.is_none() || pending.is_some()
    {
        return Err(GatewayAuthorityError::Conflict);
    }
    let to = from.checked_add(1).ok_or(GatewayAuthorityError::Conflict)?;
    let now: OffsetDateTime = tx
        .query_one("SELECT clock_timestamp()", &[])
        .await
        .map_err(|_| GatewayAuthorityError::Unavailable)?
        .try_get(0)
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let row_scope = AuthorityRowScope {
        expected_revision: revision,
        ..row_scope(scope)
    };
    shared::insert_pending_rotation_tx(
        SDK_GATEWAY_TABLES,
        &tx,
        &row_scope,
        operation_id,
        from,
        to,
        now,
    )
    .await?;
    append_audit(
        &tx,
        &scope.auth,
        scope.connection_id,
        audit_key,
        "gateway_rotation_begun",
    )
    .await?;
    tx.commit()
        .await
        .map_err(|_| GatewayAuthorityError::CommitUnknown)?;
    Ok(OperationRow {
        id: operation_id,
        from_generation: from,
        to_generation: to,
        state: "pending".into(),
        candidate_secret_id: None,
        token_admitted_at: None,
    })
}

async fn admit_token_send_inner(
    session: &Arc<DetachedSession>,
    scope: &Scope,
    operation_id: Uuid,
    audit_key: &[u8],
) -> Result<(), GatewayAuthorityError> {
    let mut guard = session.lock_client(&scope.cancel, scope.deadline).await?;
    let client = guard.as_mut().ok_or(GatewayAuthorityError::Unavailable)?;
    let tx = client
        .transaction()
        .await
        .map_err(|_| GatewayAuthorityError::Unavailable)?;
    verify_actor_tx(&tx, scope).await?;
    let conn=tx.query_opt("SELECT issuer,client_id,account_id,organization_id,state,pending_operation_id,revision,auth_generation,credential_generation,current_secret_id FROM public.sdk_gateway_connections WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 AND enabled AND deleted_at IS NULL FOR UPDATE",&[&scope.connection_id,&scope.deployment.as_str(),&scope.tenant.as_str(),&scope.auth.actor().as_str()]).await.map_err(|_|GatewayAuthorityError::Unavailable)?.ok_or(GatewayAuthorityError::NotVisible)?;
    let state: String = conn
        .try_get("state")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let pending: Option<Uuid> = conn
        .try_get("pending_operation_id")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let revision: i64 = conn
        .try_get("revision")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let generation: i64 = conn
        .try_get("auth_generation")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let credential_generation: i64 = conn
        .try_get("credential_generation")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let current_secret_id: Option<Uuid> = conn
        .try_get("current_secret_id")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let to_generation = credential_generation
        .checked_add(1)
        .ok_or(GatewayAuthorityError::Conflict)?;
    if !binding_matches(&conn, scope)?
        || state != "rotation_pending"
        || pending != Some(operation_id)
        || revision != scope.expected_revision
        || generation != scope.auth_generation
        || current_secret_id.is_none()
    {
        return Err(GatewayAuthorityError::Conflict);
    }
    shared::admit_operation_send_tx(
        SDK_GATEWAY_TABLES,
        &tx,
        &row_scope(scope),
        operation_id,
        credential_generation,
        to_generation,
    )
    .await?;
    append_audit(
        &tx,
        &scope.auth,
        scope.connection_id,
        audit_key,
        "gateway_rotation_send_admitted",
    )
    .await?;
    tx.commit()
        .await
        .map_err(|_| GatewayAuthorityError::CommitUnknown)
}

async fn stage_rotation_inner(
    session: &Arc<DetachedSession>,
    vault: &CredentialRecordVault,
    scope: &Scope,
    operation_id: Uuid,
    tokens: &acosmi::TokenSet,
    audit_key: &[u8],
) -> Result<(Uuid, i64), GatewayAuthorityError> {
    let op = load_operation(session, scope, operation_id, false).await?;
    if op.state != "pending" || op.token_admitted_at.is_none() || op.candidate_secret_id.is_some() {
        return Err(GatewayAuthorityError::ReconciliationRequired);
    }
    let secret_id = Uuid::now_v7();
    let encrypted = seal_tokens(vault, secret_id, scope, op.to_generation, tokens)?;
    let mut guard = session.lock_client(&scope.cancel, scope.deadline).await?;
    let client = guard.as_mut().ok_or(GatewayAuthorityError::Unavailable)?;
    let tx = client
        .transaction()
        .await
        .map_err(|_| GatewayAuthorityError::Unavailable)?;
    verify_actor_tx(&tx, scope).await?;
    let conn=tx.query_opt("SELECT issuer,client_id,account_id,organization_id,revision,auth_generation,state,pending_operation_id,credential_generation,current_secret_id FROM public.sdk_gateway_connections WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 AND enabled AND deleted_at IS NULL FOR UPDATE",&[&scope.connection_id,&scope.deployment.as_str(),&scope.tenant.as_str(),&scope.auth.actor().as_str()]).await.map_err(|_|GatewayAuthorityError::Unavailable)?.ok_or(GatewayAuthorityError::NotVisible)?;
    let state: String = conn
        .try_get("state")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let pending: Option<Uuid> = conn
        .try_get("pending_operation_id")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let generation: i64 = conn
        .try_get("credential_generation")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let current: Option<Uuid> = conn
        .try_get("current_secret_id")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    if !binding_matches(&conn, scope)?
        || state != "rotation_pending"
        || pending != Some(operation_id)
        || generation != op.from_generation
        || current.is_none()
    {
        return Err(GatewayAuthorityError::Conflict);
    }
    let locked_op =
        shared::load_operation_tx(SDK_GATEWAY_TABLES, &tx, &row_scope(scope), operation_id).await?;
    if locked_op.from_generation != op.from_generation
        || locked_op.to_generation != op.to_generation
        || locked_op.state != "pending"
        || locked_op.candidate_secret_id.is_some()
        || locked_op.token_admitted_at.is_none()
    {
        return Err(GatewayAuthorityError::ReconciliationRequired);
    }
    let now: OffsetDateTime = tx
        .query_one("SELECT clock_timestamp()", &[])
        .await
        .map_err(|_| GatewayAuthorityError::Unavailable)?
        .try_get(0)
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    shared::stage_candidate_secret_tx(
        SDK_GATEWAY_TABLES,
        &tx,
        &row_scope(scope),
        operation_id,
        secret_id,
        op.from_generation,
        op.to_generation,
        &encrypted,
        now,
    )
    .await?;
    append_audit(
        &tx,
        &scope.auth,
        scope.connection_id,
        audit_key,
        "gateway_rotation_staged",
    )
    .await?;
    tx.commit()
        .await
        .map_err(|_| GatewayAuthorityError::CommitUnknown)?;
    drop(guard);
    session.begin(&scope.cancel, scope.deadline).await?;
    let readback = async {
        let connection = load_connection(session, scope, false).await?;
        if connection.state != "rotation_pending"
            || connection.pending_operation_id != Some(operation_id)
            || connection.credential_generation != op.from_generation
            || connection.current_secret_id != current
        {
            return Err(GatewayAuthorityError::ReconciliationRequired);
        }
        let operation = load_operation(session, scope, operation_id, false).await?;
        if operation.state != "staged"
            || operation.from_generation != op.from_generation
            || operation.to_generation != op.to_generation
            || operation.candidate_secret_id != Some(secret_id)
            || operation.token_admitted_at.is_none()
        {
            return Err(GatewayAuthorityError::ReconciliationRequired);
        }
        load_secret(session, scope, secret_id, op.to_generation).await
    }
    .await;
    let rollback = session.rollback(&scope.cancel, scope.deadline).await;
    let stored = match (readback, rollback) {
        (Ok(stored), Ok(())) => stored,
        _ => return Err(GatewayAuthorityError::ReconciliationRequired),
    };
    let opened = open_tokens(vault, secret_id, &stored, scope, op.to_generation)?;
    if !token_bytes_equal(&opened, tokens) {
        return Err(GatewayAuthorityError::Corrupt);
    }
    Ok((secret_id, op.to_generation))
}

async fn finalize_rotation_inner(
    session: &Arc<DetachedSession>,
    scope: &Scope,
    operation_id: Uuid,
    secret_id: Uuid,
    to_generation: i64,
    audit_key: &[u8],
) -> Result<(), GatewayAuthorityError> {
    let mut guard = session.lock_client(&scope.cancel, scope.deadline).await?;
    let client = guard.as_mut().ok_or(GatewayAuthorityError::Unavailable)?;
    let tx = client
        .transaction()
        .await
        .map_err(|_| GatewayAuthorityError::Unavailable)?;
    verify_actor_tx(&tx, scope).await?;
    let conn=tx.query_opt("SELECT issuer,client_id,account_id,organization_id,state,pending_operation_id,current_secret_id,credential_generation,revision,auth_generation FROM public.sdk_gateway_connections WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 AND enabled AND deleted_at IS NULL FOR UPDATE",&[&scope.connection_id,&scope.deployment.as_str(),&scope.tenant.as_str(),&scope.auth.actor().as_str()]).await.map_err(|_|GatewayAuthorityError::Unavailable)?.ok_or(GatewayAuthorityError::NotVisible)?;
    let state: String = conn
        .try_get("state")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let pending: Option<Uuid> = conn
        .try_get("pending_operation_id")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let old: Option<Uuid> = conn
        .try_get("current_secret_id")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let from: i64 = conn
        .try_get("credential_generation")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let revision: i64 = conn
        .try_get("revision")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let ag: i64 = conn
        .try_get("auth_generation")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    if !binding_matches(&conn, scope)?
        || state != "rotation_pending"
        || pending != Some(operation_id)
        || old.is_none()
        || revision != scope.expected_revision
        || ag != scope.auth_generation
        || to_generation != from.checked_add(1).ok_or(GatewayAuthorityError::Conflict)?
    {
        return Err(GatewayAuthorityError::Conflict);
    }
    let op =
        shared::load_operation_tx(SDK_GATEWAY_TABLES, &tx, &row_scope(scope), operation_id).await?;
    if op.state != "staged"
        || op.candidate_secret_id != Some(secret_id)
        || op.to_generation != to_generation
        || op.from_generation != from
        || op.token_admitted_at.is_none()
    {
        return Err(GatewayAuthorityError::ReconciliationRequired);
    }
    let now: OffsetDateTime = tx
        .query_one("SELECT clock_timestamp()", &[])
        .await
        .map_err(|_| GatewayAuthorityError::Unavailable)?
        .try_get(0)
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let old = old.ok_or(GatewayAuthorityError::Corrupt)?;
    shared::finalize_rotation_tx(
        SDK_GATEWAY_TABLES,
        &tx,
        &row_scope(scope),
        operation_id,
        old,
        secret_id,
        from,
        to_generation,
        now,
    )
    .await?;
    append_audit(
        &tx,
        &scope.auth,
        scope.connection_id,
        audit_key,
        "gateway_rotation_committed",
    )
    .await?;
    tx.commit()
        .await
        .map_err(|_| GatewayAuthorityError::CommitUnknown)
}

async fn clear_credentials_inner(
    session: &Arc<DetachedSession>,
    scope: &Scope,
    audit_key: &[u8],
) -> Result<(), GatewayAuthorityError> {
    let mut guard = session.lock_client(&scope.cancel, scope.deadline).await?;
    let client = guard.as_mut().ok_or(GatewayAuthorityError::Unavailable)?;
    let tx = client
        .transaction()
        .await
        .map_err(|_| GatewayAuthorityError::Unavailable)?;
    verify_actor_tx(&tx, scope).await?;
    let conn=tx.query_opt("SELECT issuer,client_id,account_id,organization_id,revision,auth_generation,credential_generation,state,current_secret_id,pending_operation_id FROM public.sdk_gateway_connections WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 AND enabled AND deleted_at IS NULL FOR UPDATE",&[&scope.connection_id,&scope.deployment.as_str(),&scope.tenant.as_str(),&scope.auth.actor().as_str()]).await.map_err(|_|GatewayAuthorityError::Unavailable)?.ok_or(GatewayAuthorityError::NotVisible)?;
    let rev: i64 = conn
        .try_get("revision")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let ag: i64 = conn
        .try_get("auth_generation")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let generation: i64 = conn
        .try_get("credential_generation")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let state: String = conn
        .try_get("state")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    if !binding_matches(&conn, scope)?
        || rev != scope.expected_revision
        || ag != scope.auth_generation
        || !matches!(state.as_str(), "ready" | "rotation_pending" | "missing")
    {
        return Err(GatewayAuthorityError::Conflict);
    }
    let next = generation
        .checked_add(1)
        .ok_or(GatewayAuthorityError::Conflict)?;
    let now: OffsetDateTime = tx
        .query_one("SELECT clock_timestamp()", &[])
        .await
        .map_err(|_| GatewayAuthorityError::Unavailable)?
        .try_get(0)
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    shared::clear_pending_operations_and_retire_secrets_tx(
        SDK_GATEWAY_TABLES,
        &tx,
        scope.connection_id,
        &scope.deployment,
        &scope.tenant,
        &scope.auth,
        now,
    )
    .await?;
    let affected=tx.execute("UPDATE public.sdk_gateway_connections SET credential_generation=$2,state='missing',current_secret_id=NULL,pending_operation_id=NULL,updated_at=$3 WHERE id=$1 AND deployment_id=$4 AND tenant_id=$5 AND owner_user_id=$6 AND enabled AND deleted_at IS NULL AND revision=$7 AND auth_generation=$8 AND credential_generation=$9 AND state=$10",&[&scope.connection_id,&next,&now,&scope.deployment.as_str(),&scope.tenant.as_str(),&scope.auth.actor().as_str(),&scope.expected_revision,&scope.auth_generation,&generation,&state]).await.map_err(|_|GatewayAuthorityError::Unavailable)?;
    if affected != 1 {
        return Err(GatewayAuthorityError::Conflict);
    }
    append_audit(
        &tx,
        &scope.auth,
        scope.connection_id,
        audit_key,
        "gateway_credentials_cleared",
    )
    .await?;
    tx.commit()
        .await
        .map_err(|_| GatewayAuthorityError::CommitUnknown)
}

pub(super) async fn insert_enrollment(
    session: &Arc<DetachedSession>,
    vault: &CredentialRecordVault,
    audit_key: &[u8],
    scope: &Scope,
    name: &str,
    tokens: &acosmi::TokenSet,
) -> Result<Uuid, GatewayAuthorityError> {
    bounded_operation(
        session,
        &scope.cancel,
        scope.deadline,
        insert_enrollment_inner(session, vault, audit_key, scope, name, tokens),
    )
    .await
}

pub(super) async fn begin_rotation(
    session: &Arc<DetachedSession>,
    scope: &Scope,
    audit_key: &[u8],
) -> Result<OperationRow, GatewayAuthorityError> {
    bounded_operation(
        session,
        &scope.cancel,
        scope.deadline,
        begin_rotation_inner(session, scope, audit_key),
    )
    .await
}

pub(super) async fn admit_token_send(
    session: &Arc<DetachedSession>,
    scope: &Scope,
    operation_id: Uuid,
    audit_key: &[u8],
) -> Result<(), GatewayAuthorityError> {
    bounded_operation(
        session,
        &scope.cancel,
        scope.deadline,
        admit_token_send_inner(session, scope, operation_id, audit_key),
    )
    .await
}

pub(super) async fn stage_rotation(
    session: &Arc<DetachedSession>,
    vault: &CredentialRecordVault,
    scope: &Scope,
    operation_id: Uuid,
    tokens: &acosmi::TokenSet,
    audit_key: &[u8],
) -> Result<(Uuid, i64), GatewayAuthorityError> {
    bounded_operation(
        session,
        &scope.cancel,
        scope.deadline,
        stage_rotation_inner(session, vault, scope, operation_id, tokens, audit_key),
    )
    .await
}

pub(super) async fn finalize_rotation(
    session: &Arc<DetachedSession>,
    scope: &Scope,
    operation_id: Uuid,
    secret_id: Uuid,
    to_generation: i64,
    audit_key: &[u8],
) -> Result<(), GatewayAuthorityError> {
    bounded_operation(
        session,
        &scope.cancel,
        scope.deadline,
        finalize_rotation_inner(
            session,
            scope,
            operation_id,
            secret_id,
            to_generation,
            audit_key,
        ),
    )
    .await
}

pub(super) async fn clear_credentials(
    session: &Arc<DetachedSession>,
    scope: &Scope,
    audit_key: &[u8],
) -> Result<(), GatewayAuthorityError> {
    bounded_operation(
        session,
        &scope.cancel,
        scope.deadline,
        clear_credentials_inner(session, scope, audit_key),
    )
    .await
}

async fn enrollment_sql<T, E>(
    scope: &Scope,
    future: impl std::future::Future<Output = Result<T, E>>,
    map: impl FnOnce(E) -> GatewayAuthorityError,
) -> Result<T, GatewayAuthorityError> {
    let deadline = scope.deadline.min(Instant::now() + SQL_TIMEOUT);
    tokio::select! {
        biased;
        () = scope.cancel.cancelled() => Err(GatewayAuthorityError::Cancelled),
        () = tokio::time::sleep_until(deadline) => Err(GatewayAuthorityError::Timeout),
        result = future => result.map_err(map),
    }
}

async fn append_enrollment_audit_event(
    tx: &tokio_postgres::Transaction<'_>,
    scope: &Scope,
    target_id: Uuid,
    change: &'static str,
    audit_key: &[u8],
) -> Result<(), GatewayAuthorityError> {
    // Keep the original two audit utilities and fixed facts, each bounded by the original cap.
    let (id, created_at) = enrollment_sql(scope, next_event_coordinates(tx), |_| {
        GatewayAuthorityError::Unavailable
    })
    .await?;
    let event = AuditEvent {
        id,
        actor: Some(scope.auth.actor().clone()),
        event_type: AuditEventType::parse("configuration.changed")
            .ok_or(GatewayAuthorityError::Corrupt)?,
        target_kind: AuditLabel::new("sdk_gateway_connection"),
        target_id: Some(
            AuditIdentifier::new(target_id.to_string())
                .map_err(|_| GatewayAuthorityError::Corrupt)?,
        ),
        payload: AuditPayload::from_facts(vec![AuditFact::ConfigurationChange(AuditLabel::new(
            change,
        ))])
        .map_err(|_| GatewayAuthorityError::Corrupt)?,
        created_at,
    };
    enrollment_sql(
        scope,
        append_event_in_transaction(tx, &event, audit_key),
        |_| GatewayAuthorityError::Unavailable,
    )
    .await
    .map(|_| ())
}

/// Exact committed connection coordinates produced by one enrollment write transaction (`spec revision R490`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CommittedAdoption {
    pub(crate) connection_id: Uuid,
    pub(crate) name: String,
    pub(crate) revision: i64,
    pub(crate) credential_generation: i64,
    pub(crate) secret_id: Uuid,
    pub(crate) replaced_connection_id: Option<Uuid>,
}

// Exact fixed R367/R490 inserts; only connection INSERT's typed 23505 maps Conflict.
const ENROLLMENT_CONNECTION_INSERT: &str = "INSERT INTO public.sdk_gateway_connections(id,deployment_id,tenant_id,owner_user_id,name,issuer,client_id,account_id,organization_id,auth_contract_version,error_contract_version,enabled,revision,credential_generation,auth_generation,state,current_secret_id,pending_operation_id,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,2,1,true,1,1,$10,'ready',$11,NULL,$12,$12)";
const ENROLLMENT_SECRET_INSERT: &str = "INSERT INTO public.sdk_gateway_secrets(id,connection_id,deployment_id,tenant_id,owner_user_id,credential_generation,encrypted_value,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)";
const ENROLLMENT_CONNECTION_READBACK: &str = "SELECT name,issuer,client_id,account_id,organization_id,auth_contract_version,error_contract_version,revision,credential_generation,auth_generation,state,current_secret_id,pending_operation_id FROM public.sdk_gateway_connections WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 AND enabled AND deleted_at IS NULL";
const ENROLLMENT_SECRET_READBACK: &str = "SELECT encrypted_value FROM public.sdk_gateway_secrets WHERE id=$1 AND connection_id=$2 AND deployment_id=$3 AND tenant_id=$4 AND owner_user_id=$5 AND credential_generation=$6 AND retired_at IS NULL";

async fn disconnect_existing_in_enrollment_tx(
    tx: &tokio_postgres::Transaction<'_>,
    scope: &Scope,
    existing_id: Uuid,
    existing_revision: i64,
    now: OffsetDateTime,
    audit_key: &[u8],
) -> Result<(), GatewayAuthorityError> {
    enrollment_sql(
        scope,
        tx.execute(
            "UPDATE public.sdk_gateway_secrets SET retired_at=$5 \
             WHERE connection_id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
               AND retired_at IS NULL",
            &[
                &existing_id,
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
                &now,
            ],
        ),
        |_| GatewayAuthorityError::Unavailable,
    )
    .await?;
    enrollment_sql(
        scope,
        tx.execute(
            "UPDATE public.sdk_gateway_operations \
             SET state='cleared',completed_at=coalesce(completed_at,$5),updated_at=$5 \
             WHERE connection_id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
               AND state IN ('pending','staged')",
            &[
                &existing_id,
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
                &now,
            ],
        ),
        |_| GatewayAuthorityError::Unavailable,
    )
    .await?;
    let affected = enrollment_sql(
        scope,
        tx.execute(
            "UPDATE public.sdk_gateway_connections \
             SET deleted_at=$5,enabled=false,revision=revision+1,updated_at=$5 \
             WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
               AND deleted_at IS NULL AND revision=$6",
            &[
                &existing_id,
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
                &now,
                &existing_revision,
            ],
        ),
        |_| GatewayAuthorityError::Unavailable,
    )
    .await?;
    if affected != 1 {
        return Err(GatewayAuthorityError::Corrupt);
    }
    append_enrollment_audit_event(
        tx,
        scope,
        existing_id,
        "gateway_connection_deleted",
        audit_key,
    )
    .await
}

async fn insert_new_connection_in_tx(
    tx: &tokio_postgres::Transaction<'_>,
    vault: &CredentialRecordVault,
    audit_key: &[u8],
    scope: &Scope,
    name: &str,
    tokens: &acosmi::TokenSet,
    now: OffsetDateTime,
) -> Result<Uuid, GatewayAuthorityError> {
    let secret_id = Uuid::now_v7();
    let encrypted = seal_tokens(vault, secret_id, scope, 1, tokens)?;
    let inserted = enrollment_sql(
        scope,
        tx.execute(
            ENROLLMENT_CONNECTION_INSERT,
            &[
                &scope.connection_id,
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
                &name,
                &scope.issuer,
                &scope.client_id,
                &scope.account_id,
                &scope.organization_id,
                &scope.auth_generation,
                &secret_id,
                &now,
            ],
        ),
        |error: tokio_postgres::Error| {
            if error.code() == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION) {
                GatewayAuthorityError::Conflict
            } else {
                GatewayAuthorityError::Unavailable
            }
        },
    )
    .await?;
    if inserted != 1 {
        return Err(GatewayAuthorityError::Corrupt);
    }
    let inserted = enrollment_sql(
        scope,
        tx.execute(
            ENROLLMENT_SECRET_INSERT,
            &[
                &secret_id,
                &scope.connection_id,
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
                &1_i64,
                &encrypted,
                &now,
            ],
        ),
        |_| GatewayAuthorityError::Unavailable,
    )
    .await?;
    if inserted != 1 {
        return Err(GatewayAuthorityError::Corrupt);
    }
    let stored: String = enrollment_sql(
        scope,
        tx.query_one(
            ENROLLMENT_SECRET_READBACK,
            &[
                &secret_id,
                &scope.connection_id,
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
                &1_i64,
            ],
        ),
        |_| GatewayAuthorityError::Unavailable,
    )
    .await?
    .try_get(0)
    .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let verified = open_tokens(vault, secret_id, &stored, scope, 1)
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    if !token_bytes_equal(&verified, tokens) {
        return Err(GatewayAuthorityError::Corrupt);
    }
    append_enrollment_audit_event(
        tx,
        scope,
        scope.connection_id,
        "gateway_connection_enrolled",
        audit_key,
    )
    .await?;
    Ok(secret_id)
}

/// Backfill the sanitized `/api/oauth/profile` display summary ONLY when the connection holds the
/// default `"Acosmi"` placeholder name (`spec revision R494`). User-customized aliases are never
/// overwritten.
pub(super) fn resolve_effective_connection_name<'a>(
    current_name: &'a str,
    profile_display_summary: Option<&'a str>,
) -> &'a str {
    if current_name == openmybot_contracts::sdk_gateway_login::DEFAULT_SDK_GATEWAY_CONNECTION_NAME
        && let Some(summary) = profile_display_summary
        && openmybot_contracts::sdk_gateway_login::valid_sdk_gateway_connection_name(summary)
    {
        summary
    } else {
        current_name
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn adopt_enrollment_in_transaction(
    tx: &tokio_postgres::Transaction<'_>,
    vault: &CredentialRecordVault,
    audit_key: &[u8],
    scope: &Scope,
    name: &str,
    profile_display_summary: Option<&str>,
    tokens: &acosmi::TokenSet,
    restore_cohort: Option<openmybot_contracts::recovery::RestoreCohortRef>,
) -> Result<CommittedAdoption, GatewayAuthorityError> {
    let now: OffsetDateTime =
        enrollment_sql(scope, tx.query_one("SELECT clock_timestamp()", &[]), |_| {
            GatewayAuthorityError::Unavailable
        })
        .await?
        .try_get(0)
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let existing_rows = enrollment_sql(
        scope,
        tx.query(
            "SELECT id,name,organization_id,revision,credential_generation \
             FROM public.sdk_gateway_connections \
             WHERE deployment_id=$1 AND tenant_id=$2 AND owner_user_id=$3 \
               AND issuer=$4 AND account_id=$5 AND deleted_at IS NULL \
             FOR UPDATE",
            &[
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
                &scope.issuer,
                &scope.account_id,
            ],
        ),
        |_| GatewayAuthorityError::Unavailable,
    )
    .await?;
    if existing_rows.len() > 1 {
        return Err(GatewayAuthorityError::Corrupt);
    }
    let effective_new_name = resolve_effective_connection_name(name, profile_display_summary);
    let Some(existing) = existing_rows.into_iter().next() else {
        let secret_id = insert_new_connection_in_tx(
            tx,
            vault,
            audit_key,
            scope,
            effective_new_name,
            tokens,
            now,
        )
        .await?;
        return Ok(CommittedAdoption {
            connection_id: scope.connection_id,
            name: effective_new_name.to_owned(),
            revision: 1,
            credential_generation: 1,
            secret_id,
            replaced_connection_id: None,
        });
    };

    let existing_id: Uuid = existing
        .try_get("id")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let existing_name: String = existing
        .try_get("name")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let existing_org: Option<String> = existing
        .try_get("organization_id")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let existing_revision: i64 = existing
        .try_get("revision")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let existing_cred_gen: i64 = existing
        .try_get("credential_generation")
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    if existing_revision <= 0 || existing_cred_gen <= 0 {
        return Err(GatewayAuthorityError::Corrupt);
    }

    let source_ref = existing_id.to_string();
    let reconfirm_deadline = scope
        .deadline
        .into_std()
        .min(std::time::Instant::now() + SQL_TIMEOUT);
    let reconfirmed = match enrollment_sql(
        scope,
        async {
            Ok::<_, std::convert::Infallible>(
                crate::restore_reconfirmation::require_confirmed_before(
                    tx,
                    crate::restore_reconfirmation::RequirementSource {
                        cohort: restore_cohort,
                        kind: crate::restore_reconfirmation::RequirementKind::SdkSecret,
                        source_ref: &source_ref,
                    },
                    reconfirm_deadline,
                )
                .await,
            )
        },
        |never| match never {},
    )
    .await?
    {
        Ok(()) => true,
        Err(crate::restore_reconfirmation::RestoreReconfirmationError::NotConfirmed) => false,
        Err(_) => return Err(GatewayAuthorityError::Unavailable),
    };

    if !reconfirmed {
        // Case (c): restore-unconfirmed connection is disconnected in the same transaction,
        // and a fresh connection is enrolled under the attempt reservation UUID.
        disconnect_existing_in_enrollment_tx(
            tx,
            scope,
            existing_id,
            existing_revision,
            now,
            audit_key,
        )
        .await?;
        let secret_id = insert_new_connection_in_tx(
            tx,
            vault,
            audit_key,
            scope,
            effective_new_name,
            tokens,
            now,
        )
        .await?;
        return Ok(CommittedAdoption {
            connection_id: scope.connection_id,
            name: effective_new_name.to_owned(),
            revision: 1,
            credential_generation: 1,
            secret_id,
            replaced_connection_id: Some(existing_id),
        });
    }

    // Case (b): same-ID in-place re-authorization preserving user-customized name and advancing
    // generation. Under R494, when the existing connection still carries the default `"Acosmi"`
    // placeholder, backfill the sanitized profile display summary WITHOUT advancing `revision`
    // (only an `organization_id` change advances `revision`).
    let target_name = resolve_effective_connection_name(&existing_name, profile_display_summary);
    let target_revision = if existing_org == scope.organization_id {
        existing_revision
    } else {
        existing_revision
            .checked_add(1)
            .ok_or(GatewayAuthorityError::Corrupt)?
    };
    let max_pending_to_gen: i64 = enrollment_sql(
        scope,
        tx.query_one(
            "SELECT coalesce(max(to_generation), 0) \
             FROM public.sdk_gateway_operations \
             WHERE connection_id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
               AND state IN ('pending','staged')",
            &[
                &existing_id,
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
            ],
        ),
        |_| GatewayAuthorityError::Unavailable,
    )
    .await?
    .try_get(0)
    .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let target_cred_gen = existing_cred_gen
        .max(max_pending_to_gen)
        .checked_add(1)
        .ok_or(GatewayAuthorityError::Corrupt)?;

    enrollment_sql(
        scope,
        tx.execute(
            "UPDATE public.sdk_gateway_secrets SET retired_at=$5 \
             WHERE connection_id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
               AND retired_at IS NULL",
            &[
                &existing_id,
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
                &now,
            ],
        ),
        |_| GatewayAuthorityError::Unavailable,
    )
    .await?;
    enrollment_sql(
        scope,
        tx.execute(
            "UPDATE public.sdk_gateway_operations \
             SET state='cleared',completed_at=coalesce(completed_at,$5),updated_at=$5 \
             WHERE connection_id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
               AND state IN ('pending','staged')",
            &[
                &existing_id,
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
                &now,
            ],
        ),
        |_| GatewayAuthorityError::Unavailable,
    )
    .await?;

    let committed_scope = Scope {
        connection_id: existing_id,
        expected_revision: target_revision,
        ..scope.clone()
    };
    let secret_id = Uuid::now_v7();
    let encrypted = seal_tokens(vault, secret_id, &committed_scope, target_cred_gen, tokens)?;
    let inserted = enrollment_sql(
        scope,
        tx.execute(
            ENROLLMENT_SECRET_INSERT,
            &[
                &secret_id,
                &existing_id,
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
                &target_cred_gen,
                &encrypted,
                &now,
            ],
        ),
        |_| GatewayAuthorityError::Unavailable,
    )
    .await?;
    if inserted != 1 {
        return Err(GatewayAuthorityError::Corrupt);
    }
    let updated = enrollment_sql(
        scope,
        tx.execute(
            "UPDATE public.sdk_gateway_connections \
             SET client_id=$5,organization_id=$6,enabled=true,revision=$7,\
                 credential_generation=$8,auth_generation=$9,state='ready',\
                 current_secret_id=$10,pending_operation_id=NULL,updated_at=$11,name=$13 \
             WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
               AND deleted_at IS NULL AND revision=$12",
            &[
                &existing_id,
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
                &scope.client_id,
                &scope.organization_id,
                &target_revision,
                &target_cred_gen,
                &scope.auth_generation,
                &secret_id,
                &now,
                &existing_revision,
                &target_name,
            ],
        ),
        |_| GatewayAuthorityError::Unavailable,
    )
    .await?;
    if updated != 1 {
        return Err(GatewayAuthorityError::Corrupt);
    }
    let stored: String = enrollment_sql(
        scope,
        tx.query_one(
            ENROLLMENT_SECRET_READBACK,
            &[
                &secret_id,
                &existing_id,
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
                &target_cred_gen,
            ],
        ),
        |_| GatewayAuthorityError::Unavailable,
    )
    .await?
    .try_get(0)
    .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let verified = open_tokens(vault, secret_id, &stored, &committed_scope, target_cred_gen)
        .map_err(|_| GatewayAuthorityError::Corrupt)?;
    if !token_bytes_equal(&verified, tokens) {
        return Err(GatewayAuthorityError::Corrupt);
    }
    append_enrollment_audit_event(
        tx,
        scope,
        existing_id,
        "gateway_connection_reauthorized",
        audit_key,
    )
    .await?;
    Ok(CommittedAdoption {
        connection_id: existing_id,
        name: target_name.to_owned(),
        revision: target_revision,
        credential_generation: target_cred_gen,
        secret_id,
        replaced_connection_id: None,
    })
}

pub(super) async fn read_enrollment_in_transaction(
    tx: &tokio_postgres::Transaction<'_>,
    vault: &CredentialRecordVault,
    scope: &Scope,
    committed: &CommittedAdoption,
    original_tokens: &acosmi::TokenSet,
) -> Result<(), GatewayAuthorityError> {
    let committed_scope = Scope {
        connection_id: committed.connection_id,
        expected_revision: committed.revision,
        ..scope.clone()
    };
    let row = enrollment_sql(
        scope,
        tx.query_opt(
            ENROLLMENT_CONNECTION_READBACK,
            &[
                &committed.connection_id,
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
            ],
        ),
        |_| GatewayAuthorityError::Unavailable,
    )
    .await?
    .ok_or(GatewayAuthorityError::Corrupt)?;
    if !binding_matches(&row, &committed_scope)?
        || row
            .try_get::<_, String>("name")
            .map_err(|_| GatewayAuthorityError::Corrupt)?
            != committed.name
        || row
            .try_get::<_, i16>("auth_contract_version")
            .map_err(|_| GatewayAuthorityError::Corrupt)?
            != 2
        || row
            .try_get::<_, i16>("error_contract_version")
            .map_err(|_| GatewayAuthorityError::Corrupt)?
            != 1
        || row
            .try_get::<_, i64>("credential_generation")
            .map_err(|_| GatewayAuthorityError::Corrupt)?
            != committed.credential_generation
        || row
            .try_get::<_, String>("state")
            .map_err(|_| GatewayAuthorityError::Corrupt)?
            != "ready"
        || row
            .try_get::<_, Option<Uuid>>("current_secret_id")
            .map_err(|_| GatewayAuthorityError::Corrupt)?
            != Some(committed.secret_id)
        || row
            .try_get::<_, Option<Uuid>>("pending_operation_id")
            .map_err(|_| GatewayAuthorityError::Corrupt)?
            .is_some()
    {
        return Err(GatewayAuthorityError::Corrupt);
    }
    let active_secrets: i64 = enrollment_sql(
        scope,
        tx.query_one(
            "SELECT count(*) FROM public.sdk_gateway_secrets \
             WHERE connection_id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
               AND retired_at IS NULL",
            &[
                &committed.connection_id,
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
            ],
        ),
        |_| GatewayAuthorityError::Unavailable,
    )
    .await?
    .try_get(0)
    .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let open_ops: i64 = enrollment_sql(
        scope,
        tx.query_one(
            "SELECT count(*) FROM public.sdk_gateway_operations \
             WHERE connection_id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
               AND state IN ('pending','staged')",
            &[
                &committed.connection_id,
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
            ],
        ),
        |_| GatewayAuthorityError::Unavailable,
    )
    .await?
    .try_get(0)
    .map_err(|_| GatewayAuthorityError::Corrupt)?;
    if active_secrets != 1 || open_ops != 0 {
        return Err(GatewayAuthorityError::Corrupt);
    }
    if let Some(replaced_id) = committed.replaced_connection_id {
        let replaced = enrollment_sql(
            scope,
            tx.query_opt(
                "SELECT deleted_at,enabled FROM public.sdk_gateway_connections \
                 WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4",
                &[
                    &replaced_id,
                    &scope.deployment.as_str(),
                    &scope.tenant.as_str(),
                    &scope.auth.actor().as_str(),
                ],
            ),
            |_| GatewayAuthorityError::Unavailable,
        )
        .await?
        .ok_or(GatewayAuthorityError::Corrupt)?;
        let deleted_at: Option<OffsetDateTime> = replaced
            .try_get("deleted_at")
            .map_err(|_| GatewayAuthorityError::Corrupt)?;
        let enabled: bool = replaced
            .try_get("enabled")
            .map_err(|_| GatewayAuthorityError::Corrupt)?;
        if deleted_at.is_none() || enabled {
            return Err(GatewayAuthorityError::Corrupt);
        }
    }
    let stored: String = enrollment_sql(
        scope,
        tx.query_opt(
            ENROLLMENT_SECRET_READBACK,
            &[
                &committed.secret_id,
                &committed.connection_id,
                &scope.deployment.as_str(),
                &scope.tenant.as_str(),
                &scope.auth.actor().as_str(),
                &committed.credential_generation,
            ],
        ),
        |_| GatewayAuthorityError::Unavailable,
    )
    .await?
    .ok_or(GatewayAuthorityError::Corrupt)?
    .try_get(0)
    .map_err(|_| GatewayAuthorityError::Corrupt)?;
    let verified = open_tokens(
        vault,
        committed.secret_id,
        &stored,
        &committed_scope,
        committed.credential_generation,
    )
    .map_err(|_| GatewayAuthorityError::Corrupt)?;
    if !token_bytes_equal(&verified, original_tokens) {
        return Err(GatewayAuthorityError::Corrupt);
    }
    Ok(())
}

async fn bounded_db<T, E>(
    deadline: std::time::Instant,
    future: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, GatewayAuthorityError> {
    if std::time::Instant::now() >= deadline {
        return Err(GatewayAuthorityError::Timeout);
    }
    tokio::time::timeout_at(Instant::from_std(deadline), future)
        .await
        .map_err(|_| GatewayAuthorityError::Timeout)?
        .map_err(|_| GatewayAuthorityError::Unavailable)
}

async fn set_local_timeouts_db(
    tx: &tokio_postgres::Transaction<'_>,
    deadline: std::time::Instant,
) -> Result<(), GatewayAuthorityError> {
    let remaining_ms = deadline
        .saturating_duration_since(std::time::Instant::now())
        .as_millis()
        .clamp(1, 10_000);
    let statement = format!(
        "SET LOCAL lock_timeout = '{remaining_ms}ms'; SET LOCAL statement_timeout = '{remaining_ms}ms';"
    );
    bounded_db(deadline, tx.batch_execute(&statement)).await
}

pub(super) async fn list_connections_for_actor(
    pool: &crate::db::pool::DatabasePool,
    deployment: &openmybot_contracts::ids::DeploymentId,
    tenant: &openmybot_contracts::ids::TenantId,
    origin: &str,
    recovery_gate: &crate::recovery_control::RecoveryReadGate,
    auth: &AuthContext,
) -> Result<SdkGatewayConnectionList, GatewayAuthorityError> {
    let expected_actor_gen = i64::try_from(auth.auth_generation().get())
        .map_err(|_| GatewayAuthorityError::NotVisible)?;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let admission = recovery_gate
        .borrow_worker_before(deadline)
        .await
        .map_err(|_| GatewayAuthorityError::Unavailable)?;
    let mut client = bounded_db(deadline, pool.get()).await?;
    let tx = bounded_db(deadline, client.build_transaction().read_only(true).start()).await?;
    set_local_timeouts_db(&tx, deadline).await?;

    let result = async {
        let actor_row = bounded_db(
            deadline,
            tx.query_opt(
                "SELECT u.auth_generation, \
                        EXISTS(SELECT 1 FROM public.revoked_access ra WHERE ra.email = lower(u.email)) AS denied, \
                        EXISTS(SELECT 1 FROM public.user_roles ur WHERE ur.user_id = u.id AND ur.role::text IN ('user', 'admin')) AS has_role \
                 FROM public.users u WHERE u.id = $1",
                &[&auth.actor().as_str()],
            ),
        )
        .await?
        .ok_or(GatewayAuthorityError::NotVisible)?;
        let current_actor_gen: i64 = actor_row
            .try_get("auth_generation")
            .map_err(|_| GatewayAuthorityError::Corrupt)?;
        let denied: bool = actor_row
            .try_get("denied")
            .map_err(|_| GatewayAuthorityError::Corrupt)?;
        let has_role: bool = actor_row
            .try_get("has_role")
            .map_err(|_| GatewayAuthorityError::Corrupt)?;
        if denied || !has_role || current_actor_gen != expected_actor_gen {
            return Err(GatewayAuthorityError::NotVisible);
        }

        let limit = i64::try_from(MAX_SDK_GATEWAY_CONNECTIONS + 1)
            .map_err(|_| GatewayAuthorityError::Corrupt)?;
        let rows = bounded_db(
            deadline,
            tx.query(
                "SELECT sc.id, sc.revision, sc.name, sc.state, sc.enabled, \
                        sc.auth_generation, sc.issuer, \
                        coalesce(op.created_at < statement_timestamp() - interval '60 seconds', true) AS rotation_stalled \
                 FROM public.sdk_gateway_connections sc \
                 LEFT JOIN public.sdk_gateway_operations op \
                   ON op.id = sc.pending_operation_id \
                  AND op.connection_id = sc.id \
                  AND op.deployment_id = sc.deployment_id \
                  AND op.tenant_id = sc.tenant_id \
                  AND op.owner_user_id = sc.owner_user_id \
                 WHERE sc.deployment_id = $1 \
                   AND sc.tenant_id = $2 \
                   AND sc.owner_user_id = $3 \
                   AND sc.deleted_at IS NULL \
                 ORDER BY sc.created_at ASC, sc.id ASC \
                 LIMIT $4",
                &[
                    &deployment.as_str(),
                    &tenant.as_str(),
                    &auth.actor().as_str(),
                    &limit,
                ],
            ),
        )
        .await?;

        let truncated = rows.len() > MAX_SDK_GATEWAY_CONNECTIONS;
        let mut connections = Vec::with_capacity(rows.len().min(MAX_SDK_GATEWAY_CONNECTIONS));
        for row in rows.into_iter().take(MAX_SDK_GATEWAY_CONNECTIONS) {
            let id: Uuid = row
                .try_get("id")
                .map_err(|_| GatewayAuthorityError::Corrupt)?;
            let revision: i64 = row
                .try_get("revision")
                .map_err(|_| GatewayAuthorityError::Corrupt)?;
            let name: String = row
                .try_get("name")
                .map_err(|_| GatewayAuthorityError::Corrupt)?;
            let state_raw: String = row
                .try_get("state")
                .map_err(|_| GatewayAuthorityError::Corrupt)?;
            let enabled: bool = row
                .try_get("enabled")
                .map_err(|_| GatewayAuthorityError::Corrupt)?;
            let conn_auth_gen: i64 = row
                .try_get("auth_generation")
                .map_err(|_| GatewayAuthorityError::Corrupt)?;
            let issuer: String = row
                .try_get("issuer")
                .map_err(|_| GatewayAuthorityError::Corrupt)?;
            let rotation_stalled: bool = row
                .try_get("rotation_stalled")
                .map_err(|_| GatewayAuthorityError::Corrupt)?;
            let state = SdkGatewayConnectionState::parse(&state_raw)
                .ok_or(GatewayAuthorityError::Corrupt)?;
            let id_str = id.to_string();
            let confirmed = match crate::restore_reconfirmation::require_confirmed_before(
                &*tx,
                crate::restore_reconfirmation::RequirementSource {
                    cohort: admission.restore_cohort(),
                    kind: crate::restore_reconfirmation::RequirementKind::SdkSecret,
                    source_ref: &id_str,
                },
                deadline.min(admission.deadline()),
            )
            .await
            {
                Ok(()) => true,
                Err(crate::restore_reconfirmation::RestoreReconfirmationError::NotConfirmed) => {
                    false
                }
                Err(_) => return Err(GatewayAuthorityError::Unavailable),
            };
            let operable_credentials =
                enabled && conn_auth_gen == current_actor_gen && issuer == origin && confirmed;
            let needs_login = match state {
                SdkGatewayConnectionState::Ready => !operable_credentials,
                SdkGatewayConnectionState::RotationPending => {
                    !(operable_credentials && !rotation_stalled)
                }
                SdkGatewayConnectionState::Missing | SdkGatewayConnectionState::AuthRequired => {
                    true
                }
            };
            connections.push(SdkGatewayConnectionSummary {
                connection_id: id_str,
                revision,
                name,
                state,
                enabled,
                needs_login,
            });
        }
        Ok(SdkGatewayConnectionList {
            connections,
            truncated,
        })
    }
    .await;

    let _ = tx.rollback().await;
    result
}

/// Single-transaction local disconnect for all four connection states without touching Vault or
/// strict token authority (`spec revision R490`).
#[allow(clippy::too_many_arguments)]
pub(super) async fn disconnect_connection_for_actor(
    pool: &crate::db::pool::DatabasePool,
    deployment: &openmybot_contracts::ids::DeploymentId,
    tenant: &openmybot_contracts::ids::TenantId,
    audit_key: &[u8],
    recovery_gate: &crate::recovery_control::RecoveryReadGate,
    auth: &AuthContext,
    connection_id: Uuid,
    expected_revision: i64,
) -> Result<SdkGatewayDisconnected, GatewayAuthorityError> {
    if expected_revision <= 0 {
        return Err(GatewayAuthorityError::InvalidInput);
    }
    let expected_actor_gen = i64::try_from(auth.auth_generation().get())
        .map_err(|_| GatewayAuthorityError::NotVisible)?;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let _admission = recovery_gate
        .borrow_worker_before(deadline)
        .await
        .map_err(|_| GatewayAuthorityError::Unavailable)?;
    let mut client = bounded_db(deadline, pool.get()).await?;
    let tx = bounded_db(deadline, client.build_transaction().start()).await?;
    set_local_timeouts_db(&tx, deadline).await?;

    let write = async {
        shared::verify_actor_tx(&tx, auth, expected_actor_gen)
            .await
            .map_err(GatewayAuthorityError::from)?;
        let row = bounded_db(
            deadline,
            tx.query_opt(
                "SELECT revision FROM public.sdk_gateway_connections \
                 WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
                   AND deleted_at IS NULL FOR UPDATE",
                &[
                    &connection_id,
                    &deployment.as_str(),
                    &tenant.as_str(),
                    &auth.actor().as_str(),
                ],
            ),
        )
        .await?
        .ok_or(GatewayAuthorityError::NotVisible)?;
        let revision: i64 = row
            .try_get("revision")
            .map_err(|_| GatewayAuthorityError::Corrupt)?;
        if revision != expected_revision {
            return Err(GatewayAuthorityError::Conflict);
        }
        let now: OffsetDateTime =
            bounded_db(deadline, tx.query_one("SELECT clock_timestamp()", &[]))
                .await?
                .try_get(0)
                .map_err(|_| GatewayAuthorityError::Corrupt)?;
        bounded_db(
            deadline,
            tx.execute(
                "UPDATE public.sdk_gateway_secrets SET retired_at=$5 \
                 WHERE connection_id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
                   AND retired_at IS NULL",
                &[
                    &connection_id,
                    &deployment.as_str(),
                    &tenant.as_str(),
                    &auth.actor().as_str(),
                    &now,
                ],
            ),
        )
        .await?;
        bounded_db(
            deadline,
            tx.execute(
                "UPDATE public.sdk_gateway_operations \
                 SET state='cleared',completed_at=coalesce(completed_at,$5),updated_at=$5 \
                 WHERE connection_id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
                   AND state IN ('pending','staged')",
                &[
                    &connection_id,
                    &deployment.as_str(),
                    &tenant.as_str(),
                    &auth.actor().as_str(),
                    &now,
                ],
            ),
        )
        .await?;
        let affected = bounded_db(
            deadline,
            tx.execute(
                "UPDATE public.sdk_gateway_connections \
                 SET deleted_at=$5,enabled=false,revision=revision+1,updated_at=$5 \
                 WHERE id=$1 AND deployment_id=$2 AND tenant_id=$3 AND owner_user_id=$4 \
                   AND deleted_at IS NULL AND revision=$6",
                &[
                    &connection_id,
                    &deployment.as_str(),
                    &tenant.as_str(),
                    &auth.actor().as_str(),
                    &now,
                    &expected_revision,
                ],
            ),
        )
        .await?;
        if affected != 1 {
            return Err(GatewayAuthorityError::Conflict);
        }
        let (event_id, created_at) = bounded_db(deadline, next_event_coordinates(&tx)).await?;
        let event = AuditEvent {
            id: event_id,
            actor: Some(auth.actor().clone()),
            event_type: AuditEventType::parse("configuration.changed")
                .ok_or(GatewayAuthorityError::Corrupt)?,
            target_kind: AuditLabel::new("sdk_gateway_connection"),
            target_id: Some(
                AuditIdentifier::new(connection_id.to_string())
                    .map_err(|_| GatewayAuthorityError::Corrupt)?,
            ),
            payload: AuditPayload::from_facts(vec![AuditFact::ConfigurationChange(
                AuditLabel::new("gateway_connection_deleted"),
            )])
            .map_err(|_| GatewayAuthorityError::Corrupt)?,
            created_at,
        };
        bounded_db(
            deadline,
            append_event_in_transaction(&tx, &event, audit_key),
        )
        .await?;
        Ok::<(), GatewayAuthorityError>(())
    }
    .await;

    if let Err(error) = write {
        let _ = tx.rollback().await;
        return Err(error);
    }
    tokio::time::timeout_at(Instant::from_std(deadline), tx.commit())
        .await
        .map_err(|_| GatewayAuthorityError::CommitUnknown)?
        .map_err(|_| GatewayAuthorityError::CommitUnknown)?;
    Ok(SdkGatewayDisconnected {
        connection_id: connection_id.to_string(),
        vendor_revocation: SdkGatewayVendorRevocation::NotAttempted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmybot_contracts::auth::{AuthContextBuilder, AuthGeneration, Role};
    use openmybot_contracts::ids::{ActorId, DeploymentId, TenantId};
    use openmybot_domain::vault::{KeyVersion, WrappingKey};

    fn scope(generation: u64) -> Scope {
        let deployment = DeploymentId::new("envelope-deployment");
        let tenant = TenantId::new("envelope-tenant");
        Scope {
            auth: AuthContextBuilder::from_verified_session(
                deployment.clone(),
                tenant.clone(),
                ActorId::new("alice"),
                AuthGeneration::new(generation),
                false,
            )
            .with_role(Role::User)
            .build(),
            deployment,
            tenant,
            connection_id: Uuid::from_u128(46),
            expected_revision: 1,
            auth_generation: i64::try_from(generation).unwrap(),
            issuer: "https://owned.example.test".into(),
            client_id: "owned-client".into(),
            account_id: "owned-account".into(),
            organization_id: Some("owned-organization".into()),
            cancel: CancellationToken::new(),
            deadline: Instant::now() + Duration::from_secs(5),
        }
    }

    fn vault(tenant: &str) -> CredentialRecordVault {
        CredentialRecordVault::single_key(
            TenantId::new(tenant),
            KeyVersion::new(1),
            WrappingKey::from_bytes(vec![0x46; 32]).unwrap(),
        )
    }

    fn tokens() -> acosmi::TokenSet {
        acosmi::TokenSet {
            access_token: "owned-access-token".into(),
            refresh_token: "owned-refresh-token".into(),
            expires_at: "2035-01-01T00:00:00Z".into(),
            scope: "ai account".into(),
            client_id: "owned-client".into(),
            server_url: "https://owned.example.test".into(),
        }
    }

    // These are authenticated-data tests; no Current or confirmation authority is constructed.
    #[test]
    fn strict_envelope_opens_after_current_generation_reseal_and_preserves_tokens() {
        let vault = vault("envelope-tenant");
        let historical = scope(7);
        let current = scope(8);
        let secret = Uuid::new_v4();
        let original = tokens();
        let sealed = seal_tokens(&vault, secret, &historical, 3, &original).unwrap();
        assert_eq!(vault.open_calls(), 0);
        assert!(matches!(
            open_tokens(&vault, secret, &sealed, &current, 3),
            Err(GatewayAuthorityError::Corrupt)
        ));

        let opened =
            open_tokens_at_auth_generation(&vault, secret, &sealed, &current, 3, 7).unwrap();
        assert!(token_bytes_equal(&opened, &original));
        let rebound = seal_tokens(&vault, secret, &current, 3, &opened).unwrap();
        drop(opened);

        let clone = vault.clone();
        let reopened = open_tokens(&clone, secret, &rebound, &current, 3).unwrap();
        assert!(token_bytes_equal(&reopened, &original));
        assert!(matches!(
            open_tokens(&vault, secret, &rebound, &historical, 3),
            Err(GatewayAuthorityError::Corrupt)
        ));
        assert_eq!(vault.open_calls(), 4);
        assert_eq!(clone.open_calls(), 4);
    }

    #[test]
    fn historical_envelope_requires_exact_generations_identity_and_aad() {
        let vault = vault("envelope-tenant");
        let historical = scope(7);
        let current = scope(8);
        let secret = Uuid::new_v4();
        let sealed = seal_tokens(&vault, secret, &historical, 3, &tokens()).unwrap();
        for (secret_id, credential_generation, stored_auth_generation) in
            [(Uuid::new_v4(), 3, 7), (secret, 4, 7), (secret, 3, 6)]
        {
            assert!(matches!(
                open_tokens_at_auth_generation(
                    &vault,
                    secret_id,
                    &sealed,
                    &current,
                    credential_generation,
                    stored_auth_generation,
                ),
                Err(GatewayAuthorityError::Corrupt)
            ));
        }

        let mut other_owner = current.clone();
        other_owner.auth = AuthContextBuilder::from_verified_session(
            current.deployment.clone(),
            current.tenant.clone(),
            ActorId::new("bob"),
            AuthGeneration::new(8),
            false,
        )
        .with_role(Role::User)
        .build();
        let mut other_connection = current.clone();
        other_connection.connection_id = Uuid::new_v4();
        let mut other_issuer = current.clone();
        other_issuer.issuer = "https://other.example.test".into();
        let mut other_client = current.clone();
        other_client.client_id = "another-client".into();
        let mut other_account = current.clone();
        other_account.account_id = "another-account".into();
        let mut other_organization = current.clone();
        other_organization.organization_id = None;
        for mismatched in [
            other_owner,
            other_connection,
            other_issuer,
            other_client,
            other_account,
            other_organization,
        ] {
            assert!(matches!(
                open_tokens_at_auth_generation(&vault, secret, &sealed, &mismatched, 3, 7),
                Err(GatewayAuthorityError::Corrupt)
            ));
        }
        let other_tenant = CredentialRecordVault::single_key(
            TenantId::new("another-tenant"),
            KeyVersion::new(1),
            WrappingKey::from_bytes(vec![0x46; 32]).unwrap(),
        );
        assert!(matches!(
            open_tokens_at_auth_generation(&other_tenant, secret, &sealed, &current, 3, 7),
            Err(GatewayAuthorityError::Corrupt)
        ));
        assert_eq!(other_tenant.open_calls(), 1);
        assert!(open_tokens_at_auth_generation(&vault, secret, &sealed, &current, 3, 7).is_ok());
    }

    #[test]
    fn authenticated_envelope_plaintext_limit_accepts_65536_and_rejects_65537_bytes() {
        let vault = vault("envelope-tenant");
        let scope = scope(7);
        let secret = Uuid::new_v4();
        let original = tokens();
        let sealed = seal_tokens(&vault, secret, &scope, 3, &original).unwrap();
        let plaintext = vault
            .open(
                &secret,
                SecretKind::Model,
                SecretPrincipal::Actor(scope.auth.actor().clone()),
                principal(scope.connection_id),
                &sealed,
            )
            .unwrap()
            .into_secret();
        let mut padded = Zeroizing::new(plaintext.expose().to_vec());
        assert!(padded.len() < 65_536);
        padded.resize(65_536, b' ');
        let at_limit = vault
            .seal(
                &secret,
                SecretKind::Model,
                SecretPrincipal::Actor(scope.auth.actor().clone()),
                principal(scope.connection_id),
                &SecretBytes::new(padded.to_vec()),
            )
            .unwrap();
        let opened = open_tokens(&vault, secret, &at_limit, &scope, 3).unwrap();
        assert!(token_bytes_equal(&opened, &original));
        padded.push(b' ');
        let over_limit = vault
            .seal(
                &secret,
                SecretKind::Model,
                SecretPrincipal::Actor(scope.auth.actor().clone()),
                principal(scope.connection_id),
                &SecretBytes::new(padded.to_vec()),
            )
            .unwrap();
        assert!(matches!(
            open_tokens(&vault, secret, &over_limit, &scope, 3),
            Err(GatewayAuthorityError::Corrupt)
        ));
    }

    #[test]
    fn r494_resolve_effective_connection_name_backfills_default_only_and_preserves_custom_alias() {
        assert_eq!(
            resolve_effective_connection_name("Acosmi", Some("Alice · alice@example.com")),
            "Alice · alice@example.com"
        );
        assert_eq!(resolve_effective_connection_name("Acosmi", None), "Acosmi");
        assert_eq!(
            resolve_effective_connection_name("My Work Key", Some("Alice · alice@example.com")),
            "My Work Key"
        );
        assert_eq!(
            resolve_effective_connection_name(
                "Existing · old@example.com",
                Some("New · new@example.com")
            ),
            "Existing · old@example.com"
        );
        assert_eq!(
            resolve_effective_connection_name("Acosmi", Some("bad\nctrl")),
            "Acosmi"
        );
        let oversized = "a".repeat(101);
        assert_eq!(
            resolve_effective_connection_name("Acosmi", Some(&oversized)),
            "Acosmi"
        );
    }
}
