//! Durable account bridge login attempts (native 0057, spec revision R486).

crate::db::tables::define_table! {
    table = "account_bridge_login_attempts";
    id: uuid::Uuid = ("id", "uuid", true),
    deployment_id: String = ("deployment_id", "text", true),
    tenant_id: String = ("tenant_id", "text", true),
    owner_user_id: String = ("owner_user_id", "text", true),
    connector_id: String = ("connector_id", "text", true),
    connection_id: Option<uuid::Uuid> = ("connection_id", "uuid", false),
    state: String = ("state", "text", true),
    created_at: time::OffsetDateTime = ("created_at", "timestamp with time zone", true),
    expires_at: time::OffsetDateTime = ("expires_at", "timestamp with time zone", true),
    completed_at: Option<time::OffsetDateTime> = ("completed_at", "timestamp with time zone", false),
    updated_at: time::OffsetDateTime = ("updated_at", "timestamp with time zone", true),
}
