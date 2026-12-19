//! Account bridge persisted model catalog inventory (native 0057, spec revision R486).

crate::db::tables::define_table! {
    table = "account_bridge_model_catalogs";
    model_id: String = ("model_id", "text", true),
    connection_id: uuid::Uuid = ("connection_id", "uuid", true),
    deployment_id: String = ("deployment_id", "text", true),
    tenant_id: String = ("tenant_id", "text", true),
    owner_user_id: String = ("owner_user_id", "text", true),
    model: String = ("model", "text", true),
    name: String = ("name", "text", true),
    catalog_revision: i64 = ("catalog_revision", "bigint", true),
    retired: bool = ("retired", "boolean", true),
    refreshed_at: time::OffsetDateTime = ("refreshed_at", "timestamp with time zone", true),
    created_at: time::OffsetDateTime = ("created_at", "timestamp with time zone", true),
    updated_at: time::OffsetDateTime = ("updated_at", "timestamp with time zone", true),
}
