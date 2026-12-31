//! SDK Gateway model catalog inventory (native 0056, spec revision R489; native 0059, spec revision R492).

crate::db::tables::define_table! {
    table = "sdk_gateway_model_catalogs";
    model_id: String = ("model_id", "text", true),
    connection_id: uuid::Uuid = ("connection_id", "uuid", true),
    deployment_id: String = ("deployment_id", "text", true),
    tenant_id: String = ("tenant_id", "text", true),
    owner_user_id: String = ("owner_user_id", "text", true),
    model: String = ("model", "text", true),
    protocol: String = ("protocol", "text", true),
    name: String = ("name", "text", true),
    image_input: Option<bool> = ("image_input", "boolean", false),
    request_betas: String = ("request_betas", "text", true),
    catalog_revision: i64 = ("catalog_revision", "bigint", true),
    retired: bool = ("retired", "boolean", true),
    refreshed_at: time::OffsetDateTime = ("refreshed_at", "timestamp with time zone", true),
    created_at: time::OffsetDateTime = ("created_at", "timestamp with time zone", true),
    updated_at: time::OffsetDateTime = ("updated_at", "timestamp with time zone", true),
    free_pool_eligible: Option<bool> = ("free_pool_eligible", "boolean", false),
    thinking_levels: Option<Vec<Option<String>>> = ("thinking_levels", "text[]", false),
    vendor_provider: Option<String> = ("vendor_provider", "text", false),
}
