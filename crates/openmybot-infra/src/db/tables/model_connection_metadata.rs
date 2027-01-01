//! `public.model_connection_metadata` custom model metadata side table (native 0061).
//!
//! Kept separate from `public.model_connections` with no incoming foreign key so recording
//! custom model capability metadata never modifies `model_connections` schema.

crate::db::tables::define_table! {
    table = "model_connection_metadata";
    connection_id: uuid::Uuid = ("connection_id", "uuid", true),
    deployment_id: String = ("deployment_id", "text", true),
    tenant_id: String = ("tenant_id", "text", true),
    owner_user_id: String = ("owner_user_id", "text", true),
    image_input: Option<bool> = ("image_input", "boolean", false),
    supported_thinking_efforts: Option<Vec<Option<String>>> = ("supported_thinking_efforts", "text[]", false),
    default_thinking_effort: Option<String> = ("default_thinking_effort", "text", false),
    vendor_brand: Option<String> = ("vendor_brand", "text", false),
    updated_at: time::OffsetDateTime = ("updated_at", "timestamp with time zone", true),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_row_has_nine_columns_and_renders_visible_debug() {
        assert_eq!(COLUMNS.len(), 9);
        assert_eq!(COLUMN_SPECS.len(), 9);
        let row = Row {
            connection_id: uuid::Uuid::from_u128(1),
            deployment_id: "dep".to_owned(),
            tenant_id: "ten".to_owned(),
            owner_user_id: "owner".to_owned(),
            image_input: Some(true),
            supported_thinking_efforts: Some(vec![Some("low".to_owned()), Some("high".to_owned())]),
            default_thinking_effort: Some("high".to_owned()),
            vendor_brand: Some("anthropic".to_owned()),
            updated_at: time::OffsetDateTime::UNIX_EPOCH,
        };
        let rendered = format!("{row:?}");
        assert!(rendered.contains("model_connection_metadata"));
        assert!(rendered.contains("anthropic"));
        assert!(!rendered.contains("<redacted>"));
    }
}
