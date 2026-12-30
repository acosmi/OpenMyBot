//! `public.model_connection_probes` probe status side table (native 0060).
//!
//! Kept separate from `public.model_connections` with no incoming foreign key so recording
//! probe status never modifies `model_connections` schema or revision.

crate::db::tables::define_table! {
    table = "model_connection_probes";
    connection_id: uuid::Uuid = ("connection_id", "uuid", true),
    deployment_id: String = ("deployment_id", "text", true),
    tenant_id: String = ("tenant_id", "text", true),
    owner_user_id: String = ("owner_user_id", "text", true),
    config_fingerprint: String = ("config_fingerprint", "text", true),
    outcome: String = ("outcome", "text", true),
    http_status: Option<i16> = ("http_status", "smallint", false),
    latency_ms: i32 = ("latency_ms", "integer", true),
    tested_at: time::OffsetDateTime = ("tested_at", "timestamp with time zone", true),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_row_has_nine_columns_and_keeps_config_fingerprint_visible_in_debug() {
        assert_eq!(COLUMNS.len(), 9);
        assert_eq!(COLUMN_SPECS.len(), 9);
        let fingerprint = "a".repeat(64);
        let row = Row {
            connection_id: uuid::Uuid::from_u128(1),
            deployment_id: "dep".to_owned(),
            tenant_id: "ten".to_owned(),
            owner_user_id: "owner".to_owned(),
            config_fingerprint: fingerprint.clone(),
            outcome: "reachable".to_owned(),
            http_status: Some(200),
            latency_ms: 42,
            tested_at: time::OffsetDateTime::UNIX_EPOCH,
        };
        let rendered = format!("{row:?}");
        assert!(rendered.contains("model_connection_probes"));
        assert!(rendered.contains(&fingerprint));
        assert!(!rendered.contains("<redacted>"));
    }
}
