//! Product-owned PostgreSQL migrations, control-token records, pairing and binding lifecycle.
mod bindings;
mod control_tokens;
mod cron;
mod deliveries;
mod events;
mod host_sessions;
mod migration;
mod notifications;
mod pairing;
mod reply_locale;
mod sweep;
#[cfg(feature = "testkit")]
pub mod testkit;
mod timers;

pub use bindings::{
    AuthorityRow, BindingView, GrantKind, HostBinding, HostBindingState, HostKind, IdentityKey,
    NewReceiver, OpenRun, ResetDone, RunDeadline, Settled, activate_host, activate_receiver,
    authority_row, host_binding_state, list_bindings, reconfirm_binding, reset_thread,
    revoke_binding,
};
pub use control_tokens::{
    ControlTokenRecord, ControlTokenStart, HeartbeatTick, read_heartbeat, start_control_token,
    stop_control_token, touch_heartbeat,
};
pub use deliveries::{
    Claimed, DeliveryContent, ErrorCode, Finish, RunResultFacts, SendTarget, claim_delivery,
    finish_delivery, mark_sending_unknown, run_result_facts, send_target,
};
pub use events::*;
pub use host_sessions::*;
pub use migration::{MigrationReport, migrate};
pub use notifications::{
    MinNotifyInterval, NotifyPolicyChange, QuietHours, set_binding_notify_policy,
};
pub use pairing::{
    AcceptedEvent, ChannelKind, PairAttempt, PairCode, PairOutcome, PairStart, PairStarted,
    pair_attempt, pair_start,
};
pub use reply_locale::{BindingLocales, ChannelLocale, Messages};
pub use sweep::{clear_content, delete_expired};
pub use timers::{
    MisfirePolicy, NewTimer, NotifyPolicy, TIMER_LIST_PAGE_SIZE, TimerAdvance, TimerKind,
    TimerSchedule, TimerStatus, TimerView, add_timer, advance_due_timer, list_timers,
    next_timer_at, pause_timer, remove_timer, resume_timer,
};

pub const KEY_MAX: usize = 128;
pub const PAIR_CODE_LEN: usize = 8;
pub const PAIR_TTL: std::time::Duration = std::time::Duration::from_secs(600);
pub const PAIR_FAIL_LIMIT: i64 = 5;
/// Lock duration after the limit is reached; also the window the failures must fall within.
pub const PAIR_LOCK: std::time::Duration = std::time::Duration::from_secs(3600);
pub const RUN_DEADLINE_MAX: u32 = 86_400;
/// UTF-8 bytes of an accepted message text.
pub const MSG_TEXT_MAX: usize = 4096;
/// Pending events per binding before new messages are refused.
pub const DISPATCH_QUEUE_MAX: i64 = 20;
/// Runs one host thread list returns, newest first.
pub const MCP_LIST_MAX: i64 = 50;
pub const ACCEPT_TX_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);
pub const EVENT_PAST_WINDOW: std::time::Duration = std::time::Duration::from_secs(24 * 3600);
pub const EVENT_FUTURE_WINDOW: std::time::Duration = std::time::Duration::from_secs(5 * 60);
/// How far back the status view lists ended interruption intervals.
pub const GAP_DISPLAY: std::time::Duration = std::time::Duration::from_secs(7 * 24 * 3600);
/// Internal deadline of the read functions, which take no deadline parameter.
pub(crate) const READ_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    #[error("omb_migration_drift")]
    MigrationDrift,
    #[error("omb_schema_newer")]
    SchemaNewer,
    #[error("omb_migration_failed")]
    MigrationFailed,
    #[error("control_token_failed")]
    ControlTokenFailed,
    #[error("channel_already_bound")]
    ChannelAlreadyBound,
    #[error("receiver_not_active")]
    ReceiverNotActive,
    #[error("binding_not_found")]
    BindingNotFound,
    #[error("binding_state_invalid")]
    BindingStateInvalid,
    #[error("binding_failed")]
    BindingFailed,
    #[error("event_failed")]
    EventFailed,
    #[error("dispatch_failed")]
    DispatchFailed,
    #[error("gap_failed")]
    GapFailed,
    #[error("host_session_failed")]
    HostSessionFailed,
    #[error("delivery_failed")]
    DeliveryFailed,
    #[error("sweep_failed")]
    SweepFailed,
    #[error("reconcile_failed")]
    ReconcileFailed,
    #[error("timer_invalid")]
    TimerInvalid,
    #[error("timer_cron_invalid")]
    TimerCronInvalid,
    #[error("timer_timezone_invalid")]
    TimerTimezoneInvalid,
    #[error("timer_not_found")]
    TimerNotFound,
    #[error("timer_state_invalid")]
    TimerStateInvalid,
    #[error("timer_failed")]
    TimerFailed,
}

pub(crate) fn timely<T>(
    deadline: tokio::time::Instant,
    result: Result<T, StoreError>,
    error: StoreError,
) -> Result<T, StoreError> {
    match result {
        Err(original) => Err(original),
        Ok(_) if tokio::time::Instant::now() >= deadline => Err(error),
        Ok(value) => Ok(value),
    }
}
pub(crate) async fn command(
    client: &tokio_postgres::Client,
    sql: &str,
    deadline: tokio::time::Instant,
    error: StoreError,
) -> Result<(), StoreError> {
    timely(deadline, Ok(()), error)?;
    let result = tokio::time::timeout_at(deadline, client.batch_execute(sql))
        .await
        .map_err(|_| error)?
        .map_err(|_| error);
    timely(deadline, result, error)
}
pub(crate) async fn finish<T>(
    client: &tokio_postgres::Client,
    deadline: tokio::time::Instant,
    result: Result<T, StoreError>,
    error: StoreError,
) -> Result<T, StoreError> {
    let result = match result {
        Ok(value) => command(client, "COMMIT", deadline, error)
            .await
            .map(|()| value),
        Err(error) => Err(error),
    };
    if result.is_err() {
        // The caller still owns Client/driver. Even a lost COMMIT reply is a failure; a bounded
        // rollback acknowledgement does not turn it into a retry or claim that commit did not occur.
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.batch_execute("ROLLBACK"),
        )
        .await;
    }
    timely(deadline, result, error)
}
pub(crate) async fn rows(
    client: &(impl tokio_postgres::GenericClient + Sync),
    sql: &str,
    parameters: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    deadline: tokio::time::Instant,
    error: StoreError,
) -> Result<Vec<tokio_postgres::Row>, StoreError> {
    timely(deadline, Ok(()), error)?;
    let result = tokio::time::timeout_at(deadline, client.query(sql, parameters))
        .await
        .map_err(|_| error)?
        .map_err(|_| error);
    timely(deadline, result, error)
}
/// Like [`rows`], but a unique-constraint violation becomes `conflict`.
pub(crate) async fn unique_rows(
    client: &tokio_postgres::Client,
    sql: &str,
    parameters: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    deadline: tokio::time::Instant,
    conflict: StoreError,
    error: StoreError,
) -> Result<Vec<tokio_postgres::Row>, StoreError> {
    timely(deadline, Ok(()), error)?;
    let result = tokio::time::timeout_at(deadline, client.query(sql, parameters))
        .await
        .map_err(|_| error)?
        .map_err(|failure| {
            if failure.code() == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION) {
                conflict
            } else {
                error
            }
        });
    timely(deadline, result, error)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn new_store_error_variants_display_fixed_codes() {
        assert_eq!(StoreError::DeliveryFailed.to_string(), "delivery_failed");
        assert_eq!(StoreError::SweepFailed.to_string(), "sweep_failed");
        assert_eq!(StoreError::ReconcileFailed.to_string(), "reconcile_failed");
    }
}
