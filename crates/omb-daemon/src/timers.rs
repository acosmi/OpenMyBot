//! Wakes for the next scheduled slot and hands committed events to the existing dispatcher.
use crate::{ChannelError, Connection, DaemonError, STORE_BUDGET, Task};
use omb_store::{TimerAdvance, TimerView, advance_due_timer, next_timer_at};
use serde_json::{Value, json};
use std::{future::pending, sync::Arc, time::Duration};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::{
    sync::Notify,
    time::{Instant, sleep},
};

const TIMER_RECHECK: Duration = Duration::from_secs(1);

pub(crate) fn start(connection: Connection, wake: Arc<Notify>, dispatch: Arc<Notify>) -> Task {
    Task::spawn(connection, move |mut client, mut stop| async move {
        while matches!(
            stop.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ) {
            match advance_due_timer(&mut client, Instant::now() + STORE_BUDGET)
                .await
                .map_err(|_| ChannelError::StoreFailed)?
            {
                TimerAdvance::Fired => dispatch.notify_one(),
                TimerAdvance::Advanced => {}
                TimerAdvance::Idle => {
                    let next = tokio::select! {
                        biased;
                        _ = &mut stop => break,
                        next = next_timer_at(&client) => next.map_err(|_| ChannelError::StoreFailed)?,
                    };
                    tokio::select! {
                        biased;
                        _ = &mut stop => break,
                        () = wake.notified() => {}
                        () = wait_for_due(next) => {}
                    }
                }
            }
        }
        Ok(())
    })
}

async fn wait_for_due(next: Option<OffsetDateTime>) {
    let Some(next) = next else {
        return pending().await;
    };
    let remaining = || Duration::try_from(next - OffsetDateTime::now_utc()).unwrap_or_default();
    let mut delay = remaining();
    if delay.is_zero() {
        // Idle may still have a due row locked by a control transaction or behind a full queue.
        sleep(TIMER_RECHECK).await;
        return;
    }
    // Monotonic sleep may stop advancing during system sleep. Recheck wall time without a store
    // round trip while the slot is in the future. PostgreSQL decides whether it is actually due.
    while !delay.is_zero() {
        sleep(delay.min(TIMER_RECHECK)).await;
        delay = remaining();
    }
}

pub(crate) fn view(timer: TimerView) -> Result<Value, DaemonError> {
    let rfc3339 = |at: OffsetDateTime| at.format(&Rfc3339).map_err(|_| DaemonError::TimerFailed);
    Ok(json!({
        "timer_id": timer.timer_id,
        "binding_id": timer.binding_id,
        "name": timer.name,
        "kind": timer.kind.as_str(),
        "cron_expr": timer.cron_expr,
        "timezone": timer.timezone,
        "next_fire_at": timer.next_fire_at.map(rfc3339).transpose()?,
        "prompt": timer.prompt,
        "notify_policy": timer.notify_policy.as_str(),
        "misfire_policy": timer.misfire_policy.as_str(),
        "max_runs": timer.max_runs,
        "fired_count": timer.fired_count,
        "status": timer.status.as_str(),
        "last_fired_at": timer.last_fired_at.map(rfc3339).transpose()?,
        "created_at": rfc3339(timer.created_at)?,
        "updated_at": rfc3339(timer.updated_at)?,
    }))
}
