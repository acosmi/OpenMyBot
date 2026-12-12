use crate::bindings::refusal;
use crate::cron::{CronSchedule, validate_timezone};
use crate::events::{OMB_NS, pending_dispatch_count, run_id, uuid_v5};
use crate::{
    ACCEPT_TX_BUDGET, DISPATCH_QUEUE_MAX, KEY_MAX, MSG_TEXT_MAX, READ_BUDGET, StoreError, rows,
};
use sha2::{Digest, Sha256};
use std::str::FromStr;
use time::{Duration, OffsetDateTime};
use tokio::time::{Instant, timeout_at};
use tokio_postgres::{Client, Row};
use uuid::Uuid;

const ERROR: StoreError = StoreError::TimerFailed;
const MISFIRE_GRACE: Duration = Duration::seconds(60);
/// Maximum number of timers in one control response, with one additional row read for paging.
pub const TIMER_LIST_PAGE_SIZE: usize = 16;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NotifyPolicy {
    Always,
    #[default]
    OnSignal,
    Silent,
}

impl NotifyPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::OnSignal => "on_signal",
            Self::Silent => "silent",
        }
    }
}

impl FromStr for NotifyPolicy {
    type Err = StoreError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "always" => Ok(Self::Always),
            "on_signal" => Ok(Self::OnSignal),
            "silent" => Ok(Self::Silent),
            _ => Err(StoreError::TimerInvalid),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MisfirePolicy {
    #[default]
    CoalesceLatest,
    Skip,
}

impl MisfirePolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CoalesceLatest => "coalesce_latest",
            Self::Skip => "skip",
        }
    }
}

impl FromStr for MisfirePolicy {
    type Err = StoreError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "coalesce_latest" => Ok(Self::CoalesceLatest),
            "skip" => Ok(Self::Skip),
            _ => Err(StoreError::TimerInvalid),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerKind {
    OneShot,
    Cron,
}

impl TimerKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OneShot => "one_shot",
            Self::Cron => "cron",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerStatus {
    Active,
    Paused,
    Completed,
}

impl TimerStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Paused => "paused",
            Self::Completed => "completed",
        }
    }
}

pub enum TimerSchedule {
    OneShot(OffsetDateTime),
    Cron(String),
}

pub struct NewTimer {
    pub binding_id: Uuid,
    pub name: String,
    pub schedule: TimerSchedule,
    pub timezone: String,
    pub prompt: String,
    pub notify_policy: NotifyPolicy,
    pub misfire_policy: MisfirePolicy,
    pub max_runs: Option<i32>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct TimerView {
    pub timer_id: Uuid,
    pub binding_id: Uuid,
    pub name: String,
    pub kind: TimerKind,
    pub cron_expr: Option<String>,
    pub timezone: String,
    pub next_fire_at: Option<OffsetDateTime>,
    pub prompt: String,
    pub notify_policy: NotifyPolicy,
    pub misfire_policy: MisfirePolicy,
    pub max_runs: Option<i32>,
    pub fired_count: i64,
    pub status: TimerStatus,
    pub last_fired_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl TimerView {
    fn from_row(row: &Row) -> Result<Self, StoreError> {
        let kind = match row.try_get::<_, &str>("kind").map_err(|_| ERROR)? {
            "one_shot" => TimerKind::OneShot,
            "cron" => TimerKind::Cron,
            _ => return Err(ERROR),
        };
        let status = match row.try_get::<_, &str>("status").map_err(|_| ERROR)? {
            "active" => TimerStatus::Active,
            "paused" => TimerStatus::Paused,
            "completed" => TimerStatus::Completed,
            _ => return Err(ERROR),
        };
        Ok(Self {
            timer_id: row.try_get("timer_id").map_err(|_| ERROR)?,
            binding_id: row.try_get("binding_id").map_err(|_| ERROR)?,
            name: row.try_get("name").map_err(|_| ERROR)?,
            kind,
            cron_expr: row.try_get("cron_expr").map_err(|_| ERROR)?,
            timezone: row.try_get("timezone").map_err(|_| ERROR)?,
            next_fire_at: row.try_get("next_fire_at").map_err(|_| ERROR)?,
            prompt: row.try_get("prompt").map_err(|_| ERROR)?,
            notify_policy: row
                .try_get::<_, &str>("notify_policy")
                .map_err(|_| ERROR)?
                .parse()
                .map_err(|_| ERROR)?,
            misfire_policy: row
                .try_get::<_, &str>("misfire_policy")
                .map_err(|_| ERROR)?
                .parse()
                .map_err(|_| ERROR)?,
            max_runs: row.try_get("max_runs").map_err(|_| ERROR)?,
            fired_count: row.try_get("fired_count").map_err(|_| ERROR)?,
            status,
            last_fired_at: row.try_get("last_fired_at").map_err(|_| ERROR)?,
            created_at: row.try_get("created_at").map_err(|_| ERROR)?,
            updated_at: row.try_get("updated_at").map_err(|_| ERROR)?,
        })
    }
}

/// Creates a timer while its sender binding is active.
pub async fn add_timer(
    client: &Client,
    timer: NewTimer,
    deadline: Instant,
) -> Result<TimerView, StoreError> {
    if !(1..=KEY_MAX).contains(&timer.name.len())
        || timer.name.contains('\0')
        || !(1..=MSG_TEXT_MAX).contains(&timer.prompt.len())
        || timer.prompt.contains('\0')
        || timer.max_runs.is_some_and(|runs| runs < 1)
    {
        return Err(StoreError::TimerInvalid);
    }
    let (kind, expr, next) = match &timer.schedule {
        TimerSchedule::OneShot(at) => {
            validate_timezone(&timer.timezone)?;
            (TimerKind::OneShot, None, *at)
        }
        TimerSchedule::Cron(expr) => {
            if expr.len() > MSG_TEXT_MAX {
                return Err(StoreError::TimerCronInvalid);
            }
            let cron = CronSchedule::parse(expr, &timer.timezone)?;
            let now = rows(client, "SELECT statement_timestamp()", &[], deadline, ERROR).await?;
            let now = now.first().ok_or(ERROR)?.try_get(0).map_err(|_| ERROR)?;
            (
                TimerKind::Cron,
                Some(expr.as_str()),
                cron.next_fire_after(now)?,
            )
        }
    };
    let inserted = rows(
        client,
        "WITH sender AS MATERIALIZED (
             SELECT binding_id FROM openmybot.channel_bindings
             WHERE binding_id=$2 AND binding_kind='sender' AND status='active' FOR SHARE
         ) INSERT INTO openmybot.timers(timer_id,binding_id,name,kind,cron_expr,timezone,next_fire_at,
             prompt,notify_policy,misfire_policy,max_runs,status,created_at,updated_at)
         SELECT $1,binding_id,$3,$4,$5,$6,$7,$8,$9,$10,$11,'active',statement_timestamp(),statement_timestamp()
         FROM sender RETURNING *",
        &[&Uuid::now_v7(), &timer.binding_id, &timer.name, &kind.as_str(), &expr, &timer.timezone,
          &next, &timer.prompt, &timer.notify_policy.as_str(), &timer.misfire_policy.as_str(), &timer.max_runs],
        deadline,
        ERROR,
    )
    .await?;
    match inserted.first() {
        Some(row) => TimerView::from_row(row),
        None => Err(refusal(client, timer.binding_id, deadline).await),
    }
}

/// Reads one page in timer ID order and includes a following row when more timers remain.
pub async fn list_timers(
    client: &Client,
    after: Option<Uuid>,
) -> Result<Vec<TimerView>, StoreError> {
    rows(
        client,
        "SELECT * FROM openmybot.timers WHERE $1::uuid IS NULL OR timer_id>$1 ORDER BY timer_id LIMIT $2",
        &[&after, &(TIMER_LIST_PAGE_SIZE as i64 + 1)],
        Instant::now() + READ_BUDGET,
        ERROR,
    )
    .await?
    .iter()
    .map(TimerView::from_row)
    .collect()
}

/// Pausing keeps the scheduled slot so the timer's misfire policy applies when resumed.
pub async fn pause_timer(
    client: &Client,
    timer_id: Uuid,
    deadline: Instant,
) -> Result<TimerView, StoreError> {
    let found = rows(
        client,
        "UPDATE openmybot.timers SET status='paused',
             updated_at=CASE WHEN status='active' THEN statement_timestamp() ELSE updated_at END
         WHERE timer_id=$1 AND status<>'completed' RETURNING *",
        &[&timer_id],
        deadline,
        ERROR,
    )
    .await?;
    if let Some(row) = found.first() {
        return TimerView::from_row(row);
    }
    let found = rows(
        client,
        "SELECT 1 FROM openmybot.timers WHERE timer_id=$1",
        &[&timer_id],
        deadline,
        ERROR,
    )
    .await?;
    Err(if found.is_empty() {
        StoreError::TimerNotFound
    } else {
        StoreError::TimerStateInvalid
    })
}

/// A timer can resume only while its sender binding is active.
pub async fn resume_timer(
    client: &Client,
    timer_id: Uuid,
    deadline: Instant,
) -> Result<TimerView, StoreError> {
    let found = rows(
        client,
        "WITH sender AS MATERIALIZED (
             SELECT b.binding_id FROM openmybot.channel_bindings b
             JOIN openmybot.timers t ON t.binding_id=b.binding_id
             WHERE t.timer_id=$1 AND b.binding_kind='sender' AND b.status='active' FOR SHARE OF b
         ) UPDATE openmybot.timers t SET status='active',
             updated_at=CASE WHEN status='paused' THEN statement_timestamp() ELSE updated_at END
         FROM sender WHERE t.timer_id=$1 AND t.binding_id=sender.binding_id
           AND t.status<>'completed' AND t.next_fire_at IS NOT NULL RETURNING t.*",
        &[&timer_id],
        deadline,
        ERROR,
    )
    .await?;
    if let Some(row) = found.first() {
        return TimerView::from_row(row);
    }
    let found = rows(
        client,
        "SELECT status='completed' OR next_fire_at IS NULL FROM openmybot.timers WHERE timer_id=$1",
        &[&timer_id],
        deadline,
        ERROR,
    )
    .await?;
    let row = found.first().ok_or(StoreError::TimerNotFound)?;
    Err(if row.try_get(0).map_err(|_| ERROR)? {
        StoreError::TimerStateInvalid
    } else {
        StoreError::BindingStateInvalid
    })
}

pub async fn remove_timer(
    client: &Client,
    timer_id: Uuid,
    deadline: Instant,
) -> Result<(), StoreError> {
    let removed = rows(
        client,
        "DELETE FROM openmybot.timers WHERE timer_id=$1 RETURNING 1",
        &[&timer_id],
        deadline,
        ERROR,
    )
    .await?;
    removed.first().ok_or(StoreError::TimerNotFound).map(|_| ())
}

/// Absolute wake time for the daemon. Whether the slot is due is decided by PostgreSQL.
pub async fn next_timer_at(client: &Client) -> Result<Option<OffsetDateTime>, StoreError> {
    let found = rows(
        client,
        "SELECT min(next_fire_at) FROM openmybot.timers WHERE status='active'",
        &[],
        Instant::now() + READ_BUDGET,
        ERROR,
    )
    .await?;
    found.first().ok_or(ERROR)?.try_get(0).map_err(|_| ERROR)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerAdvance {
    /// No due timer could advance. A full pending queue keeps its slot for a later scan.
    Idle,
    /// A due timer was paused, skipped, or advanced past an already recorded slot.
    Advanced,
    /// A new event and the timer state committed together.
    Fired,
}

/// Advances at most one due timer. Queue admission and event creation use the same sender lock
/// as interactive acceptance. An inactive binding pauses the timer before any event is written.
pub async fn advance_due_timer(
    client: &mut Client,
    deadline: Instant,
) -> Result<TimerAdvance, StoreError> {
    let tx = timeout_at(deadline, client.transaction())
        .await
        .map_err(|_| ERROR)?
        .map_err(|_| ERROR)?;
    let outcome = async {
        timeout_at(deadline, tx.batch_execute(&format!("SET LOCAL statement_timeout={}", ACCEPT_TX_BUDGET.as_millis())))
            .await.map_err(|_| ERROR)?.map_err(|_| ERROR)?;
        let found = rows(
            &tx,
            "SELECT t.timer_id,t.binding_id,t.cron_expr,t.timezone,t.next_fire_at,t.prompt,
                    t.misfire_policy,t.notify_policy,t.max_runs,t.fired_count,
                    (b.binding_kind='sender' AND b.status='active') AS sender_active,
                    statement_timestamp() AS now
             FROM openmybot.channel_bindings b JOIN openmybot.timers t ON t.binding_id=b.binding_id
             WHERE t.status='active' AND t.next_fire_at<=statement_timestamp()
               AND (b.binding_kind<>'sender' OR b.status<>'active'
                    OR (t.misfire_policy='skip' AND t.next_fire_at<statement_timestamp()-make_interval(secs=>$2))
                    OR (SELECT count(*) FROM openmybot.channel_events e
                        WHERE e.binding_id=t.binding_id AND e.dispatch_status='pending')<$1)
             ORDER BY t.next_fire_at,t.timer_id LIMIT 1
             FOR NO KEY UPDATE OF b SKIP LOCKED FOR UPDATE OF t SKIP LOCKED",
            &[&DISPATCH_QUEUE_MAX, &MISFIRE_GRACE.as_seconds_f64()],
            deadline,
            ERROR,
        ).await?;
        let Some(timer) = found.first() else { return Ok(TimerAdvance::Idle) };
        let timer_id: Uuid = timer.try_get("timer_id").map_err(|_| ERROR)?;
        if !timer.try_get::<_, bool>("sender_active").map_err(|_| ERROR)? {
            rows(&tx, "UPDATE openmybot.timers SET status='paused',updated_at=statement_timestamp() WHERE timer_id=$1", &[&timer_id], deadline, ERROR).await?;
            return Ok(TimerAdvance::Advanced);
        }
        let binding_id: Uuid = timer.try_get("binding_id").map_err(|_| ERROR)?;
        let due: OffsetDateTime = timer.try_get("next_fire_at").map_err(|_| ERROR)?;
        let now: OffsetDateTime = timer.try_get("now").map_err(|_| ERROR)?;
        let misfire: MisfirePolicy = timer.try_get::<_, &str>("misfire_policy").map_err(|_| ERROR)?.parse().map_err(|_| ERROR)?;
        let skip = misfire == MisfirePolicy::Skip && now - due > MISFIRE_GRACE;
        // The selection avoids full queues. Count again after taking the sender lock because a
        // platform event may have committed after the selection's snapshot was taken.
        if !skip && pending_dispatch_count(&tx, binding_id, deadline, ERROR).await? >= DISPATCH_QUEUE_MAX {
            return Ok(TimerAdvance::Idle);
        }
        let expr: Option<&str> = timer.try_get("cron_expr").map_err(|_| ERROR)?;
        let cron = expr.map(|expr| {
            let timezone = timer.try_get("timezone").map_err(|_| ERROR)?;
            CronSchedule::parse(expr, timezone).map_err(|_| ERROR)
        }).transpose()?;
        let mut slot = due;
        let fired = if skip {
            false
        } else {
            if let Some(cron) = &cron && misfire == MisfirePolicy::CoalesceLatest {
                slot = cron.latest_fire_at_or_before(now)?;
            }
            let event_key = format!("timer:{timer_id}:{}", slot.unix_timestamp());
            let record_id = uuid_v5(OMB_NS, &event_key);
            let run_id = run_id(binding_id, record_id).to_string();
            let prompt: &str = timer.try_get("prompt").map_err(|_| ERROR)?;
            let notify_policy: &str = timer.try_get("notify_policy").map_err(|_| ERROR)?;
            let text_sha256 = Sha256::digest(prompt.as_bytes());
            let inserted = rows(
                &tx,
                "INSERT INTO openmybot.channel_events(record_id,record_kind,channel_kind,source_key,event_key,
                     event_type,occurred_at,accepted_at,sender_key,chat_key,binding_id,disposition,
                     text,text_sha256,run_id,thread_id,dispatch_status,notify_policy)
                 SELECT $1,'event',b.channel_kind,b.source_key,$2,'timer.fired',$3,statement_timestamp(),
                     b.sender_key,b.chat_key,b.binding_id,'accepted_message',$4,$5,$6,b.thread_id,'pending',$8
                 FROM openmybot.channel_bindings b WHERE b.binding_id=$7
                 ON CONFLICT (channel_kind,source_key,event_key) DO NOTHING RETURNING record_id",
                &[&record_id, &event_key, &slot, &prompt, &text_sha256.as_slice(), &run_id, &binding_id, &notify_policy],
                deadline,
                ERROR,
            ).await?;
            !inserted.is_empty()
        };
        let max_runs: Option<i32> = timer.try_get("max_runs").map_err(|_| ERROR)?;
        let fired_count: i64 = timer.try_get("fired_count").map_err(|_| ERROR)?;
        let reached_limit = max_runs.is_some_and(|max| fired_count + i64::from(fired) >= i64::from(max));
        let next = if reached_limit {
            None
        } else {
            cron.as_ref().map(|cron| cron.next_fire_after(now)).transpose()?
        };
        rows(
            &tx,
            "UPDATE openmybot.timers SET next_fire_at=$2,updated_at=statement_timestamp(),
                 status=CASE WHEN $2::timestamptz IS NULL THEN 'completed' ELSE 'active' END,
                 fired_count=fired_count+$3::boolean::integer,
                 last_fired_at=CASE WHEN $3 THEN $4 ELSE last_fired_at END
             WHERE timer_id=$1",
            &[&timer_id, &next, &fired, &slot],
            deadline,
            ERROR,
        ).await?;
        Ok(if fired { TimerAdvance::Fired } else { TimerAdvance::Advanced })
    }.await?;
    tx.commit().await.map_err(|_| ERROR)?;
    Ok(outcome)
}
