use crate::{
    ACCEPT_TX_BUDGET, AcceptedEvent, ChannelKind, DISPATCH_QUEUE_MAX, EVENT_FUTURE_WINDOW,
    EVENT_PAST_WINDOW, GAP_DISPLAY, GrantKind, IdentityKey, KEY_MAX, MSG_TEXT_MAX, OpenRun,
    PairAttempt, PairOutcome, READ_BUDGET, StoreError, command, finish,
    notifications::notification_schedule, pairing::pair_attempt_localized, rows, timely,
};
use sha2::{Digest, Sha256};
use std::time::Duration;
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};
use tokio::time::{Instant, timeout_at};
use tokio_postgres::{Client, GenericClient, Transaction};
use uuid::Uuid;

/// UUIDv5(NAMESPACE_URL, `urn:openmybot:v1`).
pub(crate) const OMB_NS: Uuid = Uuid::from_u128(0xb09a90b8_a527_5aa1_be6d_0645747da37f);

pub(crate) fn uuid_v5(namespace: Uuid, name: &str) -> Uuid {
    let digest = sha1::Sha1::new()
        .chain_update(namespace.as_bytes())
        .chain_update(name.as_bytes())
        .finalize();
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Builder::from_sha1_bytes(bytes).into_uuid()
}
/// Deterministic run identity of one accepted event: the same source and trigger always mint it.
pub(crate) fn run_id(binding_id: Uuid, trigger_id: Uuid) -> Uuid {
    uuid_v5(OMB_NS, &format!("run:{binding_id}:{trigger_id}"))
}
fn rfc3339(at: OffsetDateTime, error: StoreError) -> Result<String, StoreError> {
    at.to_offset(UtcOffset::UTC)
        .format(&Rfc3339)
        .map_err(|_| error)
}
fn count(row: &tokio_postgres::Row, index: usize, error: StoreError) -> Result<u64, StoreError> {
    u64::try_from(row.try_get::<_, i64>(index).map_err(|_| error)?).map_err(|_| error)
}

pub(crate) async fn pending_dispatch_count(
    client: &(impl GenericClient + Sync),
    binding_id: Uuid,
    deadline: Instant,
    error: StoreError,
) -> Result<i64, StoreError> {
    rows(
        client,
        "SELECT count(*) FROM openmybot.channel_events WHERE binding_id=$1 AND dispatch_status='pending'",
        &[&binding_id],
        deadline,
        error,
    )
    .await?
    .first()
    .ok_or(error)?
    .try_get(0)
    .map_err(|_| error)
}

/// One platform event after boundary parsing; the receiver owns every value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NormalizedEvent {
    pub channel: ChannelKind,
    pub source_key: String,
    pub event_key: String,
    pub event_type: String,
    pub occurred_at: Option<OffsetDateTime>,
    pub private: bool,
    pub sender: Option<IdentityKey>,
    pub chat: Option<IdentityKey>,
    /// `None` only for `Content::Malformed`.
    pub fingerprint: Option<[u8; 32]>,
    pub content: Content,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Content {
    Text {
        text: String,
        command: Option<Command>,
        pair_code: Option<String>,
    },
    Other,
    Malformed,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Command {
    Help,
    Start,
    Status,
    Cancel,
    Pair,
    Unknown,
}
impl Command {
    fn as_str(self) -> &'static str {
        match self {
            Self::Help => "help",
            Self::Start => "start",
            Self::Status => "status",
            Self::Cancel => "cancel",
            Self::Pair => "pair",
            Self::Unknown => "unknown",
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Disposition {
    AcceptedMessage,
    ControlCommand,
    PairingSucceeded,
    PairingFailed,
    PairingLocked,
    DroppedUnbound,
    DroppedNotPrivate,
    DroppedInactive,
    RejectedOutsideWindow,
    RejectedTooLong,
    RejectedUnsupported,
    RejectedMalformed,
    RejectedQueueFull,
}
impl Disposition {
    fn as_str(self) -> &'static str {
        match self {
            Self::AcceptedMessage => "accepted_message",
            Self::ControlCommand => "control_command",
            Self::PairingSucceeded => "pairing_succeeded",
            Self::PairingFailed => "pairing_failed",
            Self::PairingLocked => "pairing_locked",
            Self::DroppedUnbound => "dropped_unbound",
            Self::DroppedNotPrivate => "dropped_not_private",
            Self::DroppedInactive => "dropped_inactive",
            Self::RejectedOutsideWindow => "rejected_outside_window",
            Self::RejectedTooLong => "rejected_too_long",
            Self::RejectedUnsupported => "rejected_unsupported",
            Self::RejectedMalformed => "rejected_malformed",
            Self::RejectedQueueFull => "rejected_queue_full",
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AcceptOutcome {
    /// The key was already recorded with the same or no fingerprint; nothing written.
    Duplicate,
    /// The key was already recorded with a different fingerprint; nothing written.
    Conflict,
    Recorded(Disposition),
    /// A `/cancel` control command of the bound sender, already committed with its reply row.
    Cancel(Uuid),
}
/// `/status` labels of the binding's latest accepted message.
pub struct StateLabels<'a> {
    pub none: &'a str,
    pub queued: &'a str,
    pub running: &'a str,
    pub conflict: &'a str,
    pub expired: &'a str,
    pub cancelled: &'a str,
    pub succeeded: &'a str,
    pub failed: &'a str,
    pub reconciliation: &'a str,
}
/// Fixed reply bodies; none of them echoes the incoming text.
pub struct ReplyTexts<'a> {
    pub help: &'a str,
    pub already_bound: &'a str,
    pub unknown_command: &'a str,
    /// `/cancel` while the binding has a dispatched run without a terminal.
    pub cancel_requested: &'a str,
    pub cancel_none: &'a str,
    /// Template with `{channel}`, `{dir}`, `{state}`, `{pending}` and `{gap}`.
    pub status: &'a str,
    pub states: StateLabels<'a>,
    pub outside_window: &'a str,
    pub too_long: &'a str,
    pub unsupported: &'a str,
    pub queue_full: &'a str,
}

/// Accepts one platform event in one transaction: dedupe, routing, rejection and the reply row,
/// or the `/pair` evaluation, commit together.
pub async fn accept_event(
    client: &mut Client,
    receiver_binding_id: Uuid,
    event: &NormalizedEvent,
    replies: &ReplyTexts<'_>,
    deadline: Instant,
) -> Result<AcceptOutcome, StoreError> {
    accept_event_localized(
        client,
        receiver_binding_id,
        event,
        replies,
        &crate::BindingLocales::default(),
        deadline,
    )
    .await
}

/// Resolve the sender inside the same transaction, never from the event text.
pub async fn accept_event_localized(
    client: &mut Client,
    receiver_binding_id: Uuid,
    event: &NormalizedEvent,
    replies: &ReplyTexts<'_>,
    locales: &crate::BindingLocales,
    deadline: Instant,
) -> Result<AcceptOutcome, StoreError> {
    let error = StoreError::EventFailed;
    let channel = event.channel.as_str();
    timely(deadline, Ok(()), error)?;
    let tx = timeout_at(deadline, client.transaction())
        .await
        .map_err(|_| error)?
        .map_err(|_| error)?;
    let outcome = async {
        timeout_at(deadline, tx.batch_execute(&format!("SET LOCAL statement_timeout={}", ACCEPT_TX_BUDGET.as_millis())))
            .await
            .map_err(|_| error)?
            .map_err(|_| error)?;
        let receiver = rows(&tx, "SELECT source_key FROM openmybot.channel_bindings WHERE binding_id=$1 AND binding_kind='receiver' AND status='active' FOR SHARE", &[&receiver_binding_id], deadline, error).await?;
        let receiver_source_key: String = receiver.first().ok_or(StoreError::ReceiverNotActive)?.try_get(0).map_err(|_| error)?;
        // Serializes concurrent deliveries of one key; the next statement sees the winner's row.
        let identity = format!("{channel}\n{}\n{}", event.source_key, event.event_key);
        rows(&tx, "SELECT 1 FROM pg_advisory_xact_lock(hashtextextended($1,0))", &[&identity], deadline, error).await?;
        let seen = rows(&tx, "SELECT fingerprint FROM openmybot.channel_events WHERE channel_kind=$1 AND source_key=$2 AND event_key=$3", &[&channel, &event.source_key, &event.event_key], deadline, error).await?;
        if let Some(row) = seen.first() {
            let stored: Option<Vec<u8>> = row.try_get(0).map_err(|_| error)?;
            return Ok(match stored {
                Some(stored) if event.fingerprint.is_none_or(|new| new[..] != stored[..]) => {
                    AcceptOutcome::Conflict
                }
                _ => AcceptOutcome::Duplicate,
            });
        }
        let record_id = Uuid::now_v7();
        struct Record {
            disposition: Disposition,
            binding: Option<Uuid>,
            identity: bool,
            command: Option<Command>,
            message: Option<(String, String)>,
            reply: Option<(&'static str, String, String)>,
        }
        let bare = |disposition| Record { disposition, binding: None, identity: false, command: None, message: None, reply: None };
        let record = 'decide: {
            let normal = match (&event.content, &event.sender, &event.chat, event.fingerprint) {
                (Content::Malformed, ..) => None,
                (content, Some(sender), Some(chat), Some(fingerprint)) => Some((content, sender, chat, fingerprint)),
                _ => None,
            };
            let Some((content, sender, chat, fingerprint)) = normal else {
                break 'decide Record { identity: true, ..bare(Disposition::RejectedMalformed) };
            };
            if !event.private {
                break 'decide bare(Disposition::DroppedNotPrivate);
            }
            // Platform events and timers serialize admission on the sender row. The later
            // count sees the queued rows committed by the previous holder.
            let found = rows(&tx, "SELECT b.binding_id,b.status='active',b.chat_key,b.workspace_dir,b.thread_id,$4::timestamptz BETWEEN statement_timestamp()-make_interval(secs=>$5) AND statement_timestamp()+make_interval(secs=>$6) FROM openmybot.channel_bindings b WHERE b.binding_kind='sender' AND b.channel_kind=$1 AND b.source_key=$2 AND b.sender_key=$3 AND b.status IN ('active','suspended') FOR NO KEY UPDATE OF b", &[&channel, &event.source_key, &sender.as_str(), &event.occurred_at, &EVENT_PAST_WINDOW.as_secs_f64(), &EVENT_FUTURE_WINDOW.as_secs_f64()], deadline, error).await?;
            let Some(binding) = found.first() else {
                let Content::Text { pair_code: Some(code), .. } = content else {
                    break 'decide bare(Disposition::DroppedUnbound);
                };
                let outcome = pair_attempt_localized(&tx, PairAttempt { channel: event.channel.clone(), receiver_source_key: &receiver_source_key, sender_key: sender, chat_key: chat, code_text: code, event: AcceptedEvent { event_key: &event.event_key, source_key: &event.source_key, fingerprint, occurred_at: event.occurred_at, event_type: Some(&event.event_type) } }, Some((locales, receiver_binding_id)), deadline).await?;
                return Ok(AcceptOutcome::Recorded(match outcome {
                    PairOutcome::Succeeded { .. } => Disposition::PairingSucceeded,
                    PairOutcome::Failed => Disposition::PairingFailed,
                    PairOutcome::Locked => Disposition::PairingLocked,
                }));
            };
            let binding_id: Uuid = binding.try_get(0).map_err(|_| error)?;
            let replies = locales.resolve(binding_id, Some(receiver_binding_id))
                .messages().map_or(replies, |catalog| &catalog.replies);
            let bound = |disposition| Record { binding: Some(binding_id), identity: true, ..bare(disposition) };
            if !binding.try_get::<_, bool>(1).map_err(|_| error)? {
                break 'decide bound(Disposition::DroppedInactive);
            }
            let chat_key: String = binding.try_get(2).map_err(|_| error)?;
            let reject = |disposition, body: &str| Record { reply: Some(("reject_reply", body.to_owned(), chat_key.clone())), ..bound(disposition) };
            if !binding.try_get::<_, Option<bool>>(5).map_err(|_| error)?.unwrap_or(false) {
                break 'decide reject(Disposition::RejectedOutsideWindow, replies.outside_window);
            }
            let Content::Text { text, command, .. } = content else {
                break 'decide reject(Disposition::RejectedUnsupported, replies.unsupported);
            };
            if text.len() > MSG_TEXT_MAX {
                break 'decide reject(Disposition::RejectedTooLong, replies.too_long);
            }
            if let Some(command) = *command {
                let body = match command {
                    Command::Help | Command::Start => replies.help.to_owned(),
                    Command::Cancel => {
                        let open = rows(&tx, "SELECT EXISTS (SELECT 1 FROM openmybot.channel_events WHERE binding_id=$1 AND dispatch_status='dispatched' AND terminal_kind IS NULL)", &[&binding_id], deadline, error).await?;
                        match open.first().ok_or(error)?.try_get::<_, bool>(0).map_err(|_| error)? {
                            true => replies.cancel_requested.to_owned(),
                            false => replies.cancel_none.to_owned(),
                        }
                    }
                    Command::Pair => replies.already_bound.to_owned(),
                    Command::Unknown => replies.unknown_command.to_owned(),
                    Command::Status => {
                        let workspace: String = binding.try_get(3).map_err(|_| error)?;
                        let pending = pending_dispatch_count(&tx, binding_id, deadline, error).await?;
                        let latest = rows(&tx, "SELECT s.dispatch_status,s.terminal_kind,g.gap_reason,g.gap_started_at,g.gap_ended_at FROM (SELECT 1) one LEFT JOIN LATERAL (SELECT dispatch_status,terminal_kind FROM openmybot.channel_events WHERE binding_id=$1 AND disposition='accepted_message' ORDER BY accepted_at DESC,record_id DESC LIMIT 1) s ON true LEFT JOIN LATERAL (SELECT gap_reason,gap_started_at,gap_ended_at FROM openmybot.channel_events WHERE binding_id=$2 AND record_kind='gap' ORDER BY gap_started_at DESC,record_id DESC LIMIT 1) g ON true", &[&binding_id, &receiver_binding_id], deadline, error).await?;
                        let latest = latest.first().ok_or(error)?;
                        let states = &replies.states;
                        let status: Option<String> = latest.try_get(0).map_err(|_| error)?;
                        let terminal: Option<String> = latest.try_get(1).map_err(|_| error)?;
                        let state = match (status.as_deref(), terminal.as_deref()) {
                            (_, Some("succeeded")) => states.succeeded,
                            (_, Some("failed")) => states.failed,
                            (_, Some("cancelled")) | (Some("cancelled"), _) => states.cancelled,
                            (_, Some(_)) => states.reconciliation,
                            (Some("pending"), _) => states.queued,
                            (Some("dispatched" | "coalesced"), _) => states.running,
                            (Some("conflict"), _) => states.conflict,
                            (Some(_), _) => states.expired,
                            (None, _) => states.none,
                        };
                        let gap = match latest.try_get::<_, Option<String>>(2).map_err(|_| error)? {
                            None => states.none.to_owned(),
                            Some(reason) => {
                                let started = rfc3339(latest.try_get(3).map_err(|_| error)?, error)?;
                                let ended = match latest.try_get::<_, Option<OffsetDateTime>>(4).map_err(|_| error)? {
                                    Some(ended) => rfc3339(ended, error)?,
                                    None => states.running.to_owned(),
                                };
                                format!("{reason} {started}–{ended}")
                            }
                        };
                        replies
                            .status
                            .replace("{channel}", channel)
                            .replace("{state}", state)
                            .replace("{pending}", &pending.to_string())
                            .replace("{gap}", &gap)
                            .replace("{dir}", workspace.rsplit('/').next().unwrap_or_default())
                    }
                };
                break 'decide Record { command: Some(command), reply: Some(("control_reply", body, chat_key.clone())), ..bound(Disposition::ControlCommand) };
            }
            if pending_dispatch_count(&tx, binding_id, deadline, error).await? >= DISPATCH_QUEUE_MAX {
                break 'decide reject(Disposition::RejectedQueueFull, replies.queue_full);
            }
            let thread_id: String = binding.try_get(4).map_err(|_| error)?;
            Record { message: Some((text.clone(), thread_id)), ..bound(Disposition::AcceptedMessage) }
        };
        let (sender, chat, fingerprint) = match record.identity {
            true => (event.sender.as_ref().map(IdentityKey::as_str), event.chat.as_ref().map(IdentityKey::as_str), event.fingerprint.map(|f| f.to_vec())),
            false => (None, None, None),
        };
        let (text, text_sha256, run, thread, dispatch) = match &record.message {
            Some((text, thread)) => (Some(text.as_str()), Some(Sha256::digest(text.as_bytes()).to_vec()), record.binding.map(|binding| run_id(binding, record_id).to_string()), Some(thread.as_str()), Some("pending")),
            None => (None, None, None, None, None),
        };
        rows(&tx, "INSERT INTO openmybot.channel_events(record_id,record_kind,channel_kind,source_key,event_key,event_type,occurred_at,accepted_at,fingerprint,sender_key,chat_key,binding_id,disposition,command,text,text_sha256,run_id,thread_id,dispatch_status) VALUES ($1,'event',$2,$3,$4,$5,$6,statement_timestamp(),$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17) RETURNING record_id", &[&record_id, &channel, &event.source_key, &event.event_key, &event.event_type, &event.occurred_at, &fingerprint, &sender, &chat, &record.binding, &record.disposition.as_str(), &record.command.map(Command::as_str), &text, &text_sha256, &run, &thread, &dispatch], deadline, error).await?;
        if let Some((kind, body, chat_key)) = &record.reply {
            rows(&tx, "INSERT INTO openmybot.deliveries(delivery_id,binding_id,channel_kind,chat_key,kind,idempotency_key,body,status,created_at) VALUES ($1,$2,$3,$4,$5,$6,$7,'pending',statement_timestamp()) RETURNING delivery_id", &[&Uuid::now_v7(), &record.binding, &channel, chat_key, kind, &format!("{kind}:{record_id}"), body], deadline, error).await?;
        }
        Ok(match (record.command, record.binding) {
            (Some(Command::Cancel), Some(binding)) => AcceptOutcome::Cancel(binding),
            _ => AcceptOutcome::Recorded(record.disposition),
        })
    }
    .await?;
    // Awaited to its real result, bounded only by the server: a written event is reported even
    // past the deadline.
    tx.commit().await.map_err(|_| error)?;
    Ok(outcome)
}

/// The newest platform event row of a source by acceptance time, as `(event_key, accepted_at)`.
pub async fn latest_event(
    client: &Client,
    kind: &ChannelKind,
    source_key: &str,
) -> Result<Option<(String, OffsetDateTime)>, StoreError> {
    let error = StoreError::EventFailed;
    let found = rows(client, "SELECT event_key,accepted_at FROM openmybot.channel_events WHERE record_kind='event' AND channel_kind=$1 AND source_key=$2 AND (event_type IS DISTINCT FROM 'timer.fired' OR fingerprint IS NOT NULL) ORDER BY accepted_at DESC,record_id DESC LIMIT 1", &[&kind.as_str(), &source_key], Instant::now() + READ_BUDGET, error).await?;
    found
        .first()
        .map(|row| {
            Ok((
                row.try_get(0).map_err(|_| error)?,
                row.try_get(1).map_err(|_| error)?,
            ))
        })
        .transpose()
}

pub struct ReceiverRow {
    pub binding_id: Uuid,
    pub channel: ChannelKind,
    pub source_key: String,
    pub credential_envelope: String,
}
impl core::fmt::Debug for ReceiverRow {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReceiverRow")
            .field("binding_id", &self.binding_id)
            .field("channel", &self.channel)
            .field("source_key", &self.source_key)
            .field("credential_envelope", &"[REDACTED]")
            .finish()
    }
}
pub async fn list_active_receivers(
    client: &Client,
    channel: ChannelKind,
) -> Result<Vec<ReceiverRow>, StoreError> {
    let error = StoreError::EventFailed;
    rows(client, "SELECT binding_id,source_key,credential_envelope FROM openmybot.channel_bindings WHERE binding_kind='receiver' AND channel_kind=$1 AND status='active' ORDER BY created_at,binding_id", &[&channel.as_str()], Instant::now() + READ_BUDGET, error)
        .await?
        .iter()
        .map(|row| {
            Ok(ReceiverRow {
                binding_id: row.try_get(0).map_err(|_| error)?,
                channel: channel.clone(),
                source_key: row.try_get(1).map_err(|_| error)?,
                credential_envelope: row.try_get(2).map_err(|_| error)?,
            })
        })
        .collect()
}

/// The active or suspended receiver row with its sealed envelope.
pub async fn receiver_row(
    client: &Client,
    binding_id: Uuid,
    deadline: Instant,
) -> Result<Option<ReceiverRow>, StoreError> {
    let error = StoreError::EventFailed;
    rows(client, "SELECT binding_id,channel_kind,source_key,credential_envelope FROM openmybot.channel_bindings WHERE binding_id=$1 AND binding_kind='receiver' AND status IN ('active','suspended')", &[&binding_id], deadline, error)
        .await?
        .first()
        .map(|row| {
            Ok(ReceiverRow {
                binding_id: row.try_get(0).map_err(|_| error)?,
                channel: ChannelKind::parse(row.try_get::<_, &str>(1).map_err(|_| error)?)
                    .ok_or(error)?,
                source_key: row.try_get(2).map_err(|_| error)?,
                credential_envelope: row.try_get(3).map_err(|_| error)?,
            })
        })
        .transpose()
}
/// The binding's dispatched run without a terminal; dispatch keeps at most one.
pub async fn open_run(client: &Client, binding_id: Uuid) -> Result<Option<OpenRun>, StoreError> {
    let error = StoreError::EventFailed;
    rows(client, "SELECT thread_id,run_id FROM openmybot.channel_events WHERE binding_id=$1 AND dispatch_status='dispatched' AND terminal_kind IS NULL AND run_id IS NOT NULL ORDER BY dispatched_at,record_id LIMIT 1", &[&binding_id], Instant::now() + READ_BUDGET, error)
        .await?
        .first()
        .map(|row| {
            Ok(OpenRun {
                thread_id: row.try_get(0).map_err(|_| error)?,
                run_id: row.try_get(1).map_err(|_| error)?,
            })
        })
        .transpose()
}

pub struct DispatchItem {
    pub record_id: Uuid,
    pub binding_id: Uuid,
    /// The binding's host, which picks the Bot.
    pub host: crate::HostKind,
    pub revision: u64,
    pub thread_id: String,
    pub run_id: String,
    pub text: String,
    pub attempts: u32,
}
pub enum Claim {
    Item(DispatchItem),
    /// Nothing is due; `wake_at` is the nearest time a binding can dispatch, if any.
    Idle {
        wake_at: Option<OffsetDateTime>,
    },
}

#[derive(Clone, Copy, Debug)]
pub struct DispatchCoalescing {
    pub window: Duration,
    pub max_wait: Duration,
    pub max_events: usize,
}
impl Default for DispatchCoalescing {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(3),
            max_wait: Duration::from_secs(8),
            max_events: 10,
        }
    }
}

/// Reads the oldest dispatchable event: per active binding only its oldest pending event, and only
/// while the binding has no dispatched event without a terminal and the latest dispatched event of
/// its current thread did not end in reconciliation. An interactive sender's head waits for its
/// retry and debounce deadlines, with `timer.fired` as a boundary between batches.
pub async fn claim_dispatch(
    client: &Client,
    coalescing: DispatchCoalescing,
) -> Result<Claim, StoreError> {
    let error = StoreError::DispatchFailed;
    let window = coalescing.window.min(Duration::from_secs(10)).as_secs_f64();
    let max_wait = coalescing.max_wait.as_secs_f64();
    let max_events = i64::try_from(coalescing.max_events.max(1)).map_err(|_| error)?;
    let heads = rows(
        client,
        "SELECT e.record_id,e.binding_id,b.revision,e.thread_id,e.run_id,e.text,e.dispatch_attempts,
                ready.at,ready.at IS NULL OR ready.at<=statement_timestamp(),b.host_kind
         FROM openmybot.channel_bindings b
         JOIN LATERAL (
             SELECT e.* FROM openmybot.channel_events e
             WHERE e.binding_id=b.binding_id AND e.dispatch_status='pending'
             ORDER BY e.batch_run_id IS NULL,e.accepted_at,e.record_id LIMIT 1
         ) e ON true
         LEFT JOIN LATERAL (
             SELECT max(p.accepted_at) AS latest_at,count(*) AS pending_count
             FROM (
                 SELECT p.accepted_at,count(*) FILTER (WHERE p.event_type='timer.fired')
                     OVER (ORDER BY p.accepted_at,p.record_id) AS timers
                 FROM openmybot.channel_events p
                 WHERE p.binding_id=e.binding_id AND p.dispatch_status='pending'
             ) p WHERE p.timers=0
         ) queue ON e.batch_run_id IS NULL AND b.binding_kind='sender'
                AND e.event_type IS DISTINCT FROM 'timer.fired'
         CROSS JOIN LATERAL (
             SELECT GREATEST(e.next_dispatch_at, CASE WHEN $1::double precision>0
                 AND queue.pending_count<$3 THEN LEAST(
                     queue.latest_at+make_interval(secs=>$1),
                     e.accepted_at+make_interval(secs=>$2)
                 ) END) AS at
         ) ready
         WHERE b.status='active'
           AND NOT EXISTS (SELECT 1 FROM openmybot.channel_events d
               WHERE d.binding_id=e.binding_id AND d.dispatch_status='dispatched' AND d.terminal_kind IS NULL)
           AND (SELECT d.terminal_kind FROM openmybot.channel_events d
               WHERE d.binding_id=e.binding_id AND d.thread_id=b.thread_id AND d.dispatch_status='dispatched'
               ORDER BY d.dispatched_at DESC,d.record_id DESC LIMIT 1) IS DISTINCT FROM 'reconciliation_required'
         ORDER BY e.accepted_at,e.record_id",
        &[&window, &max_wait, &max_events],
        Instant::now() + READ_BUDGET,
        error,
    )
    .await?;
    let mut wake_at = None;
    for row in &heads {
        if row.try_get::<_, bool>(8).map_err(|_| error)? {
            return Ok(Claim::Item(DispatchItem {
                record_id: row.try_get(0).map_err(|_| error)?,
                binding_id: row.try_get(1).map_err(|_| error)?,
                host: crate::HostKind::parse(row.try_get(9).map_err(|_| error)?).ok_or(error)?,
                revision: count(row, 2, error)?,
                thread_id: row.try_get(3).map_err(|_| error)?,
                run_id: row.try_get(4).map_err(|_| error)?,
                text: row.try_get(5).map_err(|_| error)?,
                attempts: u32::try_from(row.try_get::<_, i32>(6).map_err(|_| error)?)
                    .map_err(|_| error)?,
            }));
        }
        // A head that is not due has a retry or debounce deadline in the future.
        let at: OffsetDateTime = row.try_get(7).map_err(|_| error)?;
        wake_at = Some(wake_at.map_or(at, |earliest: OffsetDateTime| earliest.min(at)));
    }
    Ok(Claim::Idle { wake_at })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchOutcome {
    Dispatched,
    Conflict,
    RetryAfter(Duration),
    RetryUncertain(Duration),
    GrantStale,
}

/// The text sent to the engine and the exact rows held until its receipt is recorded.
pub struct LockedDispatch<'a> {
    tx: Transaction<'a>,
    record_id: Uuid,
    follower_ids: Vec<Uuid>,
    prepared: bool,
    resuming: bool,
    pub text: String,
}
impl LockedDispatch<'_> {
    /// A sender batch can be recovered from the pending rows after a process restart.
    pub fn is_prepared(&self) -> bool {
        self.prepared
    }
}

/// Locks a pending dispatch and its original input. For a new sender batch, the member markers
/// are committed before the receipt transaction locks the batch again.
pub async fn lock_dispatch(
    client: &mut Client,
    record_id: Uuid,
    coalescing: DispatchCoalescing,
    deadline: Instant,
) -> Result<Option<LockedDispatch<'_>>, StoreError> {
    let error = StoreError::DispatchFailed;
    let tx = timeout_at(deadline, client.transaction())
        .await
        .map_err(|_| error)?
        .map_err(|_| error)?;
    let locked = rows(
        &tx,
        "SELECT e.binding_id,e.accepted_at,e.text,
                b.binding_kind='sender' AND e.event_type IS DISTINCT FROM 'timer.fired',
                e.batch_run_id IS NOT NULL
         FROM openmybot.channel_events e
         JOIN openmybot.channel_bindings b ON b.binding_id=e.binding_id
         WHERE e.record_id=$1 AND e.dispatch_status='pending' FOR UPDATE OF e",
        &[&record_id],
        deadline,
        error,
    )
    .await?;
    let Some(leader) = locked.first() else {
        return Ok(None);
    };
    let prepared: bool = leader.try_get(3).map_err(|_| error)?;
    let resuming = prepared && leader.try_get::<_, bool>(4).map_err(|_| error)?;
    let (text, follower_ids) = if prepared {
        let binding_id: Uuid = leader.try_get(0).map_err(|_| error)?;
        if !resuming {
            let accepted_at: OffsetDateTime = leader.try_get(1).map_err(|_| error)?;
            let limit =
                i64::try_from(coalescing.max_events.saturating_sub(1)).map_err(|_| error)?;
            let followers = rows(
                &tx,
                "SELECT e.record_id,octet_length(e.text),e.terminal_kind IS NOT NULL
                 FROM openmybot.channel_events e
                 WHERE e.binding_id=$1 AND e.dispatch_status='pending' AND e.batch_run_id IS NULL
                   AND (e.accepted_at,e.record_id)>($2,$3)
                   AND NOT EXISTS (SELECT 1 FROM openmybot.channel_events t
                       WHERE t.binding_id=e.binding_id AND t.dispatch_status='pending' AND t.event_type='timer.fired'
                         AND (t.accepted_at,t.record_id)<=(e.accepted_at,e.record_id))
                 ORDER BY e.accepted_at,e.record_id LIMIT $4 FOR UPDATE OF e",
                &[&binding_id, &accepted_at, &record_id, &limit],
                deadline,
                error,
            )
            .await?;
            let mut bytes = leader.try_get::<_, &str>(2).map_err(|_| error)?.len();
            let mut members = vec![record_id];
            for follower in followers {
                let next = follower.try_get::<_, i32>(1).map_err(|_| error)? as usize;
                if follower.try_get::<_, bool>(2).map_err(|_| error)?
                    || bytes + 2 + next > MSG_TEXT_MAX
                {
                    break;
                }
                bytes += 2 + next;
                members.push(follower.try_get::<_, Uuid>(0).map_err(|_| error)?);
            }
            rows(
                &tx,
                "UPDATE openmybot.channel_events SET batch_run_id=run_id WHERE record_id=ANY($1)",
                &[&members],
                deadline,
                error,
            )
            .await?;
            // Commit membership before contacting the engine. CHAIN opens the receipt transaction
            // on the same connection, where the transaction guard still owns its cleanup.
            timeout_at(deadline, tx.batch_execute("COMMIT AND CHAIN"))
                .await
                .map_err(|_| error)?
                .map_err(|_| error)?;
        }
        let Some(batch) = lock_prepared(&tx, binding_id, record_id, deadline).await? else {
            return Ok(None);
        };
        batch
    } else {
        (leader.try_get(2).map_err(|_| error)?, Vec::new())
    };
    Ok(Some(LockedDispatch {
        tx,
        record_id,
        follower_ids,
        prepared,
        resuming,
        text,
    }))
}

/// A binding has at most one prepared batch. Pending members carry their own run id as a marker.
async fn lock_prepared(
    tx: &Transaction<'_>,
    binding_id: Uuid,
    record_id: Uuid,
    deadline: Instant,
) -> Result<Option<(String, Vec<Uuid>)>, StoreError> {
    let error = StoreError::DispatchFailed;
    let locked = rows(
        tx,
        "SELECT record_id,text FROM openmybot.channel_events
         WHERE binding_id=$1 AND dispatch_status='pending' AND batch_run_id IS NOT NULL
         ORDER BY accepted_at,record_id FOR UPDATE",
        &[&binding_id],
        deadline,
        error,
    )
    .await?;
    let Some((leader, followers)) = locked.split_first() else {
        return Ok(None);
    };
    if leader.try_get::<_, Uuid>(0).map_err(|_| error)? != record_id {
        return Ok(None);
    }
    let mut text: String = leader.try_get(1).map_err(|_| error)?;
    let mut follower_ids = Vec::with_capacity(followers.len());
    for follower in followers {
        text.push_str("\n\n");
        text.push_str(follower.try_get(1).map_err(|_| error)?);
        follower_ids.push(follower.try_get(0).map_err(|_| error)?);
    }
    Ok(Some((text, follower_ids)))
}

/// Settles a confirmed begin and the exact durable members, if it was a prepared batch.
async fn confirm_dispatch(
    client: &(impl tokio_postgres::GenericClient + Sync),
    record_id: Uuid,
    prepared: bool,
    deadline: Instant,
    error: StoreError,
) -> Result<bool, StoreError> {
    let confirmed = rows(
        client,
        "WITH leader AS (
             UPDATE openmybot.channel_events SET dispatch_status='dispatched',batch_run_id=run_id,
                 dispatched_at=statement_timestamp(),dispatch_attempts=dispatch_attempts+1
             WHERE record_id=$1 AND dispatch_status='pending' AND (NOT $2::boolean OR batch_run_id IS NOT NULL)
             RETURNING record_id,binding_id,run_id,terminal_kind,terminal_at
         ), followers AS (
             UPDATE openmybot.channel_events e SET dispatch_status='coalesced',batch_run_id=leader.run_id,
                 dispatched_at=statement_timestamp(),dispatch_attempts=e.dispatch_attempts+1,
                 terminal_kind=leader.terminal_kind,terminal_at=leader.terminal_at
             FROM leader WHERE $2 AND e.binding_id=leader.binding_id AND e.record_id<>leader.record_id
               AND e.dispatch_status='pending' AND e.batch_run_id IS NOT NULL
         ) SELECT record_id FROM leader",
        &[&record_id, &prepared],
        deadline,
        error,
    )
    .await?;
    Ok(!confirmed.is_empty())
}

/// Records the receipt against the exact dispatched batch and commits its transaction.
/// A retry increments only the leader's attempts. If an earlier commit may have reached the
/// engine, the prepared membership stays available for replay.
pub async fn record_dispatch(
    dispatch: LockedDispatch<'_>,
    outcome: DispatchOutcome,
    deadline: Instant,
) -> Result<(), StoreError> {
    let error = StoreError::DispatchFailed;
    let LockedDispatch {
        tx,
        record_id,
        mut follower_ids,
        prepared,
        resuming,
        ..
    } = dispatch;
    match outcome {
        DispatchOutcome::Dispatched => {
            confirm_dispatch(&tx, record_id, prepared, deadline, error).await?;
        }
        DispatchOutcome::RetryAfter(delay) | DispatchOutcome::RetryUncertain(delay) => {
            let preserve = resuming || matches!(outcome, DispatchOutcome::RetryUncertain(_));
            rows(&tx, "WITH released AS (
                 UPDATE openmybot.channel_events SET batch_run_id=NULL WHERE record_id=ANY($3) AND NOT $4::boolean
             ) UPDATE openmybot.channel_events SET dispatch_attempts=dispatch_attempts+1,
                 next_dispatch_at=statement_timestamp()+make_interval(secs=>$2),
                 batch_run_id=CASE WHEN $4 THEN batch_run_id END
             WHERE record_id=$1 AND dispatch_status='pending'", &[&record_id, &delay.as_secs_f64(), &follower_ids, &preserve], deadline, error).await?;
        }
        DispatchOutcome::Conflict => {
            follower_ids.push(record_id);
            rows(&tx, "UPDATE openmybot.channel_events SET dispatch_status='conflict',batch_run_id=NULL,dispatch_attempts=dispatch_attempts+1 WHERE record_id=ANY($1) AND dispatch_status='pending'", &[&follower_ids], deadline, error).await?;
        }
        // The batch is cancelled and its still-active binding suspended together.
        DispatchOutcome::GrantStale => {
            follower_ids.push(record_id);
            rows(&tx, "WITH e AS (UPDATE openmybot.channel_events SET dispatch_status='cancelled',batch_run_id=NULL,dispatch_attempts=dispatch_attempts+1 WHERE record_id=ANY($1) AND dispatch_status='pending' RETURNING binding_id) UPDATE openmybot.channel_bindings b SET status='suspended',status_reason='grant_stale',suspended_at=statement_timestamp() FROM e WHERE b.binding_id=e.binding_id AND b.status='active' RETURNING b.binding_id", &[&follower_ids], deadline, error).await?;
        }
    };
    timeout_at(deadline, tx.commit())
        .await
        .map_err(|_| error)?
        .map_err(|_| error)
}

pub struct Expired {
    pub count: u64,
    /// When the oldest remaining pending event reaches the TTL.
    pub next_due: Option<OffsetDateTime>,
}
/// Expires pending events older than `ttl` and queues one expiry notice for each. Every pending
/// member of a prepared batch expires with its leader, so it cannot later dispatch on its own.
pub async fn expire_pending(
    client: &mut Client,
    ttl: Duration,
    notice: &str,
    deadline: Instant,
) -> Result<Expired, StoreError> {
    expire_pending_localized(
        client,
        ttl,
        notice,
        &crate::BindingLocales::default(),
        deadline,
    )
    .await
}

/// Different bindings can expire in one batch; persist each localized notice atomically.
pub async fn expire_pending_localized(
    client: &mut Client,
    ttl: Duration,
    notice: &str,
    locales: &crate::BindingLocales,
    deadline: Instant,
) -> Result<Expired, StoreError> {
    let error = StoreError::DispatchFailed;
    let found = rows(
        client,
        "WITH due_batches AS MATERIALIZED (
             SELECT e.binding_id FROM openmybot.channel_events e
             WHERE e.dispatch_status='pending' AND e.batch_run_id IS NOT NULL
               AND e.accepted_at<=statement_timestamp()-make_interval(secs=>$1)
               AND NOT EXISTS (SELECT 1 FROM openmybot.channel_events p
                   WHERE p.binding_id=e.binding_id AND p.dispatch_status='pending' AND p.batch_run_id IS NOT NULL
                     AND (p.accepted_at,p.record_id)<(e.accepted_at,e.record_id))
             FOR UPDATE OF e
         ), x AS (
             UPDATE openmybot.channel_events SET dispatch_status='expired',batch_run_id=NULL
             WHERE dispatch_status='pending'
               AND ((batch_run_id IS NULL AND accepted_at<=statement_timestamp()-make_interval(secs=>$1))
                    OR (batch_run_id IS NOT NULL AND binding_id IN (SELECT binding_id FROM due_batches)))
             RETURNING record_id,binding_id,channel_kind
         ), d AS (
             INSERT INTO openmybot.deliveries(delivery_id,binding_id,channel_kind,chat_key,kind,idempotency_key,body,status,created_at)
             SELECT gen_random_uuid(),x.binding_id,x.channel_kind,b.chat_key,'expiry_notice',
                    'expiry_notice:'||x.record_id,
                    COALESCE($3::jsonb->>b.binding_id::text, $3::jsonb->>r.binding_id::text, $2),
                    'pending',statement_timestamp()
             FROM x JOIN openmybot.channel_bindings b ON b.binding_id=x.binding_id
             LEFT JOIN openmybot.channel_bindings r ON r.binding_kind='receiver'
                  AND r.channel_kind=b.channel_kind AND r.source_key=b.source_key
                  AND r.status IN ('active','suspended')
             WHERE x.channel_kind<>'host'
         ) SELECT (SELECT count(*) FROM x),
             (SELECT min(e.accepted_at)+make_interval(secs=>$1) FROM openmybot.channel_events e
              WHERE e.dispatch_status='pending' AND NOT EXISTS (SELECT 1 FROM x WHERE x.record_id=e.record_id))",
        &[&ttl.as_secs_f64(), &notice, &locales.expiry_notices(notice)],
        deadline,
        error,
    )
    .await?;
    let row = found.first().ok_or(error)?;
    Ok(Expired {
        count: count(row, 0, error)?,
        next_due: row.try_get(1).map_err(|_| error)?,
    })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PollGapReason {
    ConnectFailed,
    StreamBroken,
}
/// Opens a polling gap unless one of either polling reason is already open for the receiver.
pub async fn open_poll_gap(
    client: &mut Client,
    receiver: Uuid,
    reason: PollGapReason,
    deadline: Instant,
) -> Result<(), StoreError> {
    let reason = match reason {
        PollGapReason::ConnectFailed => "connect_failed",
        PollGapReason::StreamBroken => "stream_broken",
    };
    let record_id = Uuid::now_v7();
    rows(client, "INSERT INTO openmybot.channel_events(record_id,record_kind,channel_kind,source_key,event_key,accepted_at,binding_id,disposition,gap_started_at,gap_reason) SELECT $1,'gap',b.channel_kind,b.source_key,$2,statement_timestamp(),b.binding_id,'gap',statement_timestamp(),$4 FROM openmybot.channel_bindings b WHERE b.binding_id=$3 AND NOT EXISTS (SELECT 1 FROM openmybot.channel_events g WHERE g.binding_id=b.binding_id AND g.record_kind='gap' AND g.gap_reason IN ('connect_failed','stream_broken') AND g.gap_ended_at IS NULL) RETURNING record_id", &[&record_id, &format!("gap:{record_id}"), &receiver, &reason], deadline, StoreError::GapFailed).await.map(drop)
}
/// Opens a `plugin_missing` gap unless one is already open for the receiver.
pub async fn open_plugin_missing_gap(
    client: &Client,
    receiver_binding_id: Uuid,
    deadline: Instant,
) -> Result<(), StoreError> {
    let record_id = Uuid::now_v7();
    rows(client, "INSERT INTO openmybot.channel_events(record_id,record_kind,channel_kind,source_key,event_key,accepted_at,binding_id,disposition,gap_started_at,gap_reason) SELECT $1,'gap',b.channel_kind,b.source_key,$2,statement_timestamp(),b.binding_id,'gap',statement_timestamp(),'plugin_missing' FROM openmybot.channel_bindings b WHERE b.binding_id=$3 AND NOT EXISTS (SELECT 1 FROM openmybot.channel_events g WHERE g.binding_id=b.binding_id AND g.record_kind='gap' AND g.gap_reason='plugin_missing' AND g.gap_ended_at IS NULL) RETURNING record_id", &[&record_id, &format!("gap:{record_id}"), &receiver_binding_id], deadline, StoreError::GapFailed).await.map(drop)
}
/// Closes the receiver's open polling and `plugin_missing` gaps; other gap reasons stay open.
pub async fn close_poll_gaps(
    client: &mut Client,
    receiver: Uuid,
    deadline: Instant,
) -> Result<u64, StoreError> {
    rows(client, "UPDATE openmybot.channel_events SET gap_ended_at=statement_timestamp() WHERE binding_id=$1 AND record_kind='gap' AND gap_reason IN ('connect_failed','stream_broken','plugin_missing') AND gap_ended_at IS NULL RETURNING record_id", &[&receiver], deadline, StoreError::GapFailed).await.map(|closed| closed.len() as u64)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Suspension {
    CredentialRejected,
    WebhookConflict,
}
/// Suspends an active receiver and opens its `receiver_suspended` gap in one statement.
pub async fn suspend_receiver(
    client: &mut Client,
    receiver: Uuid,
    why: Suspension,
    deadline: Instant,
) -> Result<(), StoreError> {
    let why = match why {
        Suspension::CredentialRejected => "credential_rejected",
        Suspension::WebhookConflict => "webhook_conflict",
    };
    let record_id = Uuid::now_v7();
    rows(client, "WITH s AS (UPDATE openmybot.channel_bindings SET status='suspended',status_reason=$2,suspended_at=statement_timestamp() WHERE binding_id=$1 AND binding_kind='receiver' AND status='active' RETURNING binding_id,channel_kind,source_key,suspended_at) INSERT INTO openmybot.channel_events(record_id,record_kind,channel_kind,source_key,event_key,accepted_at,binding_id,disposition,gap_started_at,gap_reason) SELECT $3,'gap',channel_kind,source_key,$4,statement_timestamp(),binding_id,'gap',suspended_at,'receiver_suspended' FROM s RETURNING record_id", &[&receiver, &why, &record_id, &format!("gap:{record_id}")], deadline, StoreError::GapFailed).await.map(drop)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StartupGaps {
    pub daemon_down: u64,
    pub receiver_suspended: u64,
}
/// At daemon start: one `daemon_down` gap per active receiver from the previous token's stop or
/// last heartbeat, and a `receiver_suspended` gap for each suspended receiver lacking an open one.
pub async fn record_startup_gaps(
    client: &mut Client,
    token_id: Uuid,
    deadline: Instant,
) -> Result<StartupGaps, StoreError> {
    let error = StoreError::GapFailed;
    let result = async {
        command(client, "BEGIN", deadline, error).await?;
        let down = rows(client, "WITH p AS (SELECT CASE WHEN revoke_reason='daemon_stop' THEN revoked_at ELSE last_heartbeat_at END started FROM openmybot.control_tokens WHERE token_id<>$1 ORDER BY created_at DESC,token_id DESC LIMIT 1) INSERT INTO openmybot.channel_events(record_id,record_kind,channel_kind,source_key,event_key,accepted_at,binding_id,disposition,gap_started_at,gap_ended_at,gap_reason) SELECT r.id,'gap',r.channel_kind,r.source_key,'gap:'||r.id,statement_timestamp(),r.binding_id,'gap',p.started,statement_timestamp(),'daemon_down' FROM p CROSS JOIN (SELECT gen_random_uuid() id,binding_id,channel_kind,source_key FROM openmybot.channel_bindings WHERE binding_kind='receiver' AND status='active') r RETURNING record_id", &[&token_id], deadline, error).await?;
        let suspended = rows(client, "INSERT INTO openmybot.channel_events(record_id,record_kind,channel_kind,source_key,event_key,accepted_at,binding_id,disposition,gap_started_at,gap_reason) SELECT r.id,'gap',r.channel_kind,r.source_key,'gap:'||r.id,statement_timestamp(),r.binding_id,'gap',r.suspended_at,'receiver_suspended' FROM (SELECT gen_random_uuid() id,b.binding_id,b.channel_kind,b.source_key,b.suspended_at FROM openmybot.channel_bindings b WHERE b.binding_kind='receiver' AND b.status='suspended' AND NOT EXISTS (SELECT 1 FROM openmybot.channel_events g WHERE g.binding_id=b.binding_id AND g.record_kind='gap' AND g.gap_reason='receiver_suspended' AND g.gap_ended_at IS NULL)) r RETURNING record_id", &[], deadline, error).await?;
        timely(deadline, Ok(StartupGaps { daemon_down: down.len() as u64, receiver_suspended: suspended.len() as u64 }), error)
    }
    .await;
    finish(client, deadline, result, error).await
}

pub struct GapView {
    pub reason: String,
    pub started_at: OffsetDateTime,
    pub ended_at: Option<OffsetDateTime>,
}
pub struct ReceiverStatus {
    pub channel: ChannelKind,
    pub binding_id: Uuid,
    pub status: String,
    pub status_reason: Option<String>,
    pub pending_dispatch: u64,
    /// Open gaps and gaps ended within `GAP_DISPLAY`, newest first.
    pub gaps: Vec<GapView>,
}
/// Active and suspended receivers with their pending dispatch count and recent gaps.
pub async fn channel_status(client: &Client) -> Result<Vec<ReceiverStatus>, StoreError> {
    let error = StoreError::GapFailed;
    let deadline = Instant::now() + READ_BUDGET;
    let receivers = rows(client, "SELECT b.binding_id,b.channel_kind,b.status,b.status_reason,(SELECT count(*) FROM openmybot.channel_events e WHERE e.channel_kind=b.channel_kind AND e.source_key=b.source_key AND e.dispatch_status='pending') FROM openmybot.channel_bindings b WHERE b.binding_kind='receiver' AND b.status IN ('active','suspended') ORDER BY b.channel_kind,b.created_at", &[], deadline, error).await?;
    let gaps = rows(client, "SELECT g.binding_id,g.gap_reason,g.gap_started_at,g.gap_ended_at FROM openmybot.channel_events g JOIN openmybot.channel_bindings b ON b.binding_id=g.binding_id WHERE g.record_kind='gap' AND b.binding_kind='receiver' AND b.status IN ('active','suspended') AND (g.gap_ended_at IS NULL OR g.gap_ended_at>=statement_timestamp()-make_interval(secs=>$1)) ORDER BY g.gap_started_at DESC,g.record_id DESC", &[&GAP_DISPLAY.as_secs_f64()], deadline, error).await?;
    receivers
        .iter()
        .map(|row| {
            let binding_id: Uuid = row.try_get(0).map_err(|_| error)?;
            let channel =
                ChannelKind::parse(row.try_get::<_, &str>(1).map_err(|_| error)?).ok_or(error)?;
            Ok(ReceiverStatus {
                channel,
                binding_id,
                status: row.try_get(2).map_err(|_| error)?,
                status_reason: row.try_get(3).map_err(|_| error)?,
                pending_dispatch: count(row, 4, error)?,
                gaps: gaps
                    .iter()
                    .filter(|gap| gap.try_get::<_, Uuid>(0).ok() == Some(binding_id))
                    .map(|gap| {
                        Ok(GapView {
                            reason: gap.try_get(1).map_err(|_| error)?,
                            started_at: gap.try_get(2).map_err(|_| error)?,
                            ended_at: gap.try_get(3).map_err(|_| error)?,
                        })
                    })
                    .collect::<Result<_, StoreError>>()?,
            })
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TerminalKind {
    Succeeded,
    Failed,
    Cancelled,
    ReconciliationRequired,
}
impl TerminalKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::ReconciliationRequired => "reconciliation_required",
        }
    }
}
/// The binding facts of a run's event; `written` reports a newly recorded terminal or dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TerminalWrite {
    pub written: bool,
    pub binding_kind: GrantKind,
    pub binding_id: Uuid,
    pub chat_key: Option<String>,
    pub channel_kind: String,
}
/// Records a run's terminal on its leader and followers and, for a sender, queues its single
/// `run_result` delivery in the same transaction unless its success policy suppresses it.
/// `None` when the run has no leader event.
pub async fn record_terminal(
    client: &mut Client,
    run_id: &str,
    kind: TerminalKind,
    deadline: Instant,
) -> Result<Option<TerminalWrite>, StoreError> {
    record_terminal_localized(
        client,
        run_id,
        kind,
        &crate::BindingLocales::default(),
        deadline,
    )
    .await
}

/// Freeze only the selected language, not the summary or any new copy of the artifacts.
pub async fn record_terminal_localized(
    client: &mut Client,
    run_id: &str,
    kind: TerminalKind,
    locales: &crate::BindingLocales,
    deadline: Instant,
) -> Result<Option<TerminalWrite>, StoreError> {
    let error = StoreError::DeliveryFailed;
    let result = async {
        command(client, "BEGIN", deadline, error).await?;
        // Lock the leader first. The subsequent statement sees followers committed while waiting.
        let found = rows(client, "SELECT b.binding_id,b.binding_kind='host',b.chat_key,b.channel_kind,e.terminal_kind,
                 e.record_id,e.dispatch_status='pending' AND e.batch_run_id IS NOT NULL,e.notify_policy,r.binding_id
             FROM openmybot.channel_events e JOIN openmybot.channel_bindings b ON b.binding_id=e.binding_id
             LEFT JOIN openmybot.channel_bindings r ON r.binding_kind='receiver'
                  AND r.channel_kind=b.channel_kind AND r.source_key=b.source_key
                  AND r.status IN ('active','suspended')
             WHERE e.run_id=$1 AND e.dispatch_status IS DISTINCT FROM 'coalesced'
               AND (e.dispatch_status IS DISTINCT FROM 'pending' OR e.batch_run_id IS NULL OR NOT EXISTS (
                   SELECT 1 FROM openmybot.channel_events p
                   WHERE p.binding_id=e.binding_id AND p.dispatch_status='pending' AND p.batch_run_id IS NOT NULL
                     AND (p.accepted_at,p.record_id)<(e.accepted_at,e.record_id)
               )) FOR UPDATE OF e", &[&run_id], deadline, error).await?;
        let Some(row) = found.first() else {
            return timely(deadline, Ok(None), error);
        };
        let previous: Option<&str> = row.try_get(4).map_err(|_| error)?;
        let prepared: bool = row.try_get(6).map_err(|_| error)?;
        let confirmed = if prepared {
            let record_id = row.try_get(5).map_err(|_| error)?;
            confirm_dispatch(client, record_id, true, deadline, error).await?
        } else {
            false
        };
        if previous.is_none() {
            rows(client, "UPDATE openmybot.channel_events SET terminal_kind=$2,terminal_at=now() WHERE (run_id=$1 OR (batch_run_id=$1 AND dispatch_status='coalesced')) AND terminal_kind IS NULL", &[&run_id, &kind.as_str()], deadline, error).await?;
        }
        let written = previous.is_none() || confirmed;
        let terminal = TerminalWrite {
            written,
            binding_kind: if row.try_get::<_, bool>(1).map_err(|_| error)? {
                GrantKind::Host
            } else {
                GrantKind::Sender
            },
            binding_id: row.try_get(0).map_err(|_| error)?,
            chat_key: row.try_get(2).map_err(|_| error)?,
            channel_kind: row.try_get(3).map_err(|_| error)?,
        };
        if written && terminal.binding_kind == GrantKind::Sender {
            let succeeded = previous.unwrap_or(kind.as_str()) == TerminalKind::Succeeded.as_str();
            let mut next_attempt = None;
            if succeeded {
                match row.try_get::<_, Option<&str>>(7).map_err(|_| error)? {
                    Some("silent") => return timely(deadline, Ok(Some(terminal)), error),
                    Some("on_signal") => {
                        let session = rows(client,
                            "SELECT result_summary FROM openmybot.host_driver_sessions WHERE run_id=$1 AND record_kind='session'",
                            &[&run_id], deadline, error,
                        ).await?;
                        let summary = session.first().map(|row| row.try_get::<_, Option<&str>>(0))
                            .transpose().map_err(|_| error)?.flatten();
                        if summary.is_none_or(|text| text.trim().is_empty() || text == "NO_SIGNAL" || text.contains("[OMB_NO_SIGNAL]")) {
                            return timely(deadline, Ok(Some(terminal)), error);
                        }
                    }
                    _ => {}
                }
                next_attempt = notification_schedule(client, terminal.binding_id, Duration::ZERO, deadline).await?.0;
            }
            // Only run_result has no pre-rendered body. NULL retains the historical encoding.
            // A retry, restart or repeated terminal never reselects or overwrites this snapshot.
            let receiver = row.try_get::<_, Option<Uuid>>(8).map_err(|_| error)?;
            let snapshot = locales.resolve(terminal.binding_id, receiver).snapshot();
            rows(client, "INSERT INTO openmybot.deliveries(delivery_id,binding_id,channel_kind,chat_key,kind,idempotency_key,status,created_at,next_attempt_at,body)
                SELECT gen_random_uuid(), b.binding_id, b.channel_kind, b.chat_key, 'run_result', 'result:'||$1, 'pending', statement_timestamp(), $3, $4
                FROM openmybot.channel_bindings b WHERE b.binding_id=$2 ON CONFLICT (idempotency_key) DO NOTHING",
                &[&run_id, &terminal.binding_id, &next_attempt, &snapshot], deadline, error).await?;
        }
        timely(deadline, Ok(Some(terminal)), error)
    }
    .await;
    finish(client, deadline, result, error).await
}
/// Confirms a prepared leader when the engine reports its existing active run.
pub async fn confirm_prepared_run(
    client: &Client,
    run_id: &str,
    deadline: Instant,
) -> Result<bool, StoreError> {
    let error = StoreError::ReconcileFailed;
    let found = rows(
        client,
        "SELECT e.record_id FROM openmybot.channel_events e
         WHERE e.run_id=$1 AND e.dispatch_status='pending' AND e.batch_run_id IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM openmybot.channel_events p
               WHERE p.binding_id=e.binding_id AND p.dispatch_status='pending' AND p.batch_run_id IS NOT NULL
                 AND (p.accepted_at,p.record_id)<(e.accepted_at,e.record_id))",
        &[&run_id],
        deadline,
        error,
    )
    .await?;
    let Some(row) = found.first() else {
        return Ok(false);
    };
    confirm_dispatch(
        client,
        row.try_get(0).map_err(|_| error)?,
        true,
        deadline,
        error,
    )
    .await
}

/// Dispatched leaders without a terminal and prepared leaders still awaiting a confirmed dispatch.
pub async fn unfinished_runs(
    client: &Client,
    deadline: Instant,
) -> Result<Vec<OpenRun>, StoreError> {
    let error = StoreError::ReconcileFailed;
    rows(client, "SELECT e.thread_id,e.run_id FROM openmybot.channel_events e WHERE e.run_id IS NOT NULL
         AND ((e.dispatch_status='dispatched' AND e.terminal_kind IS NULL)
           OR (e.dispatch_status='pending' AND e.batch_run_id IS NOT NULL AND NOT EXISTS (
               SELECT 1 FROM openmybot.channel_events p
               WHERE p.binding_id=e.binding_id AND p.dispatch_status='pending' AND p.batch_run_id IS NOT NULL
                 AND (p.accepted_at,p.record_id)<(e.accepted_at,e.record_id)
           ))) ORDER BY e.dispatched_at,e.record_id", &[], deadline, error)
        .await?
        .iter()
        .map(|row| {
            Ok(OpenRun {
                thread_id: row.try_get(0).map_err(|_| error)?,
                run_id: row.try_get(1).map_err(|_| error)?,
            })
        })
        .collect()
}

/// 1..=125 bytes of `[A-Za-z0-9._:-]`: `op:` plus the id stays within `KEY_MAX` bytes
/// (`channel_events_check_8`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationId(String);
impl OperationId {
    pub fn parse(text: &str) -> Option<Self> {
        let valid = (1..=KEY_MAX - "op:".len()).contains(&text.len())
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
        valid.then(|| Self(text.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
/// 0..=`MSG_TEXT_MAX` UTF-8 bytes without U+0000 (PostgreSQL text cannot hold it; the engine
/// refuses it too).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostMessage(String);
impl HostMessage {
    pub fn parse(text: &str) -> Option<Self> {
        (text.len() <= MSG_TEXT_MAX && !text.contains('\0')).then(|| Self(text.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostRun {
    pub run_id: String,
    pub thread_id: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostAccept {
    Accepted(HostRun),
    /// The operation was already accepted with the same or no fingerprint; nothing written.
    Replayed(HostRun),
    /// The operation was already accepted with another message; nothing written.
    Conflict,
    NotBound,
    Suspended,
    QueueFull,
}
/// SHA-256 of the canonical `host.run_begin` text: keys in byte order, values escaped as RFC 8785
/// requires.
fn host_fingerprint(binding_id: Uuid, operation: &OperationId, message: &HostMessage) -> [u8; 32] {
    let string = |value: &str| serde_json::to_string(value).unwrap_or_default();
    let text = format!(
        r#"{{"data":{{"bindingId":{},"message":{},"operationId":{}}},"eventType":"host.run_begin"}}"#,
        string(&binding_id.to_string()),
        string(message.as_str()),
        string(operation.as_str()),
    );
    Sha256::digest(text.as_bytes()).into()
}
/// Accepts one host run request in one transaction: the host's live binding, the operation's
/// earlier acceptance and the binding's pending queue decide; only a new operation writes its
/// pending event, on `thread_id` minted by the caller.
pub async fn accept_host_begin(
    client: &mut Client,
    host: crate::HostKind,
    operation: &OperationId,
    message: &HostMessage,
    thread_id: &str,
    deadline: Instant,
) -> Result<HostAccept, StoreError> {
    let error = StoreError::EventFailed;
    let event_key = format!("op:{}", operation.as_str());
    let host = host.as_str();
    timely(deadline, Ok(()), error)?;
    let tx = timeout_at(deadline, client.transaction())
        .await
        .map_err(|_| error)?
        .map_err(|_| error)?;
    let outcome = async {
        timeout_at(deadline, tx.batch_execute(&format!("SET LOCAL statement_timeout={}", ACCEPT_TX_BUDGET.as_millis())))
            .await
            .map_err(|_| error)?
            .map_err(|_| error)?;
        let bound = rows(&tx, "SELECT binding_id,status FROM openmybot.channel_bindings WHERE binding_kind='host' AND source_key=$1 AND status IN ('pending','active','suspended') FOR SHARE", &[&host], deadline, error).await?;
        let Some(binding) = bound.first() else {
            return Ok(HostAccept::NotBound);
        };
        if binding.try_get::<_, &str>(1).map_err(|_| error)? == "suspended" {
            return Ok(HostAccept::Suspended);
        }
        let binding_id: Uuid = binding.try_get(0).map_err(|_| error)?;
        // Serializes concurrent begins of one operation; the next statement sees the winner's row.
        rows(&tx, "SELECT 1 FROM pg_advisory_xact_lock(hashtextextended($1,0))", &[&format!("host\n{host}\n{event_key}")], deadline, error).await?;
        let fingerprint = host_fingerprint(binding_id, operation, message);
        let seen = rows(&tx, "SELECT fingerprint,run_id,thread_id FROM openmybot.channel_events WHERE channel_kind='host' AND source_key=$2 AND event_key=$1", &[&event_key, &host], deadline, error).await?;
        if let Some(row) = seen.first() {
            let stored: Option<Vec<u8>> = row.try_get(0).map_err(|_| error)?;
            if stored.is_some_and(|stored| stored[..] != fingerprint[..]) {
                return Ok(HostAccept::Conflict);
            }
            return Ok(HostAccept::Replayed(HostRun {
                run_id: row.try_get(1).map_err(|_| error)?,
                thread_id: row.try_get(2).map_err(|_| error)?,
            }));
        }
        if pending_dispatch_count(&tx, binding_id, deadline, error).await? >= DISPATCH_QUEUE_MAX {
            return Ok(HostAccept::QueueFull);
        }
        let record_id = Uuid::now_v7();
        let run = run_id(binding_id, record_id).to_string();
        rows(&tx, "INSERT INTO openmybot.channel_events(record_id,record_kind,channel_kind,source_key,event_key,event_type,occurred_at,accepted_at,fingerprint,sender_key,chat_key,binding_id,disposition,command,text,text_sha256,run_id,thread_id,dispatch_status) VALUES ($1,'event','host',$9,$2,'host.run_begin',NULL,statement_timestamp(),$3,'host:' || $9,NULL,$4,'accepted_message',NULL,$5,$6,$7,$8,'pending') RETURNING record_id", &[&record_id, &event_key, &fingerprint.as_slice(), &binding_id, &message.as_str(), &Sha256::digest(message.as_str().as_bytes()).as_slice(), &run, &thread_id, &host], deadline, error).await?;
        Ok(HostAccept::Accepted(HostRun {
            run_id: run,
            thread_id: thread_id.to_owned(),
        }))
    }
    .await?;
    // Awaited to its real result, bounded only by the server: a written event is reported even
    // past the deadline.
    tx.commit().await.map_err(|_| error)?;
    Ok(outcome)
}

/// Where one accepted message of a binding stands for a cancel request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventCancel {
    /// No accepted message of the binding carries the run.
    NotFound,
    /// The message waits for its dispatch; an earlier begin attempt may have started its run.
    Pending { thread_id: String },
    /// The pending message may already be included in a prepared run's input.
    Prepared { thread_id: String },
    /// The run was dispatched and has no terminal yet.
    Open { thread_id: String },
    /// The run has a terminal, or its message never started.
    Ended,
}
/// Where the binding's accepted message of `run_id` stands; any binding kind, nothing changes.
pub async fn cancel_state(
    client: &Client,
    binding_id: Uuid,
    run_id: &str,
) -> Result<EventCancel, StoreError> {
    let error = StoreError::EventFailed;
    let found = rows(client, "SELECT dispatch_status,terminal_kind,thread_id,batch_run_id IS NOT NULL FROM openmybot.channel_events WHERE binding_id=$1 AND run_id=$2 AND disposition='accepted_message'", &[&binding_id, &run_id], Instant::now() + READ_BUDGET, error).await?;
    let Some(row) = found.first() else {
        return Ok(EventCancel::NotFound);
    };
    let status: &str = row.try_get(0).map_err(|_| error)?;
    let terminal: Option<&str> = row.try_get(1).map_err(|_| error)?;
    Ok(match (status, terminal) {
        ("pending", None) if row.try_get::<_, bool>(3).map_err(|_| error)? => {
            EventCancel::Prepared {
                thread_id: row.try_get(2).map_err(|_| error)?,
            }
        }
        ("pending", None) => EventCancel::Pending {
            thread_id: row.try_get(2).map_err(|_| error)?,
        },
        ("dispatched", None) => EventCancel::Open {
            thread_id: row.try_get(2).map_err(|_| error)?,
        },
        _ => EventCancel::Ended,
    })
}
/// Cancels the binding's unprepared pending message of `run_id` without a terminal.
pub async fn cancel_pending(
    client: &Client,
    binding_id: Uuid,
    run_id: &str,
) -> Result<bool, StoreError> {
    let error = StoreError::EventFailed;
    let cancelled = rows(client, "UPDATE openmybot.channel_events SET dispatch_status='cancelled' WHERE binding_id=$1 AND run_id=$2 AND disposition='accepted_message' AND dispatch_status='pending' AND batch_run_id IS NULL AND terminal_kind IS NULL RETURNING record_id", &[&binding_id, &run_id], Instant::now() + READ_BUDGET, error).await?;
    Ok(!cancelled.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    // Vectors computed independently with Python's `uuid.uuid5`.
    #[test]
    fn run_id_is_uuidv5_with_independently_computed_vector() {
        assert_eq!(
            uuid_v5(uuid::Uuid::NAMESPACE_URL, "urn:openmybot:v1"),
            OMB_NS
        );
        assert_eq!(OMB_NS.to_string(), "b09a90b8-a527-5aa1-be6d-0645747da37f");
        let binding = Uuid::parse_str("0192f1a2-3b4c-7d5e-8f60-718293a4b5c6").unwrap();
        let trigger = Uuid::parse_str("0192f1a2-3b4c-7d5e-8f60-000000000001").unwrap();
        let minted = run_id(binding, trigger);
        assert_eq!(minted.to_string(), RUN_VECTOR);
        assert_eq!(minted.get_version_num(), 5);
    }
    #[test]
    fn run_id_name_is_run_binding_colon_trigger_in_lowercase_hyphenated_text() {
        let binding = Uuid::parse_str("0192F1A2-3B4C-7D5E-8F60-718293A4B5C6").unwrap();
        let trigger = Uuid::parse_str("0192F1A2-3B4C-7D5E-8F60-000000000001").unwrap();
        let name = "run:0192f1a2-3b4c-7d5e-8f60-718293a4b5c6:0192f1a2-3b4c-7d5e-8f60-000000000001";
        assert_eq!(run_id(binding, trigger), uuid_v5(OMB_NS, name));
        assert_ne!(
            run_id(binding, trigger),
            uuid_v5(OMB_NS, &name.to_uppercase())
        );
        assert_ne!(run_id(trigger, binding), run_id(binding, trigger));
    }
    const RUN_VECTOR: &str = "3b5a3661-5a30-58d9-9995-50796e16f538";
    #[test]
    fn terminal_kind_strings_match_the_migration_check_values() {
        let migration = include_str!("../migrations/omb_0001_initial.sql");
        let check = migration
            .lines()
            .find(|line| line.contains("channel_events_check_20"))
            .unwrap();
        for kind in [
            TerminalKind::Succeeded,
            TerminalKind::Failed,
            TerminalKind::Cancelled,
            TerminalKind::ReconciliationRequired,
        ] {
            assert!(check.contains(&format!("'{}'", kind.as_str())), "{kind:?}");
        }
    }
    #[test]
    fn operation_id_takes_one_to_125_bytes_of_the_closed_alphabet() {
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:-";
        assert_eq!(alphabet.len(), 66);
        for valid in ["a".to_owned(), alphabet.to_owned(), "a".repeat(125)] {
            assert_eq!(OperationId::parse(&valid).unwrap().as_str(), valid);
        }
        for invalid in [
            String::new(),
            "a".repeat(126),
            "op 1".into(),
            "op/1".into(),
            "op,1".into(),
            "op=1".into(),
            "op\n1".into(),
            "op\u{0}1".into(),
            "op\u{7f}1".into(),
            "opé1".into(),
        ] {
            assert_eq!(OperationId::parse(&invalid), None, "{invalid:?}");
        }
        assert_eq!("op:".len() + 125, KEY_MAX);
    }
    #[test]
    fn host_message_takes_zero_to_4096_bytes_without_nul() {
        let exact = format!("{}a", "€".repeat(1365));
        assert_eq!(exact.len(), 4096);
        for valid in [
            String::new(),
            "x".into(),
            "x".repeat(4096),
            exact,
            "a\nb\tc\u{1}d\u{7f}e𝔸".into(),
        ] {
            assert_eq!(HostMessage::parse(&valid).unwrap().as_str(), valid);
        }
        let over = "€".repeat(1366);
        assert_eq!((over.chars().count(), over.len()), (1366, 4098));
        for invalid in ["x".repeat(4097), over, "a\u{0}b".into()] {
            assert_eq!(HostMessage::parse(&invalid), None, "{invalid:?}");
        }
    }
    #[test]
    fn host_fingerprint_is_the_digest_of_the_canonical_text() {
        let hex = |digest: [u8; 32]| -> String {
            digest.iter().map(|byte| format!("{byte:02x}")).collect()
        };
        let binding = Uuid::parse_str("00000000-0000-7000-8000-000000000001").unwrap();
        let operation = OperationId::parse("op-1").unwrap();
        let message = |text: &str| HostMessage::parse(text).unwrap();
        // Vectors computed independently with Python's `hashlib.sha256` over the canonical text.
        for (text, expected) in [
            (
                "hello",
                "06c188a969ce7766e698f8c0dddbd3c29be9f65ac386ee36eda24530e2b2b95f",
            ),
            (
                "say \"hi\"\\\n\t\u{1}\u{7f} é 𝔸",
                "e3789a981da5e30369f81e560c3d956899051f61929c9ff982155e4d3a7aa9ad",
            ),
            (
                "",
                "f445bbf5cb490b93cb148bba16dc2420acb550c4d58c05607ddb7fe80a6f441b",
            ),
        ] {
            assert_eq!(
                hex(host_fingerprint(binding, &operation, &message(text))),
                expected
            );
        }
        let base = host_fingerprint(binding, &operation, &message("hello"));
        assert_ne!(
            host_fingerprint(Uuid::now_v7(), &operation, &message("hello")),
            base
        );
        assert_ne!(
            host_fingerprint(
                binding,
                &OperationId::parse("op-2").unwrap(),
                &message("hello")
            ),
            base
        );
        assert_ne!(
            host_fingerprint(binding, &operation, &message("hello!")),
            base
        );
    }
}
