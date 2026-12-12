//! A sender binding's quiet hours and delivery spacing.

use crate::{StoreError, bindings::refusal, cron::timezone, rows};
use jiff::{Timestamp, tz::TimeZone};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::time::Instant;
use tokio_postgres::Client;
use uuid::Uuid;

const DELIVERY_ERROR: StoreError = StoreError::DeliveryFailed;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NotifyPolicyChange<T> {
    #[default]
    Keep,
    Set(T),
    Clear,
}

/// A half-open daily window in a bundled IANA time zone, possibly crossing midnight.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuietHours {
    start: i16,
    end: i16,
    zone: TimeZone,
}

impl QuietHours {
    pub fn parse(window: &str, timezone_name: &str) -> Option<Self> {
        let minute_of_day = |label: &str| {
            let (hour, minute) = label.split_once(':')?;
            if hour.len() != 2
                || minute.len() != 2
                || !hour
                    .bytes()
                    .chain(minute.bytes())
                    .all(|byte| byte.is_ascii_digit())
            {
                return None;
            }
            let hour = hour.parse::<i16>().ok()?;
            let minute = minute.parse::<i16>().ok()?;
            (hour < 24 && minute < 60).then_some(hour * 60 + minute)
        };
        let (start, end) = window.split_once('-')?;
        Some(Self {
            start: minute_of_day(start)?,
            end: minute_of_day(end)?,
            zone: timezone(timezone_name).ok()?,
        })
    }

    fn next_open_at(&self, at: OffsetDateTime) -> Result<OffsetDateTime, StoreError> {
        let mut instant =
            Timestamp::from_nanosecond(at.unix_timestamp_nanos()).map_err(|_| DELIVERY_ERROR)?;
        let mut offset = self.zone.to_offset(instant);
        let mut transitions = self.zone.following(instant);
        let crosses_midnight = self.start > self.end;
        let end = jiff::civil::time((self.end / 60) as i8, (self.end % 60) as i8, 0, 0);
        let open_at = loop {
            let local = offset.to_datetime(instant);
            let minute = i16::from(local.hour()) * 60 + i16::from(local.minute());
            let end_date = if crosses_midnight && minute >= self.start {
                local.date().tomorrow().map_err(|_| DELIVERY_ERROR)?
            } else if minute < self.end && (crosses_midnight || minute >= self.start) {
                local.date()
            } else {
                break instant;
            };
            let wall_end = offset
                .to_timestamp(end_date.to_datetime(end))
                .map_err(|_| DELIVERY_ERROR)?;
            match transitions
                .next()
                .filter(|transition| transition.timestamp() <= wall_end)
            {
                // Re-evaluate at the clock jump. The wall-clock end can be skipped or repeated.
                Some(transition) => {
                    instant = transition.timestamp();
                    offset = transition.offset();
                }
                None => break wall_end,
            }
        };
        OffsetDateTime::from_unix_timestamp_nanos(open_at.as_nanosecond())
            .map_err(|_| DELIVERY_ERROR)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MinNotifyInterval(i32);

impl MinNotifyInterval {
    pub fn parse(seconds: u32) -> Option<Self> {
        (1..=86_400)
            .contains(&seconds)
            .then_some(Self(seconds as i32))
    }
}

/// Changes either notification setting independently for an active sender.
pub async fn set_binding_notify_policy(
    client: &Client,
    binding_id: Uuid,
    quiet_hours: NotifyPolicyChange<QuietHours>,
    min_interval: NotifyPolicyChange<MinNotifyInterval>,
    deadline: Instant,
) -> Result<(), StoreError> {
    let (change_quiet, start, end, zone) = match &quiet_hours {
        NotifyPolicyChange::Keep => (false, None, None, None),
        NotifyPolicyChange::Clear => (true, None, None, None),
        NotifyPolicyChange::Set(hours) => (
            true,
            Some(hours.start),
            Some(hours.end),
            hours.zone.iana_name(),
        ),
    };
    let (change_interval, interval) = match min_interval {
        NotifyPolicyChange::Keep => (false, None),
        NotifyPolicyChange::Clear => (true, None),
        NotifyPolicyChange::Set(interval) => (true, Some(interval.0)),
    };
    let updated = rows(
        client,
        "UPDATE openmybot.channel_bindings SET
             quiet_hours_start=CASE WHEN $2 THEN $3 ELSE quiet_hours_start END,
             quiet_hours_end=CASE WHEN $2 THEN $4 ELSE quiet_hours_end END,
             quiet_timezone=CASE WHEN $2 THEN $5 ELSE quiet_timezone END,
             min_notify_interval_seconds=CASE WHEN $6 THEN $7 ELSE min_notify_interval_seconds END
         WHERE binding_id=$1 AND binding_kind='sender' AND status='active' RETURNING binding_id",
        &[
            &binding_id,
            &change_quiet,
            &start,
            &end,
            &zone,
            &change_interval,
            &interval,
        ],
        deadline,
        StoreError::BindingFailed,
    )
    .await?;
    if updated.is_empty() {
        return Err(refusal(client, binding_id, deadline).await);
    }
    Ok(())
}

/// Returns any policy delay beyond `after` and whether a spaced result is already in flight.
pub(crate) async fn notification_schedule(
    client: &Client,
    binding_id: Uuid,
    after: Duration,
    deadline: Instant,
) -> Result<(Option<OffsetDateTime>, bool), StoreError> {
    let policy = rows(
        client,
        "SELECT quiet_hours_start,quiet_hours_end,quiet_timezone,min_notify_interval_seconds,
                statement_timestamp()+make_interval(secs=>$2) AS ready_at,
                CASE WHEN min_notify_interval_seconds IS NOT NULL THEN
                    (SELECT max(finished_at) FROM openmybot.deliveries d
                     WHERE d.binding_id=b.binding_id AND d.kind='run_result' AND d.status='sent')
                END AS last_sent,
                min_notify_interval_seconds IS NOT NULL AND EXISTS (
                    SELECT 1 FROM openmybot.deliveries d
                    WHERE d.binding_id=b.binding_id AND d.kind='run_result' AND d.status='sending'
                ) AS in_flight
         FROM openmybot.channel_bindings b WHERE b.binding_id=$1 AND b.status='active'",
        &[&binding_id, &after.as_secs_f64()],
        deadline,
        DELIVERY_ERROR,
    )
    .await?;
    let Some(row) = policy.first() else {
        return Ok((None, false));
    };
    let ready_at: OffsetDateTime = row.try_get("ready_at").map_err(|_| DELIVERY_ERROR)?;
    let mut next = ready_at;
    if let Some(seconds) = row
        .try_get::<_, Option<i32>>("min_notify_interval_seconds")
        .map_err(|_| DELIVERY_ERROR)?
        && let Some(last_sent) = row
            .try_get::<_, Option<OffsetDateTime>>("last_sent")
            .map_err(|_| DELIVERY_ERROR)?
    {
        next = next.max(last_sent + time::Duration::seconds(i64::from(seconds)));
    }
    if let Some(start) = row
        .try_get::<_, Option<i16>>("quiet_hours_start")
        .map_err(|_| DELIVERY_ERROR)?
    {
        let end = row.try_get("quiet_hours_end").map_err(|_| DELIVERY_ERROR)?;
        let zone = timezone(row.try_get("quiet_timezone").map_err(|_| DELIVERY_ERROR)?)
            .map_err(|_| DELIVERY_ERROR)?;
        next = QuietHours { start, end, zone }.next_open_at(next)?;
    }
    Ok((
        (next > ready_at).then_some(next),
        row.try_get("in_flight").map_err(|_| DELIVERY_ERROR)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn quiet_ends_at_the_local_boundary_across_midnight() {
        let quiet = QuietHours::parse("22:00-07:00", "Asia/Shanghai").unwrap();
        let before = datetime!(2026-12-11 13:59:59 UTC);
        let end = datetime!(2026-12-11 23:00 UTC);
        assert_eq!(quiet.next_open_at(before), Ok(before));
        assert_eq!(quiet.next_open_at(datetime!(2026-12-11 14:00 UTC)), Ok(end));
        assert_eq!(quiet.next_open_at(datetime!(2026-12-11 21:00 UTC)), Ok(end));
        assert_eq!(quiet.next_open_at(end), Ok(end));
        let empty = QuietHours::parse("22:00-22:00", "Asia/Shanghai").unwrap();
        let start = datetime!(2026-12-11 14:00 UTC);
        assert_eq!(empty.next_open_at(start), Ok(start));
    }

    #[test]
    fn daylight_saving_uses_the_real_clock_jump_and_both_passes_through_a_fold() {
        let gap = QuietHours::parse("01:30-02:30", "America/New_York").unwrap();
        assert_eq!(
            gap.next_open_at(datetime!(2026-03-08 06:45 UTC)),
            Ok(datetime!(2026-03-08 07:00 UTC))
        );
        let fold = QuietHours::parse("00:30-01:30", "America/New_York").unwrap();
        assert_eq!(
            fold.next_open_at(datetime!(2026-11-01 05:20 UTC)),
            Ok(datetime!(2026-11-01 05:30 UTC))
        );
        assert_eq!(
            fold.next_open_at(datetime!(2026-11-01 06:20 UTC)),
            Ok(datetime!(2026-11-01 06:30 UTC))
        );
        let through_fold = QuietHours::parse("23:00-02:00", "America/New_York").unwrap();
        assert_eq!(
            through_fold.next_open_at(datetime!(2026-11-01 04:20 UTC)),
            Ok(datetime!(2026-11-01 07:00 UTC))
        );
    }

    #[test]
    fn configuration_rejects_non_iana_zones_malformed_minutes_and_out_of_range_intervals() {
        for window in [
            "9:30-10:30",
            "09:30-24:00",
            "09:60-10:30",
            "09:30-10:3x",
            " 09:30-10:30",
            "09:30-10:30-12:00",
            "+1:00-10:30",
        ] {
            assert!(QuietHours::parse(window, "UTC").is_none(), "{window}");
        }
        assert!(QuietHours::parse("09:30-10:30", "+08:00").is_none());
        assert_eq!(MinNotifyInterval::parse(0), None);
        assert_eq!(MinNotifyInterval::parse(86_401), None);
        assert_eq!(MinNotifyInterval::parse(1), Some(MinNotifyInterval(1)));
        assert_eq!(
            MinNotifyInterval::parse(86_400),
            Some(MinNotifyInterval(86_400))
        );
    }
}
