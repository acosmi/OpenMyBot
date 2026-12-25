//! Fixed bundled time-zone and five-field cron schedule admission and UTC slot enumeration.

use jiff::{
    Timestamp,
    civil::{Date, Time},
    tz::{AmbiguousOffset, TimeZone},
};
use openmybot_contracts::{automation::AutomationTrigger, error::AppError};
use openmybot_domain::automation::AutomationConfig;
use time::OffsetDateTime;

const LONGEST_MONTH_LENGTHS: [u8; 12] = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

/// Summary of due UTC slots strictly after the cursor and at or before the current PG time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct DueSlots {
    pub first: Option<OffsetDateTime>,
    pub prev_last: Option<OffsetDateTime>,
    pub last: Option<OffsetDateTime>,
    pub count: i64,
}

/// Validated five-field cron schedule bound to one bundled IANA time zone.
#[derive(Clone, Debug)]
pub(crate) struct CronSchedule {
    timezone: TimeZone,
    times: Vec<Time>,
    months: u64,
    days: u64,
    weekdays: u64,
}

/// Return the actual bundled IANA tzdb version, never a crate version or empty placeholder.
pub(crate) fn current_tzdb_version() -> Option<&'static str> {
    jiff_tzdb::VERSION.filter(|version| !version.is_empty())
}

/// Bundled TZif zone lookup signature matching `jiff_tzdb::get`.
pub(crate) type TzifLookup = fn(&str) -> Option<(&'static str, &'static [u8])>;

/// Resolve an explicit ASCII IANA identifier using the supplied bundled TZif lookup function.
pub(crate) fn resolve_timezone(timezone: &str, lookup: TzifLookup) -> Option<TimeZone> {
    if timezone.is_empty() || timezone.len() > 128 || !timezone.is_ascii() {
        return None;
    }
    let (name, bytes) = lookup(timezone)?;
    TimeZone::tzif(name, bytes).ok()
}

/// Resolve both the bundled IANA tzdb version and one explicit zone from the same snapshot.
pub(crate) fn resolve_tzdb(
    timezone: &str,
    version: Option<&'static str>,
    lookup: TzifLookup,
) -> Option<(&'static str, TimeZone)> {
    let version = version.filter(|value| !value.is_empty())?;
    let tz = resolve_timezone(timezone, lookup)?;
    Some((version, tz))
}

/// Check a newly admitted draft without creating progress, slots or scheduler state.
pub(crate) fn validate_draft(config: &AutomationConfig) -> Result<(), AppError> {
    if let AutomationTrigger::Cron {
        expression,
        timezone,
        ..
    } = &config.wire().trigger
    {
        fields(expression)?;
        resolve_timezone(timezone, jiff_tzdb::get).ok_or_else(malformed)?;
    }
    Ok(())
}

impl CronSchedule {
    /// Parse a five-field expression already bound to a resolved bundled IANA time zone.
    pub(crate) fn parse(expression: &str, timezone: TimeZone) -> Result<Self, AppError> {
        let parsed = fields(expression)?;
        let mut times = Vec::new();
        for hour in 0_i8..24 {
            if (parsed[1] & (1_u64 << hour)) == 0 {
                continue;
            }
            for minute in 0_i8..60 {
                if (parsed[0] & (1_u64 << minute)) != 0 {
                    times.push(jiff::civil::time(hour, minute, 0, 0));
                }
            }
        }
        Ok(Self {
            timezone,
            times,
            months: parsed[3],
            days: parsed[2],
            weekdays: parsed[4],
        })
    }

    /// Enumerate due slots in `(after_utc, up_to_utc]` in O(1) memory.
    ///
    /// Nonexistent local DST gap minutes are skipped; repeated DST fold minutes yield only
    /// their earlier UTC occurrence, so every valid slot is strictly increasing in UTC.
    pub(crate) fn due_slots(
        &self,
        after_utc: OffsetDateTime,
        up_to_utc: OffsetDateTime,
    ) -> Result<DueSlots, AppError> {
        if up_to_utc <= after_utc {
            return Ok(DueSlots::default());
        }
        let after_ts = Timestamp::from_nanosecond(after_utc.unix_timestamp_nanos())
            .map_err(|_| unavailable())?;
        let up_to_ts = Timestamp::from_nanosecond(up_to_utc.unix_timestamp_nanos())
            .map_err(|_| unavailable())?;
        let start_date = self.timezone.to_datetime(after_ts).date();
        let mut date = start_date.yesterday().unwrap_or(start_date);
        let end_date = self.timezone.to_datetime(up_to_ts).date();
        let end_date = end_date.tomorrow().unwrap_or(end_date);
        let mut due = DueSlots::default();

        while date <= end_date {
            if (self.months & (1_u64 << date.month())) == 0 {
                let next_month = if date.month() == 12 {
                    Date::new(date.year().saturating_add(1), 1, 1)
                } else {
                    Date::new(date.year(), date.month() + 1, 1)
                };
                match next_month {
                    Ok(next) => {
                        date = next;
                        continue;
                    }
                    Err(_) => break,
                }
            }
            let day_bit = 1_u64 << date.day();
            let weekday_bit = 1_u64 << date.weekday().to_sunday_zero_offset();
            if (self.days & day_bit) != 0 && (self.weekdays & weekday_bit) != 0 {
                for &time in &self.times {
                    let candidate = self.timezone.to_ambiguous_timestamp(date.to_datetime(time));
                    if matches!(candidate.offset(), AmbiguousOffset::Gap { .. }) {
                        continue;
                    }
                    let slot = candidate.earlier().map_err(|_| unavailable())?;
                    if slot <= after_ts {
                        continue;
                    }
                    if slot > up_to_ts {
                        return Ok(due);
                    }
                    let slot_dt = OffsetDateTime::from_unix_timestamp(slot.as_second())
                        .map_err(|_| unavailable())?;
                    if due.first.is_none() {
                        due.first = Some(slot_dt);
                    }
                    due.prev_last = due.last;
                    due.last = Some(slot_dt);
                    due.count = due.count.checked_add(1).ok_or_else(unavailable)?;
                }
            }
            let Ok(next) = date.tomorrow() else {
                break;
            };
            date = next;
        }
        Ok(due)
    }
}

fn malformed() -> AppError {
    AppError::MalformedPayload { field: "trigger" }
}

fn unavailable() -> AppError {
    AppError::DependencyUnavailable {
        dependency: "automation_store",
    }
}

fn fields(expression: &str) -> Result<[u64; 5], AppError> {
    if expression.is_empty() || expression.len() > 128 || !expression.is_ascii() {
        return Err(malformed());
    }
    let mut parts = expression.split_ascii_whitespace();
    let mut fields = [0; 5];
    let bounds = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 6)];
    for (index, (minimum, maximum)) in bounds.into_iter().enumerate() {
        let part = parts.next().ok_or_else(malformed)?;
        for item in part.split(',') {
            let (range, step) = match item.split_once('/') {
                Some((range, step)) => {
                    if range != "*" && !range.contains('-') {
                        return Err(malformed());
                    }
                    (range, number(step)?)
                }
                None => (item, 1),
            };
            if step == 0 || step > maximum - minimum + 1 {
                return Err(malformed());
            }
            let (first, last) = if range == "*" {
                (minimum, maximum)
            } else if let Some((first, last)) = range.split_once('-') {
                (number(first)?, number(last)?)
            } else {
                let value = number(range)?;
                (value, value)
            };
            if first < minimum || last > maximum || first > last {
                return Err(malformed());
            }
            for value in (first..=last).step_by(usize::from(step)) {
                fields[index] |= 1_u64 << value;
            }
        }
    }
    let all_dom = (1_u64 << 32) - 2;
    let all_dow = (1_u64 << 7) - 1;
    if parts.next().is_some() || (fields[2] != all_dom && fields[4] != all_dow) {
        return Err(malformed());
    }
    let has_valid_calendar_date =
        LONGEST_MONTH_LENGTHS
            .into_iter()
            .enumerate()
            .any(|(index, max_day)| {
                let month_bit = 1_u64 << (index + 1);
                let valid_days_mask = ((1_u64 << (max_day + 1)) - 1) & !1_u64;
                (fields[3] & month_bit) != 0 && (fields[2] & valid_days_mask) != 0
            });
    if !has_valid_calendar_date {
        return Err(malformed());
    }
    Ok(fields)
}

fn number(value: &str) -> Result<u8, AppError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(malformed());
    }
    value.parse().map_err(|_| malformed())
}

#[cfg(test)]
mod tests {
    use super::*;
    use openmybot_contracts::automation::AutomationConfigV1;
    use serde_json::json;
    use time::macros::datetime;

    #[test]
    fn draft_cron_uses_only_registered_grammar_and_bundled_iana_zones() {
        let input = |expression: &str, timezone: &str| {
            let wire: AutomationConfigV1 = serde_json::from_value(json!({
                "schemaVersion":1,"title":"Draft","botId":"bot","promptTemplate":"Check",
                "trigger":{"kind":"cron","expression":expression,"timezone":timezone,"catchUpLatest":false},
                "modelPolicy":"bot_current","permissionCeiling":{"toolIds":[],"dataScopes":[]},
                "budget":[{"metric":"sampling_calls","totalLimit":"2"}],"runDeadlineSeconds":60
            })).unwrap();
            AutomationConfig::try_from(wire).unwrap()
        };
        for (expression, timezone) in [
            ("*/5 0-23/2 * 1,6,12 0-6", "America/New_York"),
            ("0 9 1-31 * 1-5", "Asia/Shanghai"),
            ("0 9 1 * *", "Etc/UTC"),
            ("0 0 29 2 *", "Etc/UTC"),
        ] {
            validate_draft(&input(expression, timezone)).unwrap();
        }
        for expression in [
            "0 0 * * 7",
            "0 0 1 * 1",
            "1/2 * * * *",
            "*/0 * * * *",
            "*/61 * * * *",
            "0 0 * JAN *",
            "@daily",
            "0 0 0 * * *",
            "0 0 L * *",
            "0 0 * * ?",
            "0,,1 * * * *",
            "60 * * * *",
            "0 24 * * *",
            "0 0 0 * *",
            "0 0 * 13 *",
            "0 0 * * 6-1",
            "0 0 30 2 *",
            "0 0 31 2 *",
            "0 0 31 4 *",
            "0 0 31 4,6,9,11 *",
        ] {
            assert_eq!(
                validate_draft(&input(expression, "America/New_York")),
                Err(malformed()),
                "{expression}"
            );
        }
        for timezone in [
            "",
            "Mars/Olympus",
            "/etc/localtime",
            ":/usr/share/zoneinfo/UTC",
            "时区",
        ] {
            assert_eq!(
                validate_draft(&input("0 0 * * *", timezone)),
                Err(malformed()),
                "{timezone}"
            );
        }
        assert!(validate_draft(&input(&"*".repeat(129), "Etc/UTC")).is_err());
        assert_eq!(
            fields("0-10/5 * * * *").unwrap()[0],
            1 | (1 << 5) | (1 << 10)
        );
        assert!(
            current_tzdb_version().is_some(),
            "the pinned bundle exposes its actual IANA version"
        );
    }

    #[test]
    fn due_slots_skips_dst_spring_gap_and_fires_autumn_fold_once() {
        let ny = resolve_timezone("America/New_York", jiff_tzdb::get).unwrap();

        // Spring forward on 2026-03-08: 02:00 jumps to 03:00 (02:30 does not exist).
        let spring = CronSchedule::parse("30 2 * * *", ny.clone()).unwrap();
        assert_eq!(
            spring
                .due_slots(
                    datetime!(2026-03-08 06:00 UTC),
                    datetime!(2026-03-08 09:00 UTC)
                )
                .unwrap(),
            DueSlots::default()
        );
        assert_eq!(
            spring
                .due_slots(
                    datetime!(2026-03-08 06:00 UTC),
                    datetime!(2026-03-09 06:30 UTC)
                )
                .unwrap(),
            DueSlots {
                first: Some(datetime!(2026-03-09 06:30 UTC)),
                prev_last: None,
                last: Some(datetime!(2026-03-09 06:30 UTC)),
                count: 1,
            }
        );

        // Autumn fold on 2026-11-01: 01:30 occurs at 05:30Z (EDT) and 06:30Z (EST).
        let autumn = CronSchedule::parse("30 1 * * *", ny.clone()).unwrap();
        assert_eq!(
            autumn
                .due_slots(
                    datetime!(2026-11-01 05:29 UTC),
                    datetime!(2026-11-01 05:30 UTC)
                )
                .unwrap(),
            DueSlots {
                first: Some(datetime!(2026-11-01 05:30 UTC)),
                prev_last: None,
                last: Some(datetime!(2026-11-01 05:30 UTC)),
                count: 1,
            }
        );
        // Second 01:30 at 06:30Z must produce zero slots.
        assert_eq!(
            autumn
                .due_slots(
                    datetime!(2026-11-01 05:30 UTC),
                    datetime!(2026-11-01 07:00 UTC)
                )
                .unwrap(),
            DueSlots::default()
        );

        // Every-minute schedule across the autumn fold fires 60 times in the first hour and 0 in the second.
        let minutely = CronSchedule::parse("* * * * *", ny).unwrap();
        let first_hour = minutely
            .due_slots(
                datetime!(2026-11-01 04:59:59 UTC),
                datetime!(2026-11-01 05:59:59 UTC),
            )
            .unwrap();
        assert_eq!(first_hour.count, 60);
        assert_eq!(first_hour.first, Some(datetime!(2026-11-01 05:00 UTC)));
        assert_eq!(first_hour.last, Some(datetime!(2026-11-01 05:59 UTC)));
        let repeated_hour = minutely
            .due_slots(
                datetime!(2026-11-01 05:59:59 UTC),
                datetime!(2026-11-01 06:59:59 UTC),
            )
            .unwrap();
        assert_eq!(repeated_hour, DueSlots::default());
        let after_fold = minutely
            .due_slots(
                datetime!(2026-11-01 06:59:59 UTC),
                datetime!(2026-11-01 07:00:00 UTC),
            )
            .unwrap();
        assert_eq!(after_fold.count, 1);
        assert_eq!(after_fold.last, Some(datetime!(2026-11-01 07:00 UTC)));
    }

    #[test]
    fn due_slots_handles_midnight_dst_leap_days_and_tzdb_rule_changes() {
        // America/Havana transitions at 00:00 local time (spring forward on 2026-03-08 00:00 -> 01:00).
        let havana = resolve_timezone("America/Havana", jiff_tzdb::get).unwrap();
        let midnight = CronSchedule::parse("0 0 * * *", havana).unwrap();
        let around_midnight = midnight
            .due_slots(
                datetime!(2026-03-07 05:00 UTC),
                datetime!(2026-03-09 05:00 UTC),
            )
            .unwrap();
        assert_eq!(around_midnight.count, 1);
        assert_eq!(around_midnight.last, Some(datetime!(2026-03-09 04:00 UTC)));

        // Sparse leap day crosses century non-leap year 2100.
        let utc = resolve_timezone("Etc/UTC", jiff_tzdb::get).unwrap();
        let leap = CronSchedule::parse("0 0 29 2 *", utc).unwrap();
        let leap_due = leap
            .due_slots(
                datetime!(2096-02-29 00:00 UTC),
                datetime!(2104-03-01 00:00 UTC),
            )
            .unwrap();
        assert_eq!(leap_due.count, 1);
        assert_eq!(leap_due.last, Some(datetime!(2104-02-29 00:00 UTC)));

        // Missing VERSION or removed zone returns None instead of falling back to UTC.
        assert!(resolve_tzdb("Etc/UTC", None, jiff_tzdb::get).is_none());
        assert!(resolve_tzdb("Etc/UTC", Some(""), jiff_tzdb::get).is_none());
        let removed_lookup: TzifLookup = |_| None;
        assert!(resolve_tzdb("America/New_York", Some("2026d"), removed_lookup).is_none());

        // Simulated tzdb rule shift: same zone id changes from UTC-5 to UTC-4 on future slots.
        fn old_lookup(id: &str) -> Option<(&'static str, &'static [u8])> {
            (id == "Example/Zone")
                .then(|| jiff_tzdb::get("Etc/GMT+5").map(|(_, bytes)| ("Example/Zone", bytes)))
                .flatten()
        }
        fn new_lookup(id: &str) -> Option<(&'static str, &'static [u8])> {
            (id == "Example/Zone")
                .then(|| jiff_tzdb::get("Etc/GMT+4").map(|(_, bytes)| ("Example/Zone", bytes)))
                .flatten()
        }
        let (v1, tz1) = resolve_tzdb("Example/Zone", Some("2025a"), old_lookup).unwrap();
        let (v2, tz2) = resolve_tzdb("Example/Zone", Some("2026c"), new_lookup).unwrap();
        assert_ne!(v1, v2);
        let old_slot = CronSchedule::parse("0 9 * * *", tz1)
            .unwrap()
            .due_slots(
                datetime!(2026-06-01 00:00 UTC),
                datetime!(2026-06-02 00:00 UTC),
            )
            .unwrap();
        let new_slot = CronSchedule::parse("0 9 * * *", tz2)
            .unwrap()
            .due_slots(
                datetime!(2026-06-01 00:00 UTC),
                datetime!(2026-06-02 00:00 UTC),
            )
            .unwrap();
        assert_eq!(old_slot.last, Some(datetime!(2026-06-01 14:00 UTC)));
        assert_eq!(new_slot.last, Some(datetime!(2026-06-01 13:00 UTC)));
    }
}
