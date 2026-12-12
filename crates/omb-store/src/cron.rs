//! Five-field Cron schedules in the bundled IANA time-zone database.

use crate::StoreError;
use jiff::{
    Timestamp,
    civil::{Date, Time},
    tz::{AmbiguousOffset, TimeZone},
};
use time::OffsetDateTime;

// A Gregorian cycle includes the full leap-year and weekday pattern.
const DAYS_PER_CYCLE: u32 = 146_097;

pub(crate) struct CronSchedule {
    timezone: TimeZone,
    times: Vec<Time>,
    months: u64,
    days: u64,
    weekdays: u64,
    require_both_days: bool,
}

pub(crate) fn validate_timezone(name: &str) -> Result<(), StoreError> {
    timezone(name).map(|_| ())
}

pub(crate) fn timezone(name: &str) -> Result<TimeZone, StoreError> {
    let error = StoreError::TimerTimezoneInvalid;
    let (name, data) = jiff_tzdb::get(name).ok_or(error)?;
    TimeZone::tzif(name, data).map_err(|_| error)
}

impl CronSchedule {
    pub(crate) fn parse(expression: &str, timezone_name: &str) -> Result<Self, StoreError> {
        let mut fields = expression.split_ascii_whitespace();
        let [
            Some(minute),
            Some(hour),
            Some(day),
            Some(month),
            Some(weekday),
            None,
        ] = std::array::from_fn(|_| fields.next())
        else {
            return Err(StoreError::TimerCronInvalid);
        };
        let minutes = field_mask(minute, 0, 59)?;
        let hours = field_mask(hour, 0, 23)?;
        let days = field_mask(day, 1, 31)?;
        let months = field_mask(month, 1, 12)?;
        let weekdays = field_mask(weekday, 0, 7)?;
        // Cron matches either day field when both are restricted. A leading wildcard,
        // including a stepped wildcard, requires the selections of both fields to match.
        let require_both_days = day.starts_with('*') || weekday.starts_with('*');
        const LONGEST_MONTH_LENGTHS: [u8; 12] = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
        if require_both_days
            && !LONGEST_MONTH_LENGTHS
                .into_iter()
                .enumerate()
                .any(|(index, length)| {
                    months & (1 << (index + 1)) != 0 && days & ((1 << (length + 1)) - 1) != 0
                })
        {
            return Err(StoreError::TimerCronInvalid);
        }

        let mut times = Vec::new();
        for hour in (0..24).filter(|hour| hours & (1 << hour) != 0) {
            for minute in (0..60).filter(|minute| minutes & (1 << minute) != 0) {
                times.push(jiff::civil::time(hour, minute, 0, 0));
            }
        }
        Ok(Self {
            timezone: timezone(timezone_name)?,
            times,
            months,
            days,
            // Both 0 and 7 denote Sunday.
            weekdays: (weekdays & 0x7f) | (weekdays >> 7),
            require_both_days,
        })
    }

    pub(crate) fn next_fire_after(
        &self,
        after: OffsetDateTime,
    ) -> Result<OffsetDateTime, StoreError> {
        self.find_slot(after, true)
    }

    pub(crate) fn latest_fire_at_or_before(
        &self,
        now: OffsetDateTime,
    ) -> Result<OffsetDateTime, StoreError> {
        self.find_slot(now, false)
    }

    fn matches_date(&self, date: Date) -> bool {
        let day_matches = self.days & (1 << date.day()) != 0;
        let weekday_matches = self.weekdays & (1 << date.weekday().to_sunday_zero_offset()) != 0;
        self.months & (1 << date.month()) != 0
            && if self.require_both_days {
                day_matches && weekday_matches
            } else {
                day_matches || weekday_matches
            }
    }

    fn find_slot(
        &self,
        reference: OffsetDateTime,
        forward: bool,
    ) -> Result<OffsetDateTime, StoreError> {
        let error = StoreError::TimerFailed;
        let instant =
            Timestamp::from_nanosecond(reference.unix_timestamp_nanos()).map_err(|_| error)?;
        let mut local = self.timezone.to_datetime(instant);
        // In the second pass through a repeated hour, some later wall-clock labels already
        // fired in the first pass. Use the earlier offset to bound the reverse search.
        if !forward
            && let AmbiguousOffset::Fold { before, after } =
                self.timezone.to_ambiguous_timestamp(local).offset()
            && self.timezone.to_offset(instant) == after
        {
            local = before.to_datetime(instant);
        }

        let mut date = local.date();
        for _ in 0..=DAYS_PER_CYCLE {
            if self.matches_date(date) {
                let mut times = if date == local.date() {
                    let split = self.times.partition_point(|time| *time <= local.time());
                    if forward {
                        self.times[split..].iter()
                    } else {
                        self.times[..split].iter()
                    }
                } else {
                    self.times.iter()
                };
                while let Some(&time) = if forward {
                    times.next()
                } else {
                    times.next_back()
                } {
                    let candidate = self.timezone.to_ambiguous_timestamp(date.to_datetime(time));
                    if matches!(candidate.offset(), AmbiguousOffset::Gap { .. }) {
                        continue;
                    }
                    // Every repeated wall-clock slot belongs to its first UTC occurrence.
                    let slot = candidate.earlier().map_err(|_| error)?;
                    if (slot > instant) == forward {
                        return OffsetDateTime::from_unix_timestamp(slot.as_second())
                            .map_err(|_| error);
                    }
                }
            }
            date = if forward {
                date.tomorrow()
            } else {
                date.yesterday()
            }
            .map_err(|_| error)?;
        }
        Err(error)
    }
}

fn field_mask(field: &str, min: u8, max: u8) -> Result<u64, StoreError> {
    let error = StoreError::TimerCronInvalid;
    let number = |value: &str| {
        if !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(error);
        }
        value.parse::<u8>().map_err(|_| error)
    };
    let mut mask = 0;
    for item in field.split(',') {
        let (range, step) = match item.split_once('/') {
            Some((range, step)) if range == "*" || range.contains('-') => (range, number(step)?),
            Some(_) => return Err(error),
            None => (item, 1),
        };
        let (start, end) = if range == "*" {
            (min, max)
        } else if let Some((start, end)) = range.split_once('-') {
            (number(start)?, number(end)?)
        } else {
            let value = number(range)?;
            (value, value)
        };
        if start < min || end > max || start > end || !(1..=max - min + 1).contains(&step) {
            return Err(error);
        }
        for value in (start..=end).step_by(usize::from(step)) {
            mask |= 1 << value;
        }
    }
    Ok(mask)
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn selects_list_range_and_step_in_both_directions() {
        let cron = CronSchedule::parse("0,15-45/15 9-17/2 * 1,6,12 1-5", "Asia/Shanghai").unwrap();
        let slot = datetime!(2026-12-11 01:15 UTC);
        assert_eq!(
            cron.next_fire_after(datetime!(2026-12-11 01:00 UTC)),
            Ok(slot)
        );
        assert_eq!(cron.latest_fire_at_or_before(slot), Ok(slot));
        assert_eq!(
            cron.next_fire_after(datetime!(2026-12-11 09:45 UTC)),
            Ok(datetime!(2026-12-14 01:00 UTC))
        );
        assert_eq!(
            cron.latest_fire_at_or_before(datetime!(2026-11-30 09:45 UTC)),
            Ok(datetime!(2026-06-30 09:45 UTC))
        );
    }

    #[test]
    fn combines_restricted_day_fields_and_accepts_both_sunday_values() {
        let start = datetime!(2026-06-01 09:00 UTC);
        for sunday in [0, 7] {
            let cron = CronSchedule::parse(&format!("0 9 13 * {sunday}"), "UTC").unwrap();
            assert_eq!(
                cron.next_fire_after(start),
                Ok(datetime!(2026-06-07 09:00 UTC))
            );
            assert_eq!(
                cron.next_fire_after(datetime!(2026-06-07 09:00 UTC)),
                Ok(datetime!(2026-06-13 09:00 UTC))
            );
        }
        let cron = CronSchedule::parse("0 9 */2 * 1", "UTC").unwrap();
        assert_eq!(
            cron.next_fire_after(start),
            Ok(datetime!(2026-06-15 09:00 UTC))
        );
    }

    #[test]
    fn validates_five_numeric_fields_and_bundled_timezones() {
        for expression in [
            "",
            "@daily",
            "0 0 * *",
            "0 0 0 * * *",
            "60 * * * *",
            "0 24 * * *",
            "0 0 0 * *",
            "0 0 31 2 *",
            "0 0 * 13 *",
            "0 0 * * 8",
            "*/0 * * * *",
            "*/61 * * * *",
            "0,,1 * * * *",
            "1/2 * * * *",
            "10-5 * * * *",
            "+3 * * * *",
            "0 0 * * ?",
        ] {
            assert!(
                matches!(
                    CronSchedule::parse(expression, "UTC"),
                    Err(StoreError::TimerCronInvalid)
                ),
                "{expression}"
            );
        }
        for timezone in ["UTC", "America/New_York", "Australia/Lord_Howe"] {
            assert_eq!(validate_timezone(timezone), Ok(()));
        }
        for timezone in ["", "+02:00", "Mars/Olympus", "/etc/localtime"] {
            assert_eq!(
                validate_timezone(timezone),
                Err(StoreError::TimerTimezoneInvalid)
            );
        }
    }

    #[test]
    fn visits_sparse_leap_days_and_honors_utc_bounds() {
        let leap = CronSchedule::parse("0 0 29 2 *", "UTC").unwrap();
        assert_eq!(
            leap.next_fire_after(datetime!(2096-02-29 00:00 UTC)),
            Ok(datetime!(2104-02-29 00:00 UTC))
        );
        assert_eq!(
            leap.latest_fire_at_or_before(datetime!(2104-02-28 23:59 UTC)),
            Ok(datetime!(2096-02-29 00:00 UTC))
        );

        let minutely = CronSchedule::parse("* * * * *", "UTC").unwrap();
        let just_before_epoch = datetime!(1969-12-31 23:59:59.999_999_999 UTC);
        assert_eq!(
            minutely.next_fire_after(just_before_epoch),
            Ok(OffsetDateTime::UNIX_EPOCH)
        );
        assert_eq!(
            minutely.latest_fire_at_or_before(just_before_epoch),
            Ok(datetime!(1969-12-31 23:59 UTC))
        );
    }

    #[test]
    fn spring_gap_skips_missing_wall_clock_slots() {
        let cron = CronSchedule::parse("30 2 * * *", "America/New_York").unwrap();
        assert_eq!(
            cron.next_fire_after(datetime!(2026-03-08 06:59 UTC)),
            Ok(datetime!(2026-03-09 06:30 UTC))
        );
        assert_eq!(
            cron.latest_fire_at_or_before(datetime!(2026-03-08 08:00 UTC)),
            Ok(datetime!(2026-03-07 07:30 UTC))
        );
    }

    #[test]
    fn autumn_fold_keeps_earliest_occurrence_even_inside_restart_hour() {
        let cron = CronSchedule::parse("30 1 * * *", "America/New_York").unwrap();
        let first = datetime!(2026-11-01 05:30 UTC);
        let following = datetime!(2026-11-02 06:30 UTC);
        assert_eq!(
            cron.next_fire_after(datetime!(2026-11-01 05:29 UTC)),
            Ok(first)
        );
        assert_eq!(
            cron.latest_fire_at_or_before(datetime!(2026-11-01 05:29 UTC)),
            Ok(datetime!(2026-10-31 05:30 UTC))
        );
        for reference in [
            first,
            datetime!(2026-11-01 06:00 UTC),
            datetime!(2026-11-01 06:45 UTC),
        ] {
            assert_eq!(cron.latest_fire_at_or_before(reference), Ok(first));
            assert_eq!(cron.next_fire_after(reference), Ok(following));
        }
    }
}
