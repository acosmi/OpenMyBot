ALTER TABLE openmybot.channel_bindings
    ADD COLUMN quiet_hours_start smallint CHECK (quiet_hours_start BETWEEN 0 AND 1439),
    ADD COLUMN quiet_hours_end smallint CHECK (quiet_hours_end BETWEEN 0 AND 1439),
    ADD COLUMN quiet_timezone text,
    ADD COLUMN min_notify_interval_seconds integer CHECK (min_notify_interval_seconds BETWEEN 1 AND 86400),
    ADD CONSTRAINT channel_bindings_quiet_hours_complete
        CHECK (num_nonnulls(quiet_hours_start, quiet_hours_end, quiet_timezone) IN (0, 3));

ALTER TABLE openmybot.channel_events
    ADD COLUMN notify_policy text CHECK (notify_policy IS NULL OR notify_policy IN ('always', 'on_signal', 'silent'));
