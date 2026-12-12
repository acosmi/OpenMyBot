CREATE TABLE openmybot.timers (
    timer_id uuid NOT NULL PRIMARY KEY,
    binding_id uuid NOT NULL REFERENCES openmybot.channel_bindings(binding_id),
    name text NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 128),
    kind text NOT NULL CHECK (kind IN ('one_shot','cron')),
    cron_expr text CHECK ((kind = 'cron') = (cron_expr IS NOT NULL)),
    timezone text NOT NULL,
    next_fire_at timestamptz CHECK (status <> 'active' OR next_fire_at IS NOT NULL),
    prompt text NOT NULL CHECK (octet_length(prompt) BETWEEN 1 AND 4096),
    notify_policy text NOT NULL CHECK (notify_policy IN ('always','on_signal','silent')),
    misfire_policy text NOT NULL CHECK (misfire_policy IN ('coalesce_latest','skip')),
    max_runs integer CHECK (max_runs IS NULL OR max_runs >= 1),
    fired_count bigint NOT NULL DEFAULT 0 CHECK (fired_count >= 0),
    status text NOT NULL CHECK (status IN ('active','paused','completed')),
    last_fired_at timestamptz,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL
);

CREATE INDEX timer_due ON openmybot.timers(next_fire_at, timer_id) WHERE status = 'active';
