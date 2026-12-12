ALTER TABLE openmybot.channel_events
    ADD COLUMN batch_run_id text,
    DROP CONSTRAINT channel_events_check_19,
    ADD CONSTRAINT channel_events_check_19
        CHECK (dispatch_status IN ('pending','dispatched','coalesced','conflict','expired','cancelled')),
    ADD CONSTRAINT channel_events_check_22
        CHECK (batch_run_id IS NULL OR octet_length(batch_run_id) <= 128),
    ADD CONSTRAINT channel_events_check_23
        CHECK ((dispatch_status = 'coalesced') = (batch_run_id IS NOT NULL AND batch_run_id <> run_id));

-- Version 4 submitted the head of each sender queue alone. Its engine commit may already exist.
WITH queued_heads AS (
    SELECT DISTINCT ON (e.binding_id) e.record_id
    FROM openmybot.channel_events e
    JOIN openmybot.channel_bindings b ON b.binding_id = e.binding_id
    WHERE b.binding_kind = 'sender' AND e.dispatch_status = 'pending'
    ORDER BY e.binding_id, e.accepted_at, e.record_id
)
UPDATE openmybot.channel_events e
SET batch_run_id = e.run_id
FROM queued_heads h
WHERE e.record_id = h.record_id;

CREATE INDEX event_batch_run ON openmybot.channel_events(batch_run_id)
    WHERE batch_run_id IS NOT NULL;
