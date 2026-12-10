UPDATE openmybot.host_driver_sessions
SET decision = 'deny',
    decided_via = 'run_stopped',
    decided_at = now()
WHERE record_kind = 'permission'
  AND decision IS NULL
  AND binding_id IN (
      SELECT binding_id
      FROM openmybot.channel_bindings
      WHERE host_kind IN ('claude', 'pi')
        AND status IN ('pending', 'active', 'suspended')
  );

UPDATE openmybot.host_driver_sessions
SET ended_at = now(),
    end_reason = COALESCE(end_reason, 'stop_requested'),
    resumable = false
WHERE record_kind = 'session'
  AND ended_at IS NULL
  AND (
      host_kind IN ('claude', 'pi')
      OR binding_id IN (
          SELECT binding_id
          FROM openmybot.channel_bindings
          WHERE host_kind IN ('claude', 'pi')
            AND status IN ('pending', 'active', 'suspended')
      )
  );

UPDATE openmybot.channel_events
SET dispatch_status = 'cancelled'
WHERE dispatch_status = 'pending'
  AND binding_id IN (
      SELECT binding_id
      FROM openmybot.channel_bindings
      WHERE host_kind IN ('claude', 'pi')
        AND status IN ('pending', 'active', 'suspended')
  );

UPDATE openmybot.channel_bindings
SET status = 'revoked',
    status_reason = 'owner_revoked',
    pairing_code_hash = NULL,
    pairing_expires_at = NULL,
    credential_envelope = NULL,
    revision = revision + 1,
    ended_at = COALESCE(ended_at, now())
WHERE host_kind IN ('claude', 'pi')
  AND status IN ('pending', 'active', 'suspended');

ALTER TABLE openmybot.channel_bindings
    DROP CONSTRAINT channel_bindings_check_4,
    DROP CONSTRAINT channel_bindings_check_14,
    ADD CONSTRAINT channel_bindings_check_4 CHECK (binding_kind <> 'host' OR (channel_kind='host' AND (source_key IN ('crabcode','dsh','agy') OR (source_key IN ('claude','pi') AND status IN ('revoked','expired'))) AND sender_key IS NOT NULL AND sender_key='host:' || source_key AND workspace_dir IS NOT NULL AND granted_generation IS NOT NULL AND status <> 'pending')),
    ADD CONSTRAINT channel_bindings_check_14 CHECK (host_kind IN ('crabcode','dsh','agy') OR (host_kind IN ('claude','pi') AND status IN ('revoked','expired')));

ALTER TABLE openmybot.host_driver_sessions
    DROP CONSTRAINT host_driver_sessions_check_11,
    ADD CONSTRAINT host_driver_sessions_check_11 CHECK (host_kind IN ('crabcode','dsh','agy') OR (host_kind IN ('claude','pi') AND ended_at IS NOT NULL));
