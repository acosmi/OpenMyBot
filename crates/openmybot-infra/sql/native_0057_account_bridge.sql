-- Expand-only account bridge authority and model catalog schema (spec revision R486):
-- 1. Create public.account_bridge_connections, public.account_bridge_secrets,
--    public.account_bridge_operations, public.account_bridge_login_attempts, and
--    public.account_bridge_model_catalogs.
-- 2. Extend openbot_internal.run_model_selection_v2_snapshots CHECKs for account_bridge.

DO $account_bridge_owner$
DECLARE
    v_original_owner pg_catalog.oid;
    v_current_role pg_catalog.oid;
BEGIN
    SELECT c.relowner INTO v_original_owner
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public' AND c.relname = 'model_connections' AND c.relkind = 'r';
    SELECT r.oid INTO v_current_role
    FROM pg_catalog.pg_roles r WHERE r.rolname = CURRENT_USER;
    IF v_original_owner IS NULL OR v_current_role IS NULL OR
       v_current_role IS DISTINCT FROM v_original_owner THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'custom_model_v2_schema_invalid';
    END IF;
END;
$account_bridge_owner$;

CREATE TABLE public.account_bridge_connections (
    id uuid PRIMARY KEY,
    deployment_id text NOT NULL,
    tenant_id text NOT NULL,
    owner_user_id text NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    name text NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 100),
    connector_id text NOT NULL CHECK (connector_id IN ('openai','anthropic','xai','qwen','kimi','zai')),
    account_id text NOT NULL CHECK (octet_length(account_id) BETWEEN 1 AND 256),
    enabled boolean NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    credential_generation bigint NOT NULL CHECK (credential_generation > 0),
    auth_generation bigint NOT NULL CHECK (auth_generation >= 0),
    state text NOT NULL CHECK (state IN ('ready','missing','rotation_pending','auth_required')),
    current_secret_id uuid,
    pending_operation_id uuid,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    deleted_at timestamptz,
    UNIQUE(id,deployment_id,tenant_id,owner_user_id),
    CONSTRAINT account_bridge_connections_state_shape CHECK (
        (state = 'ready' AND current_secret_id IS NOT NULL AND pending_operation_id IS NULL)
        OR (state = 'rotation_pending' AND current_secret_id IS NOT NULL AND pending_operation_id IS NOT NULL)
        OR (state IN ('missing','auth_required') AND current_secret_id IS NULL AND pending_operation_id IS NULL)
    )
);
CREATE INDEX account_bridge_connections_owner_active
    ON public.account_bridge_connections(deployment_id,tenant_id,owner_user_id,id)
    WHERE deleted_at IS NULL;

CREATE TABLE public.account_bridge_secrets (
    id uuid PRIMARY KEY,
    connection_id uuid NOT NULL,
    deployment_id text NOT NULL,
    tenant_id text NOT NULL,
    owner_user_id text NOT NULL,
    credential_generation bigint NOT NULL CHECK (credential_generation > 0),
    encrypted_value text NOT NULL CHECK (octet_length(encrypted_value) BETWEEN 1 AND 524288),
    created_at timestamptz NOT NULL,
    retired_at timestamptz,
    UNIQUE(id,connection_id,deployment_id,tenant_id,owner_user_id,credential_generation),
    FOREIGN KEY(connection_id,deployment_id,tenant_id,owner_user_id)
      REFERENCES public.account_bridge_connections(id,deployment_id,tenant_id,owner_user_id)
      ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE public.account_bridge_operations (
    id uuid PRIMARY KEY,
    connection_id uuid NOT NULL,
    deployment_id text NOT NULL,
    tenant_id text NOT NULL,
    owner_user_id text NOT NULL,
    expected_revision bigint NOT NULL CHECK (expected_revision > 0),
    auth_generation bigint NOT NULL CHECK (auth_generation >= 0),
    from_generation bigint NOT NULL CHECK (from_generation > 0),
    to_generation bigint NOT NULL CHECK (to_generation > from_generation AND to_generation - from_generation = 1),
    state text NOT NULL CHECK (state IN ('pending','staged','committed','auth_required','cleared')),
    candidate_secret_id uuid,
    token_admitted_at timestamptz,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    completed_at timestamptz,
    UNIQUE(id,connection_id,deployment_id,tenant_id,owner_user_id),
    FOREIGN KEY(connection_id,deployment_id,tenant_id,owner_user_id)
      REFERENCES public.account_bridge_connections(id,deployment_id,tenant_id,owner_user_id)
      ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY(candidate_secret_id,connection_id,deployment_id,tenant_id,owner_user_id,to_generation)
      REFERENCES public.account_bridge_secrets(id,connection_id,deployment_id,tenant_id,owner_user_id,credential_generation)
      DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT account_bridge_operations_state_shape CHECK (
        (state = 'pending' AND candidate_secret_id IS NULL AND completed_at IS NULL)
        OR (state = 'staged' AND candidate_secret_id IS NOT NULL AND token_admitted_at IS NOT NULL AND completed_at IS NULL)
        OR (state = 'committed' AND candidate_secret_id IS NOT NULL AND token_admitted_at IS NOT NULL AND completed_at IS NOT NULL)
        OR (state IN ('auth_required','cleared') AND completed_at IS NOT NULL)
    )
);

ALTER TABLE public.account_bridge_connections
    ADD CONSTRAINT account_bridge_connections_current_secret_scope
    FOREIGN KEY(current_secret_id,id,deployment_id,tenant_id,owner_user_id,credential_generation)
    REFERENCES public.account_bridge_secrets(id,connection_id,deployment_id,tenant_id,owner_user_id,credential_generation)
    DEFERRABLE INITIALLY DEFERRED;
ALTER TABLE public.account_bridge_connections
    ADD CONSTRAINT account_bridge_connections_pending_operation_scope
    FOREIGN KEY(pending_operation_id,id,deployment_id,tenant_id,owner_user_id)
    REFERENCES public.account_bridge_operations(id,connection_id,deployment_id,tenant_id,owner_user_id)
    DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE public.account_bridge_login_attempts (
    id uuid PRIMARY KEY,
    deployment_id text NOT NULL,
    tenant_id text NOT NULL,
    owner_user_id text NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    connector_id text NOT NULL CHECK (connector_id IN ('openai','anthropic','xai','qwen','kimi','zai')),
    connection_id uuid,
    state text NOT NULL CHECK (state IN ('pending','completed','cancelled','expired','failed')),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    completed_at timestamptz,
    updated_at timestamptz NOT NULL,
    CONSTRAINT account_bridge_login_attempts_expiry_window CHECK (
        expires_at = created_at + interval '10 minutes'
    ),
    CONSTRAINT account_bridge_login_attempts_state_shape CHECK (
        (state = 'pending' AND completed_at IS NULL)
        OR (state IN ('completed','cancelled','expired','failed') AND completed_at IS NOT NULL)
    ),
    FOREIGN KEY(connection_id,deployment_id,tenant_id,owner_user_id)
      REFERENCES public.account_bridge_connections(id,deployment_id,tenant_id,owner_user_id)
      ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
);
CREATE INDEX account_bridge_login_attempts_owner_pending
    ON public.account_bridge_login_attempts(deployment_id,tenant_id,owner_user_id,id)
    WHERE state = 'pending';

CREATE TABLE public.account_bridge_model_catalogs (
    model_id text COLLATE pg_catalog."C" NOT NULL,
    connection_id uuid NOT NULL,
    deployment_id text NOT NULL,
    tenant_id text NOT NULL,
    owner_user_id text NOT NULL,
    model text COLLATE pg_catalog."C" NOT NULL,
    name text NOT NULL,
    catalog_revision bigint NOT NULL,
    retired boolean NOT NULL,
    refreshed_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT account_bridge_model_catalogs_pkey PRIMARY KEY (model_id),
    CONSTRAINT account_bridge_model_catalogs_model_id_shape
        CHECK (model_id = ('account_bridge:'::text || connection_id::text || ':'::text || model)),
    CONSTRAINT account_bridge_model_catalogs_model_check
        CHECK (pg_catalog.octet_length(model) >= 1
               AND pg_catalog.octet_length(model) <= 460
               AND model !~ U&'[\0001-\001F\007F-\009F]'),
    CONSTRAINT account_bridge_model_catalogs_name_check
        CHECK (pg_catalog.octet_length(name) >= 1
               AND pg_catalog.octet_length(name) <= 200),
    CONSTRAINT account_bridge_model_catalogs_catalog_revision_positive
        CHECK (catalog_revision > 0),
    CONSTRAINT account_bridge_model_catalogs_connection_scope_fkey
        FOREIGN KEY (connection_id, deployment_id, tenant_id, owner_user_id)
        REFERENCES public.account_bridge_connections (id, deployment_id, tenant_id, owner_user_id)
        MATCH SIMPLE ON UPDATE RESTRICT ON DELETE CASCADE
        NOT DEFERRABLE INITIALLY IMMEDIATE
);
CREATE INDEX account_bridge_model_catalogs_owner_model
    ON public.account_bridge_model_catalogs (deployment_id, tenant_id, owner_user_id, model_id);

ALTER TABLE openbot_internal.run_model_selection_v2_snapshots
    DROP CONSTRAINT run_model_selection_v2_snapshots_source_check,
    ADD CONSTRAINT run_model_selection_v2_snapshots_source_check
        CHECK (source IN ('custom', 'sdk_gateway', 'account_bridge')),
    DROP CONSTRAINT run_model_selection_v2_snapshots_model_id_shape,
    ADD CONSTRAINT run_model_selection_v2_snapshots_model_id_shape
        CHECK ((source = 'custom'
                AND pg_catalog.octet_length(model_id) = 43
                AND model_id = ('custom:'::text || connection_id::text))
               OR (source = 'sdk_gateway'
                   AND pg_catalog.octet_length(model_id) <= 512
                   AND model_id = ('sdk_gateway:'::text || connection_id::text || ':'::text || model))
               OR (source = 'account_bridge'
                   AND pg_catalog.octet_length(model_id) <= 512
                   AND model_id = ('account_bridge:'::text || connection_id::text || ':'::text || model))),
    DROP CONSTRAINT run_model_selection_v2_snapshots_credential_policy_check,
    ADD CONSTRAINT run_model_selection_v2_snapshots_credential_policy_check
        CHECK ((source = 'custom'
                AND credential_policy = 'custom_fixed_secret_revision_v1'
                AND secret_id IS NOT NULL
                AND account_subject IS NULL
                AND protocol IN ('openai_chat_completions', 'openai_responses', 'anthropic_messages'))
               OR (source = 'sdk_gateway'
                   AND credential_policy = 'sdk_gateway_strict_token_v1'
                   AND secret_id IS NULL
                   AND account_subject IS NOT NULL
                   AND protocol IN ('openai_chat_completions', 'anthropic_messages'))
               OR (source = 'account_bridge'
                   AND credential_policy = 'account_bridge_strict_token_v1'
                   AND secret_id IS NULL
                   AND account_subject IS NOT NULL
                   AND protocol = 'anthropic_messages'
                   AND endpoint IN ('openai', 'anthropic', 'xai', 'qwen', 'kimi', 'zai')));

DO $account_bridge_postconditions$
DECLARE
    v_original_owner pg_catalog.oid;
    v_current_role pg_catalog.oid;
    v_snapshot_oid pg_catalog.oid;
    v_snapshot_owner pg_catalog.oid;
    v_table_oid pg_catalog.oid;
BEGIN
    SELECT c.relowner INTO v_original_owner
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public' AND c.relname = 'model_connections' AND c.relkind = 'r';
    SELECT r.oid INTO v_current_role
    FROM pg_catalog.pg_roles r WHERE r.rolname = CURRENT_USER;
    SELECT c.oid, c.relowner INTO v_snapshot_oid, v_snapshot_owner
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'openbot_internal' AND c.relname = 'run_model_selection_v2_snapshots'
      AND c.relkind = 'r' AND c.relpersistence = 'p' AND NOT c.relispartition
      AND NOT c.relrowsecurity AND NOT c.relforcerowsecurity;
    IF v_original_owner IS NULL OR v_current_role IS NULL OR v_snapshot_oid IS NULL OR
       v_current_role IS DISTINCT FROM v_original_owner OR
       v_snapshot_owner IS DISTINCT FROM v_original_owner THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'custom_model_v2_schema_invalid';
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_catalog.pg_attribute a
        WHERE a.attrelid = v_snapshot_oid AND a.attnum > 0
          AND (a.attisdropped OR a.attacl IS NOT NULL)
    ) OR (SELECT pg_catalog.count(*) FROM pg_catalog.pg_attribute a
          WHERE a.attrelid = v_snapshot_oid AND a.attnum > 0) <> 22 THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'custom_model_v2_schema_invalid';
    END IF;
    IF (SELECT pg_catalog.count(*) FROM pg_catalog.pg_constraint
        WHERE conrelid = v_snapshot_oid) <> 17 THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'custom_model_v2_schema_invalid';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_policy WHERE polrelid = v_snapshot_oid) OR
       EXISTS (SELECT 1 FROM pg_catalog.pg_rewrite WHERE ev_class = v_snapshot_oid) OR
       EXISTS (SELECT 1 FROM pg_catalog.pg_trigger
               WHERE tgrelid = v_snapshot_oid AND NOT tgisinternal) THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'custom_model_v2_schema_invalid';
    END IF;
    IF (SELECT pg_catalog.count(*) FROM pg_catalog.pg_index
        WHERE indrelid = v_snapshot_oid) <> 1 OR EXISTS (
        SELECT 1 FROM pg_catalog.pg_index i
        JOIN pg_catalog.pg_class idx ON idx.oid = i.indexrelid
        JOIN pg_catalog.pg_am am ON am.oid = idx.relam
        WHERE i.indrelid = v_snapshot_oid AND (
            idx.relowner IS DISTINCT FROM v_original_owner OR idx.relacl IS NOT NULL OR
            idx.relname <> 'run_model_selection_v2_snapshots_pkey' OR am.amname <> 'btree' OR
            NOT i.indisprimary OR NOT i.indisunique OR NOT i.indisvalid OR
            NOT i.indisready OR NOT i.indislive OR NOT i.indimmediate OR
            i.indnullsnotdistinct OR i.indnkeyatts <> 1 OR i.indnatts <> 1 OR
            i.indkey::text <> '1' OR i.indpred IS NOT NULL OR i.indexprs IS NOT NULL
        )
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'custom_model_v2_schema_invalid';
    END IF;
    IF EXISTS (
        (SELECT a.grantor, a.grantee, a.privilege_type, a.is_grantable
         FROM pg_catalog.pg_class c
         CROSS JOIN LATERAL pg_catalog.aclexplode(
             COALESCE(c.relacl, pg_catalog.acldefault('r'::pg_catalog."char", c.relowner))) a
         WHERE c.oid = v_snapshot_oid)
        EXCEPT ALL
        (SELECT a.grantor, a.grantee, a.privilege_type, a.is_grantable
         FROM pg_catalog.aclexplode(pg_catalog.acldefault('r'::pg_catalog."char", v_original_owner)) a)
    ) OR EXISTS (
        (SELECT a.grantor, a.grantee, a.privilege_type, a.is_grantable
         FROM pg_catalog.aclexplode(pg_catalog.acldefault('r'::pg_catalog."char", v_original_owner)) a)
        EXCEPT ALL
        (SELECT a.grantor, a.grantee, a.privilege_type, a.is_grantable
         FROM pg_catalog.pg_class c
         CROSS JOIN LATERAL pg_catalog.aclexplode(
             COALESCE(c.relacl, pg_catalog.acldefault('r'::pg_catalog."char", c.relowner))) a
         WHERE c.oid = v_snapshot_oid)
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'custom_model_v2_schema_invalid';
    END IF;

    -- Verify all five new public.account_bridge_* tables, exact column counts, and index counts.
    FOR v_table_oid IN
        SELECT c.oid FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relpersistence = 'p'
          AND NOT c.relispartition
          AND c.relname IN (
              'account_bridge_connections',
              'account_bridge_secrets',
              'account_bridge_operations',
              'account_bridge_login_attempts',
              'account_bridge_model_catalogs'
          )
    LOOP
        IF (SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid = v_table_oid)
           IS DISTINCT FROM v_original_owner THEN
            RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'custom_model_v2_schema_invalid';
        END IF;
    END LOOP;

    IF (SELECT pg_catalog.count(*) FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relpersistence = 'p'
          AND NOT c.relispartition
          AND c.relname IN (
              'account_bridge_connections',
              'account_bridge_secrets',
              'account_bridge_operations',
              'account_bridge_login_attempts',
              'account_bridge_model_catalogs'
          )) <> 5 THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'custom_model_v2_schema_invalid';
    END IF;

    IF (SELECT pg_catalog.count(*) FROM pg_catalog.pg_attribute a
        JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relname = 'account_bridge_connections'
          AND a.attnum > 0 AND NOT a.attisdropped) <> 17
       OR (SELECT pg_catalog.count(*) FROM pg_catalog.pg_index i
           JOIN pg_catalog.pg_class c ON c.oid = i.indrelid
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = 'public' AND c.relname = 'account_bridge_connections') <> 3
       OR (SELECT pg_catalog.count(*) FROM pg_catalog.pg_attribute a
           JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = 'public' AND c.relname = 'account_bridge_secrets'
             AND a.attnum > 0 AND NOT a.attisdropped) <> 9
       OR (SELECT pg_catalog.count(*) FROM pg_catalog.pg_index i
           JOIN pg_catalog.pg_class c ON c.oid = i.indrelid
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = 'public' AND c.relname = 'account_bridge_secrets') <> 2
       OR (SELECT pg_catalog.count(*) FROM pg_catalog.pg_attribute a
           JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = 'public' AND c.relname = 'account_bridge_operations'
             AND a.attnum > 0 AND NOT a.attisdropped) <> 15
       OR (SELECT pg_catalog.count(*) FROM pg_catalog.pg_index i
           JOIN pg_catalog.pg_class c ON c.oid = i.indrelid
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = 'public' AND c.relname = 'account_bridge_operations') <> 2
       OR (SELECT pg_catalog.count(*) FROM pg_catalog.pg_attribute a
           JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = 'public' AND c.relname = 'account_bridge_login_attempts'
             AND a.attnum > 0 AND NOT a.attisdropped) <> 11
       OR (SELECT pg_catalog.count(*) FROM pg_catalog.pg_index i
           JOIN pg_catalog.pg_class c ON c.oid = i.indrelid
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = 'public' AND c.relname = 'account_bridge_login_attempts') <> 2
       OR (SELECT pg_catalog.count(*) FROM pg_catalog.pg_attribute a
           JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = 'public' AND c.relname = 'account_bridge_model_catalogs'
             AND a.attnum > 0 AND NOT a.attisdropped) <> 12
       OR (SELECT pg_catalog.count(*) FROM pg_catalog.pg_index i
           JOIN pg_catalog.pg_class c ON c.oid = i.indrelid
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = 'public' AND c.relname = 'account_bridge_model_catalogs') <> 2 THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'custom_model_v2_schema_invalid';
    END IF;
END;
$account_bridge_postconditions$;
