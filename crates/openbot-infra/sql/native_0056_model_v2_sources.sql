-- Expand-only model V2 sources schema (spec revision R489):
-- 1. Extend openbot_internal.run_model_selection_v2_snapshots for custom and sdk_gateway sources.
-- 2. Create public.sdk_gateway_model_catalogs for persisted SDK gateway model inventory.

DO $model_v2_sources_owner$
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
$model_v2_sources_owner$;

ALTER TABLE openbot_internal.run_model_selection_v2_snapshots
    ALTER COLUMN secret_id DROP NOT NULL,
    ADD COLUMN account_subject text COLLATE pg_catalog."C",
    ADD CONSTRAINT run_model_selection_v2_snapshots_account_subject_check
        CHECK (account_subject IS NULL
               OR (pg_catalog.octet_length(account_subject) >= 1
                   AND pg_catalog.octet_length(account_subject) <= 256
                   AND account_subject !~ U&'[\0001-\001F\007F-\009F]')),
    DROP CONSTRAINT run_model_selection_v2_snapshots_source_check,
    ADD CONSTRAINT run_model_selection_v2_snapshots_source_check
        CHECK (source IN ('custom', 'sdk_gateway')),
    DROP CONSTRAINT run_model_selection_v2_snapshots_model_id_shape,
    ADD CONSTRAINT run_model_selection_v2_snapshots_model_id_shape
        CHECK ((source = 'custom'
                AND pg_catalog.octet_length(model_id) = 43
                AND model_id = ('custom:'::text || connection_id::text))
               OR (source = 'sdk_gateway'
                   AND pg_catalog.octet_length(model_id) <= 512
                   AND model_id = ('sdk_gateway:'::text || connection_id::text || ':'::text || model))),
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
                   AND protocol IN ('openai_chat_completions', 'anthropic_messages')));

CREATE TABLE public.sdk_gateway_model_catalogs (
    model_id text COLLATE pg_catalog."C" NOT NULL,
    connection_id uuid NOT NULL,
    deployment_id text NOT NULL,
    tenant_id text NOT NULL,
    owner_user_id text NOT NULL,
    model text COLLATE pg_catalog."C" NOT NULL,
    protocol text COLLATE pg_catalog."C" NOT NULL,
    name text NOT NULL,
    image_input boolean,
    request_betas text COLLATE pg_catalog."C" NOT NULL,
    catalog_revision bigint NOT NULL,
    retired boolean NOT NULL,
    refreshed_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT sdk_gateway_model_catalogs_pkey PRIMARY KEY (model_id),
    CONSTRAINT sdk_gateway_model_catalogs_model_id_shape
        CHECK (model_id = ('sdk_gateway:'::text || connection_id::text || ':'::text || model)),
    CONSTRAINT sdk_gateway_model_catalogs_model_check
        CHECK (pg_catalog.octet_length(model) >= 1
               AND pg_catalog.octet_length(model) <= 463
               AND model !~ U&'[\0001-\001F\007F-\009F]'),
    CONSTRAINT sdk_gateway_model_catalogs_protocol_check
        CHECK (protocol IN ('openai_chat_completions', 'anthropic_messages')),
    CONSTRAINT sdk_gateway_model_catalogs_name_check
        CHECK (pg_catalog.octet_length(name) >= 1
               AND pg_catalog.octet_length(name) <= 200),
    CONSTRAINT sdk_gateway_model_catalogs_request_betas_check
        CHECK (pg_catalog.octet_length(request_betas) <= 1024
               AND request_betas !~ U&'[\0001-\001F\007F-\009F]'),
    CONSTRAINT sdk_gateway_model_catalogs_catalog_revision_positive
        CHECK (catalog_revision > 0),
    CONSTRAINT sdk_gateway_model_catalogs_connection_scope_fkey
        FOREIGN KEY (connection_id, deployment_id, tenant_id, owner_user_id)
        REFERENCES public.sdk_gateway_connections (id, deployment_id, tenant_id, owner_user_id)
        MATCH SIMPLE ON UPDATE RESTRICT ON DELETE CASCADE
        NOT DEFERRABLE INITIALLY IMMEDIATE
);

CREATE INDEX sdk_gateway_model_catalogs_owner_model
    ON public.sdk_gateway_model_catalogs (deployment_id, tenant_id, owner_user_id, model_id);

DO $model_v2_sources_postconditions$
DECLARE
    v_original_owner pg_catalog.oid;
    v_current_role pg_catalog.oid;
    v_snapshot_oid pg_catalog.oid;
    v_snapshot_owner pg_catalog.oid;
    v_catalog_oid pg_catalog.oid;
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
    -- Preserve the exact native 0047 owner-only ACL postcondition for snapshots.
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
    -- Verify public.sdk_gateway_model_catalogs existence, columns and indexes (owner/ACL rules match native 0033).
    SELECT c.oid INTO v_catalog_oid
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public' AND c.relname = 'sdk_gateway_model_catalogs'
      AND c.relkind = 'r' AND c.relpersistence = 'p' AND NOT c.relispartition;
    IF v_catalog_oid IS NULL OR
       (SELECT pg_catalog.count(*) FROM pg_catalog.pg_attribute a
        WHERE a.attrelid = v_catalog_oid AND a.attnum > 0 AND NOT a.attisdropped) <> 15 OR
       (SELECT pg_catalog.count(*) FROM pg_catalog.pg_index i
        WHERE i.indrelid = v_catalog_oid) <> 2 OR EXISTS (
        SELECT 1 FROM pg_catalog.pg_index i
        JOIN pg_catalog.pg_class idx ON idx.oid = i.indexrelid
        WHERE i.indrelid = v_catalog_oid
          AND idx.relname NOT IN (
              'sdk_gateway_model_catalogs_pkey',
              'sdk_gateway_model_catalogs_owner_model'
          )
    ) THEN
        RAISE EXCEPTION USING ERRCODE = '55000', MESSAGE = 'custom_model_v2_schema_invalid';
    END IF;
END;
$model_v2_sources_postconditions$;
