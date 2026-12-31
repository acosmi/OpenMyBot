-- Native 0061: expand-only model metadata side table, run-level thinking effort,
-- active-run sampling reasoning blocks (cleared atomically on terminalization),
-- pending input thinking effort column, and SDK gateway catalog thinking/vendor columns.

CREATE TABLE public.model_connection_metadata (
    connection_id uuid PRIMARY KEY,
    deployment_id text NOT NULL,
    tenant_id text NOT NULL,
    owner_user_id text NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    image_input boolean NULL,
    supported_thinking_efforts text[] NULL,
    default_thinking_effort text NULL,
    vendor_brand text NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT model_connection_metadata_scope_check CHECK (
        pg_catalog.octet_length(deployment_id) BETWEEN 1 AND 512
        AND deployment_id !~ U&'[\0001-\001F\007F-\009F]'
        AND pg_catalog.octet_length(tenant_id) BETWEEN 1 AND 512
        AND tenant_id !~ U&'[\0001-\001F\007F-\009F]'
        AND pg_catalog.octet_length(owner_user_id) BETWEEN 1 AND 512
        AND owner_user_id !~ U&'[\0001-\001F\007F-\009F]'
    ),
    CONSTRAINT model_connection_metadata_efforts_shape_check CHECK (
        supported_thinking_efforts IS NULL
        OR supported_thinking_efforts = '{}'::text[]
        OR (
            pg_catalog.array_ndims(supported_thinking_efforts) = 1
            AND pg_catalog.array_position(supported_thinking_efforts, NULL) IS NULL
            AND pg_catalog.cardinality(supported_thinking_efforts) <= 6
            AND supported_thinking_efforts <@ ARRAY['off','low','medium','high','xhigh','max']::text[]
            AND (pg_catalog.cardinality(supported_thinking_efforts) - pg_catalog.cardinality(pg_catalog.array_remove(supported_thinking_efforts, 'off'))) <= 1
            AND (pg_catalog.cardinality(supported_thinking_efforts) - pg_catalog.cardinality(pg_catalog.array_remove(supported_thinking_efforts, 'low'))) <= 1
            AND (pg_catalog.cardinality(supported_thinking_efforts) - pg_catalog.cardinality(pg_catalog.array_remove(supported_thinking_efforts, 'medium'))) <= 1
            AND (pg_catalog.cardinality(supported_thinking_efforts) - pg_catalog.cardinality(pg_catalog.array_remove(supported_thinking_efforts, 'high'))) <= 1
            AND (pg_catalog.cardinality(supported_thinking_efforts) - pg_catalog.cardinality(pg_catalog.array_remove(supported_thinking_efforts, 'xhigh'))) <= 1
            AND (pg_catalog.cardinality(supported_thinking_efforts) - pg_catalog.cardinality(pg_catalog.array_remove(supported_thinking_efforts, 'max'))) <= 1
        )
    ),
    CONSTRAINT model_connection_metadata_default_check CHECK (
        default_thinking_effort IS NULL
        OR default_thinking_effort IN ('off','low','medium','high','xhigh','max')
    ),
    CONSTRAINT model_connection_metadata_default_in_supported_check CHECK (
        default_thinking_effort IS NULL
        OR supported_thinking_efforts IS NULL
        OR COALESCE(default_thinking_effort = ANY(supported_thinking_efforts), false)
    ),
    CONSTRAINT model_connection_metadata_brand_check CHECK (
        vendor_brand IS NULL
        OR vendor_brand IN ('google','anthropic','openai','deepseek','qwen','meta','mistral','xai','moonshot','zhipu','generic')
    )
);

CREATE INDEX model_connection_metadata_owner_idx
    ON public.model_connection_metadata (deployment_id, tenant_id, owner_user_id);

CREATE TABLE openbot_internal.run_thinking_efforts (
    run_id text COLLATE pg_catalog."C" PRIMARY KEY
        REFERENCES public.runs(run_id) ON UPDATE RESTRICT ON DELETE CASCADE,
    deployment_id text NOT NULL,
    tenant_id text NOT NULL,
    thinking_effort text NOT NULL
        CHECK (thinking_effort IN ('off','low','medium','high','xhigh','max')),
    created_at timestamp with time zone NOT NULL,
    CONSTRAINT run_thinking_efforts_scope_check CHECK (
        pg_catalog.octet_length(deployment_id) BETWEEN 1 AND 512
        AND deployment_id !~ U&'[\0001-\001F\007F-\009F]'
        AND pg_catalog.octet_length(tenant_id) BETWEEN 1 AND 512
        AND tenant_id !~ U&'[\0001-\001F\007F-\009F]'
    )
);
REVOKE ALL ON TABLE openbot_internal.run_thinking_efforts FROM PUBLIC;

CREATE TABLE openbot_internal.run_sampling_reasoning_blocks (
    run_id text COLLATE pg_catalog."C" NOT NULL
        REFERENCES public.runs(run_id) ON UPDATE RESTRICT ON DELETE CASCADE,
    deployment_id text NOT NULL,
    tenant_id text NOT NULL,
    sampling_index integer NOT NULL CHECK (sampling_index >= 0),
    block_order integer NOT NULL CHECK (block_order >= 0),
    provider_protocol text COLLATE pg_catalog."C" NOT NULL
        CHECK (provider_protocol IN ('anthropic_messages')),
    model_id text COLLATE pg_catalog."C" NOT NULL,
    block_kind text COLLATE pg_catalog."C" NOT NULL
        CHECK (block_kind IN ('thinking','redacted_thinking')),
    thinking_text text NULL,
    signature_or_data text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    PRIMARY KEY (run_id, sampling_index, block_order),
    CONSTRAINT run_sampling_reasoning_blocks_scope_check CHECK (
        pg_catalog.octet_length(deployment_id) BETWEEN 1 AND 512
        AND deployment_id !~ U&'[\0001-\001F\007F-\009F]'
        AND pg_catalog.octet_length(tenant_id) BETWEEN 1 AND 512
        AND tenant_id !~ U&'[\0001-\001F\007F-\009F]'
        AND pg_catalog.octet_length(model_id) BETWEEN 1 AND 512
        AND model_id !~ U&'[\0001-\001F\007F-\009F]'
    ),
    CONSTRAINT run_sampling_reasoning_blocks_shape_check CHECK (
        (
            block_kind = 'thinking'
            AND thinking_text IS NOT NULL
            AND pg_catalog.octet_length(thinking_text) <= 262144
            AND pg_catalog.octet_length(signature_or_data) BETWEEN 1 AND 65536
        )
        OR (
            block_kind = 'redacted_thinking'
            AND thinking_text IS NULL
            AND pg_catalog.octet_length(signature_or_data) BETWEEN 1 AND 262144
        )
    )
);
REVOKE ALL ON TABLE openbot_internal.run_sampling_reasoning_blocks FROM PUBLIC;

ALTER TABLE openbot_internal.thread_pending_inputs
    ADD COLUMN thinking_effort text NULL
        CHECK (thinking_effort IS NULL
               OR thinking_effort IN ('off','low','medium','high','xhigh','max'));

ALTER TABLE public.sdk_gateway_model_catalogs
    ADD COLUMN thinking_levels text[] NULL
        CHECK (
            thinking_levels IS NULL
            OR thinking_levels = '{}'::text[]
            OR (
                pg_catalog.array_ndims(thinking_levels) = 1
                AND pg_catalog.array_position(thinking_levels, NULL) IS NULL
                AND pg_catalog.cardinality(thinking_levels) <= 8
            )
        ),
    ADD COLUMN vendor_provider text NULL
        CHECK (
            vendor_provider IS NULL
            OR (pg_catalog.octet_length(vendor_provider) BETWEEN 1 AND 64
                AND vendor_provider !~ U&'[\0001-\001F\007F-\009F]')
        );
