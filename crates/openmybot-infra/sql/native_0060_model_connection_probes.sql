-- Native 0060: expand-only probe status side table for personal custom model connections.
-- Kept separate from public.model_connections (no incoming FK, no main-table columns) so
-- recording probe results never modifies model_connections schema or increments revision.
CREATE TABLE public.model_connection_probes (
    connection_id uuid PRIMARY KEY,
    deployment_id text NOT NULL,
    tenant_id text NOT NULL,
    owner_user_id text NOT NULL,
    config_fingerprint text NOT NULL CHECK (char_length(config_fingerprint) = 64),
    outcome text NOT NULL CHECK (outcome IN (
        'reachable',
        'auth_failed',
        'rate_limited',
        'model_not_found',
        'endpoint_not_found',
        'tls_error',
        'timeout',
        'network_blocked',
        'upstream_error',
        'invalid_response'
    )),
    http_status smallint NULL CHECK (http_status IS NULL OR (http_status >= 100 AND http_status <= 599)),
    latency_ms integer NOT NULL CHECK (latency_ms >= 0),
    tested_at timestamp with time zone NOT NULL
);

CREATE INDEX model_connection_probes_owner_idx
    ON public.model_connection_probes (deployment_id, tenant_id, owner_user_id, tested_at DESC);
