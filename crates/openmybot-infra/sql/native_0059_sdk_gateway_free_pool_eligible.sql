-- Native 0059: expand-only addition of nullable read-only free_pool_eligible metadata column
-- on public.sdk_gateway_model_catalogs (spec revision R492).

ALTER TABLE public.sdk_gateway_model_catalogs
    ADD COLUMN free_pool_eligible boolean NULL;
