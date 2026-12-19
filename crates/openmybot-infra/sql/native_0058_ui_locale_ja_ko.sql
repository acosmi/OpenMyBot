-- Native 0058: expand-only widening of public.user_ui_preferences.user_ui_preferences_locale_known
-- to include Japanese ('ja') and Korean ('ko') while explicitly preserving locale IS NULL.

ALTER TABLE public.user_ui_preferences
    DROP CONSTRAINT user_ui_preferences_locale_known,
    ADD CONSTRAINT user_ui_preferences_locale_known
        CHECK (locale IS NULL OR locale IN ('en', 'zh-CN', 'ja', 'ko'));
