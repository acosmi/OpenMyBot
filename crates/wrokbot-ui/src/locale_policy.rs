//! Startup-only locale fallback. Explicit authenticated preferences remain authoritative.

use crate::i18n::Locale;
use leptos::prelude::*;
use openmybot_contracts::ui::UiLocale;

/// One host/system fallback captured for this application mount; never a preference write.
#[derive(Clone, Copy)]
pub(crate) struct SystemLocale(pub UiLocale);

/// Freeze the initial locale so browser language-list changes cannot undo a manual choice.
pub(crate) fn provide_startup_locale() {
    let (initial, fallback) = host_locales();
    provide_context(SystemLocale(fallback));
    let initial = contract_locale(initial);
    let i18n = leptos_i18n::context::init_i18n_subcontext(Some(Signal::derive(move || initial)));
    provide_context(i18n);
}

/// An unedited read may apply the explicit value or fallback; a local draft is never replaced.
pub(crate) const fn locale_after_read(
    stored: Option<UiLocale>,
    fallback: UiLocale,
    locale_unedited: bool,
) -> Option<UiLocale> {
    if !locale_unedited {
        return None;
    }
    Some(match stored {
        Some(locale) => locale,
        None => fallback,
    })
}

/// The primary system language alone selects the fallback, rather than a secondary match.
#[cfg(any(test, target_arch = "wasm32"))]
fn locale_from_system_tag(tag: &str) -> UiLocale {
    let primary = tag.trim().split(['-', '_']).next().unwrap_or_default();
    if primary.eq_ignore_ascii_case("zh") {
        UiLocale::ZhCn
    } else if primary.eq_ignore_ascii_case("ja") {
        UiLocale::Ja
    } else if primary.eq_ignore_ascii_case("ko") {
        UiLocale::Ko
    } else {
        UiLocale::En
    }
}

#[cfg(any(test, target_arch = "wasm32"))]
fn projected_locale(tag: Option<&str>) -> Option<UiLocale> {
    tag.and_then(UiLocale::parse)
}

pub(crate) const fn contract_locale(locale: UiLocale) -> Locale {
    match locale {
        UiLocale::En => Locale::en,
        UiLocale::ZhCn => Locale::zh_CN,
        UiLocale::Ja => Locale::ja,
        UiLocale::Ko => Locale::ko,
    }
}

/// Lightweight cross-script CJK language detector (`M12` / `S-P2-12`).
///
/// - Hiragana / Katakana → `"ja"`
/// - Hangul → `"ko"`
/// - Han ideographs only → follows current CJK UI locale (`None`), else `"zh"`
/// - Returns `None` whenever detected script matches `<html lang>` so redundant `lang` attributes
///   are never emitted.
#[must_use]
pub(crate) fn detect_cjk_lang(text: &str, ui_locale: Locale) -> Option<&'static str> {
    let mut has_han = false;
    for ch in text.chars() {
        let code = ch as u32;
        if (0x3040..=0x30FF).contains(&code) || (0x31F0..=0x31FF).contains(&code) {
            return (ui_locale != Locale::ja).then_some("ja");
        }
        if (0xAC00..=0xD7AF).contains(&code)
            || (0x1100..=0x11FF).contains(&code)
            || (0x3130..=0x318F).contains(&code)
        {
            return (ui_locale != Locale::ko).then_some("ko");
        }
        if (0x4E00..=0x9FFF).contains(&code) || (0x3400..=0x4DBF).contains(&code) {
            has_han = true;
        }
    }
    if has_han && ui_locale == Locale::en {
        Some("zh")
    } else {
        None
    }
}

#[cfg(any(test, target_arch = "wasm32"))]
fn resolve_host_locales(
    is_tauri_host: bool,
    html_lang: Option<&str>,
    navigator_language: Option<&str>,
) -> (UiLocale, UiLocale) {
    let projected = projected_locale(html_lang);
    let fallback = if is_tauri_host {
        // Desktop already projects its OS locale or explicit first-frame preference. No IPC.
        projected.unwrap_or(UiLocale::En)
    } else {
        // Preserve a valid server-projected HTML lang on empty preference read so ja/ko
        // negotiated via Accept-Language or cookie never flashes back to en.
        projected.unwrap_or_else(|| navigator_language.map_or(UiLocale::En, locale_from_system_tag))
    };
    (projected.unwrap_or(fallback), fallback)
}

#[cfg(target_arch = "wasm32")]
fn host_locales() -> (UiLocale, UiLocale) {
    let Some(window) = web_sys::window() else {
        return (UiLocale::En, UiLocale::En);
    };
    let tag = window
        .document()
        .and_then(|document| document.document_element())
        .and_then(|root| root.get_attribute("lang"));
    let nav = window.navigator().language();
    resolve_host_locales(
        crate::api::desktop_transport::is_tauri_host(),
        tag.as_deref(),
        nav.as_deref(),
    )
}

#[cfg(not(target_arch = "wasm32"))]
fn host_locales() -> (UiLocale, UiLocale) {
    (UiLocale::En, UiLocale::En)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_cjk_variants_map_to_closed_four_locale_set() {
        for tag in ["zh", "zh-CN", "zh-TW", "zh-Hant-HK", "ZH-cn", "zh_CN.UTF-8"] {
            assert_eq!(locale_from_system_tag(tag), UiLocale::ZhCn, "{tag}");
        }
        for tag in ["ja", "ja-JP", "JA-jp", "ja_JP.UTF-8"] {
            assert_eq!(locale_from_system_tag(tag), UiLocale::Ja, "{tag}");
        }
        for tag in ["ko", "ko-KR", "KO-kr", "ko_KR.UTF-8"] {
            assert_eq!(locale_from_system_tag(tag), UiLocale::Ko, "{tag}");
        }
    }

    #[test]
    fn other_primary_languages_do_not_negotiate_a_secondary_cjk_match() {
        for tag in [
            "en",
            "en-US",
            "fr-FR",
            "de-DE",
            "",
            "*",
            "zho",
            "jpn",
            "kor",
            "fr-FR,zh-CN",
            "fr-FR,ja-JP",
        ] {
            assert_eq!(locale_from_system_tag(tag), UiLocale::En, "{tag}");
        }
    }

    #[test]
    fn explicit_preference_wins_over_a_different_system_default() {
        for fallback in UiLocale::ALL {
            assert_eq!(
                locale_after_read(None, fallback, true),
                Some(fallback),
                "empty preference preserves {fallback:?}"
            );
            for stored in UiLocale::ALL {
                assert_eq!(
                    locale_after_read(Some(stored), fallback, true),
                    Some(stored),
                    "stored {stored:?} wins over {fallback:?}"
                );
            }
        }
    }

    #[test]
    fn late_read_cannot_replace_an_inflight_manual_locale_draft() {
        for stored in [
            None,
            Some(UiLocale::En),
            Some(UiLocale::ZhCn),
            Some(UiLocale::Ja),
            Some(UiLocale::Ko),
        ] {
            for fallback in UiLocale::ALL {
                assert_eq!(locale_after_read(stored, fallback, false), None);
            }
        }
    }

    #[test]
    fn first_frame_projection_accepts_only_closed_wire_values_and_prevents_flashback() {
        for locale in UiLocale::ALL {
            assert_eq!(projected_locale(Some(locale.as_str())), Some(locale));
            assert_eq!(
                resolve_host_locales(false, Some(locale.as_str()), Some("en-US")),
                (locale, locale)
            );
            assert_eq!(
                resolve_host_locales(true, Some(locale.as_str()), Some("en-US")),
                (locale, locale)
            );
        }
        assert_eq!(
            resolve_host_locales(false, None, Some("ja-JP")),
            (UiLocale::Ja, UiLocale::Ja)
        );
        assert_eq!(
            resolve_host_locales(false, Some("fr-FR"), Some("ko-KR")),
            (UiLocale::Ko, UiLocale::Ko)
        );
        for tag in [
            None,
            Some("zh"),
            Some("ja-JP"),
            Some("ko-KR"),
            Some("fr-FR"),
            Some("zh-CN, en"),
            Some(""),
        ] {
            assert_eq!(projected_locale(tag), None);
        }
    }

    #[test]
    fn cjk_lang_detector_handles_kana_hangul_han_and_suppresses_matching_ui_locale() {
        assert_eq!(detect_cjk_lang("Research Bot", Locale::en), None);
        assert_eq!(
            detect_cjk_lang("日本語アシスタント", Locale::en),
            Some("ja")
        );
        assert_eq!(
            detect_cjk_lang("日本語アシスタント", Locale::zh_CN),
            Some("ja")
        );
        assert_eq!(detect_cjk_lang("日本語アシスタント", Locale::ja), None);
        assert_eq!(detect_cjk_lang("한국어 비서", Locale::en), Some("ko"));
        assert_eq!(detect_cjk_lang("한국어 비서", Locale::zh_CN), Some("ko"));
        assert_eq!(detect_cjk_lang("한국어 비서", Locale::ko), None);
        assert_eq!(detect_cjk_lang("财务助手", Locale::en), Some("zh"));
        assert_eq!(detect_cjk_lang("财务助手", Locale::zh_CN), None);
        assert_eq!(detect_cjk_lang("財務助手", Locale::ja), None);
        assert_eq!(detect_cjk_lang("財務助手", Locale::ko), None);
    }
}
